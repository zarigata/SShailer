import Foundation
import libssh2

/// Value-type handle for a channel; safe to pass across isolation domains.
public struct ChannelID: Hashable, Sendable {
    public let rawValue: UInt64
    init(_ rawValue: UInt64) { self.rawValue = rawValue }
}

/// Outcome of one libssh2 call on the transport queue. `.failure(EAGAIN)` means "retry later".
enum OpResult<Success> {
    case success(Success)
    case failure(Int32)

    /// Adapts a libssh2 return code for a call whose result we don't need: 0 succeeds,
    /// `EAGAIN` keeps the operation pending (libssh2 resumes its own state machine when the
    /// closure is re-run) and anything else fails. SFTP calls report details via
    /// `libssh2_sftp_last_error`. Never wrap a raw code in `.success` — libssh2 would be left
    /// mid-request and the next operation would read *its* reply.
    @inline(__always)
    static func code(_ rc: Int32) -> OpResult<Void> {
        rc == 0 ? .success(()) : .failure(rc)
    }

    /// Adapts a return code that *is* the result (flags, counts): negatives fail, `EAGAIN` stays pending.
    @inline(__always)
    static func status(_ rc: Int32) -> OpResult<Int32> {
        rc < 0 ? .failure(rc) : .success(rc)
    }
}

/// Owns exactly one `LIBSSH2_SESSION` and its socket.
///
/// Every libssh2 call happens on `queue`. The session runs in non-blocking mode; an
/// operation that returns `EAGAIN` is kept in `pending` and retried when the socket
/// becomes readable/writable, so N channels on one TCP connection interleave without
/// blocking each other. Callers only ever pass value types across the boundary.
final class Transport: @unchecked Sendable {
    private let queue = DispatchQueue(label: "dev.sshailer.transport", qos: .userInitiated)
    private let fd: Int32
    private let options: SSHOptions
    private var session: OpaquePointer?
    private var channels: [ChannelID: ChannelRecord] = [:]
    /// Live SFTP sessions, shut down by `close()` even if the caller forgot to.
    private var sftpSessions: [SFTPSession] = []
    private var nextChannelID: UInt64 = 1
    private var pending: [PendingOperation] = []
    private var readSource: DispatchSourceRead?
    private var writeTimer: DispatchSourceTimer?
    private var keepAliveTimer: DispatchSourceTimer?
    private var closed = false
    private var writeTimerRunning = false
    private(set) var hostKey: HostKey?
    private var kbdIntContext: KbdIntContext?

    /// Invoked once when the connection dies. `error` is nil for a clean local close.
    var onDisconnect: (@Sendable (SSHError?) -> Void)?

    private static let readChunk = 64 * 1024
    private static let inboundHighWater = 4 * 1024 * 1024
    private static let outboundHighWater = 512 * 1024
    private static let outboundLowWater = 64 * 1024

    // MARK: - Channel bookkeeping (queue-confined)

    private final class ChannelRecord {
        let pointer: OpaquePointer
        var inbound: Data = Data()
        var outbound: Data = Data()
        var readers: [CheckedContinuation<Data, any Error>] = []
        var writers: [CheckedContinuation<Void, any Error>] = []
        var eof = false
        var closed = false
        var failure: SSHError?

        init(pointer: OpaquePointer) { self.pointer = pointer }
    }

    // MARK: - Pending operations (retry on EAGAIN)

    private protocol PendingOperation: AnyObject {
        var isDone: Bool { get }
        func step()
        func fail(_ error: any Error)
    }

    private final class PendingOperationImpl<T>: PendingOperation, @unchecked Sendable {
        let op: () -> OpResult<T>
        let continuation: CheckedContinuation<T, any Error>
        let onError: (Int32) -> any Error
        let name: String
        private(set) var isDone = false
        private(set) var retries = 0

        init(op: @escaping () -> OpResult<T>,
             continuation: CheckedContinuation<T, any Error>,
             onError: @escaping (Int32) -> any Error,
             name: String) {
            self.op = op
            self.continuation = continuation
            self.onError = onError
            self.name = name
        }

        func step() {
            guard !isDone else { return }
            switch op() {
            case .success(let value):
                isDone = true
                if !name.isEmpty { Log.debug("op \(name) ok after \(retries) retries") }
                continuation.resume(returning: value)
            case .failure(let rc) where rc == LIBSSH2_ERROR_EAGAIN:
                retries += 1
            case .failure(let rc):
                isDone = true
                if !name.isEmpty { Log.debug("op \(name) failed rc=\(rc)") }
                continuation.resume(throwing: onError(rc))
            }
        }

        func fail(_ error: any Error) {
            guard !isDone else { return }
            isDone = true
            continuation.resume(throwing: error)
        }
    }

    // MARK: - Init / teardown

    private init(fd: Int32, options: SSHOptions) {
        self.fd = fd
        self.options = options
    }

    deinit {
        // Normally `close()` already freed the session and closed the socket (the read source's
        // cancel handler does it). This covers a transport abandoned before the loop started.
        guard let session else { return }
        Darwin.shutdown(fd, Int32(SHUT_RDWR))
        libssh2_session_free(session)
        Darwin.close(fd)
    }

    // MARK: - Connection establishment

    /// Resolves, connects, handshakes, verifies the host key and authenticates.
    static func connect(host: String,
                        port: Int,
                        username: String,
                        methods: [AuthMethod],
                        verifier: HostKeyVerifier,
                        options: SSHOptions = SSHOptions()) async throws -> Transport {
        LibSSH2.warmUp()
        let address = try await resolve(host: host, port: port)
        let fd = try connectSocket(to: address, timeout: options.connectTimeout)
        let transport = Transport(fd: fd, options: options)

        try await transport.handshake()
        guard let key = transport.hostKey else {
            await transport.abort()
            throw SSHError.invalidState("handshake completed without a host key")
        }
        guard await verifier.verify(host: host, port: port, key: key) else {
            await transport.abort()
            throw SSHError.hostKeyRejected(key)
        }
        do {
            try await transport.authenticate(username: username, methods: methods)
        } catch {
            await transport.abort()
            throw error
        }
        transport.startLoop()
        return transport
    }

    /// Perform the SSH handshake on the transport queue. Blocks that queue until done.
    private func handshake() async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, any Error>) in
            queue.async { [self] in
                let kbd = KbdIntContext()
                self.kbdIntContext = kbd
                guard let session = libssh2_session_init_ex(nil, nil, nil, Unmanaged.passUnretained(kbd).toOpaque()) else {
                    continuation.resume(throwing: SSHError.invalidState("libssh2_session_init failed"))
                    return
                }
                self.session = session
                libssh2_session_set_blocking(session, 0)
                libssh2_session_banner_set(session, options.banner)
                if ProcessInfo.processInfo.environment["SSHAILER_LIBSSH2_TRACE"] != nil {
                    libssh2_trace(session, ~0)
                }

                do {
                    let rc = try self.runUntilDone(timeout: options.connectTimeout) {
                        libssh2_session_handshake(session, self.fd)
                    }
                    guard rc == 0 else { throw SSHError.sessionError(session, fallback: rc) }
                    var length = 0
                    var type: Int32 = 0
                    if let blob = libssh2_session_hostkey(session, &length, &type), length > 0 {
                        self.hostKey = HostKey(algorithm: HostKey.algorithmName(forType: type),
                                               blob: Data(bytes: blob, count: length))
                    }
                    continuation.resume()
                } catch {
                    continuation.resume(throwing: error)
                }
            }
        }
    }

    /// Tries each method in order. Runs on the transport queue.
    private func authenticate(username: String, methods: [AuthMethod]) async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, any Error>) in
            queue.async { [self] in
                guard let session = self.session else {
                    continuation.resume(throwing: SSHError.invalidState("not connected"))
                    return
                }
                do {
                    try self.performAuthentication(session: session, username: username, methods: methods)
                    continuation.resume()
                } catch {
                    continuation.resume(throwing: error)
                }
            }
        }
    }

    private func performAuthentication(session: OpaquePointer, username: String, methods: [AuthMethod]) throws {
        try username.withCString { userPtr in
            try self.tryAuthentication(session: session, userPtr: userPtr, username: username, methods: methods)
        }
    }

    private func tryAuthentication(session: OpaquePointer, userPtr: UnsafePointer<CChar>, username: String,
                                   methods: [AuthMethod]) throws {
        let userLen = username.utf8.count
        var serverMethods: [String] = []

        // "none" also discovers what the server accepts. In non-blocking mode the call
        // returns NULL on EAGAIN, so it must be driven to completion — otherwise its reply
        // stays in the socket and is mistaken for the answer to the next attempt.
        // `libssh2_userauth_list` hands back `session->userauth_list_data`, which libssh2 still owns
        // and frees in `libssh2_session_free` — copy it, never `libssh2_free` it (double free).
        if let list = try discoverAuthMethods(session, userPtr, UInt32(userLen)) {
            serverMethods = String(cString: list).split(separator: ",").map(String.init)
        } else if libssh2_userauth_authenticated(session) == 1 {
            return // server accepted "none"
        }

        for method in methods {
            let name: String
            switch method {
            case .none: name = "none"
            case .password: name = "password"
            case .publicKey: name = "publickey"
            case .agent: name = "agent"
            case .keyboardInteractive: name = "keyboard-interactive"
            }
            let started = Date()
            do {
                if try self.tryMethod(method, session: session, userPtr: userPtr, username: username, userLen: userLen) {
                    trace("auth: \(name) succeeded in \(Int(Date().timeIntervalSince(started) * 1000)) ms")
                    return
                }
                trace("auth: \(name) failed: \(SSHError.sessionError(session))")
            } catch {
                trace("auth: \(name) error: \(error)")
                throw error
            }
        }
        throw SSHError.authFailed(availableMethods: serverMethods)
    }

    /// Drives `libssh2_userauth_list` to completion. Returns the server's method list, or nil when
    /// the server accepted "none" outright or the probe failed for a non-fatal reason.
    private func discoverAuthMethods(_ session: OpaquePointer, _ userPtr: UnsafePointer<CChar>,
                                     _ userLen: UInt32, timeout: TimeInterval? = nil) throws -> UnsafeMutablePointer<CChar>? {
        let deadline = timeout.map { Date().addingTimeInterval($0) }
        while true {
            if let list = libssh2_userauth_list(session, userPtr, userLen) { return list }
            let code = libssh2_session_last_errno(session)
            if code != LIBSSH2_ERROR_EAGAIN {
                // A dead socket must surface; anything else just means "no list, keep going".
                if code == LIBSSH2_ERROR_SOCKET_DISCONNECT || code == LIBSSH2_ERROR_SOCKET_RECV
                    || code == LIBSSH2_ERROR_SOCKET_SEND || code == LIBSSH2_ERROR_SOCKET_NONE {
                    throw SSHError.sessionError(session, fallback: code)
                }
                trace("auth: method list unavailable: \(SSHError.sessionError(session, fallback: code))")
                return nil
            }
            try waitForSocket(direction: libssh2_session_block_directions(session), deadline: deadline)
        }
    }

    /// Returns true when the method authenticated the session.
    private func tryMethod(_ method: AuthMethod, session: OpaquePointer, userPtr: UnsafePointer<CChar>,
                           username: String, userLen: Int) throws -> Bool {
        switch method {
        case .none:
            return libssh2_userauth_authenticated(session) == 1

        case .password(let secret):
            // Copy the password so the pointer stays valid across EAGAIN retries; wiped below.
            let pw = secret.value
            let pwLen = UInt32(pw.utf8.count)
            let userLen32 = UInt32(userLen)
            guard let pwCopy = strdup(pw) else { throw SSHError.invalidState("out of memory") }
            defer {
                memset(pwCopy, 0, Int(pwLen))
                free(pwCopy)
            }
            let passwordOp: () -> Int32 = {
                libssh2_userauth_password_ex(session, userPtr, userLen32, pwCopy, pwLen, nil)
            }
            let rc = try runUntilDone(passwordOp)
            return rc == 0 && libssh2_userauth_authenticated(session) == 1

        case .publicKey(let material):
            let rc = try authenticateWithKey(session: session, userPtr: userPtr, userLen: userLen, material: material)
            return rc == 0 && libssh2_userauth_authenticated(session) == 1

        case .agent(let socketPath):
            let rc = try authenticateWithAgent(session: session, userPtr: userPtr, userLen: userLen,
                                               username: username, socketPath: socketPath)
            return rc == 0 && libssh2_userauth_authenticated(session) == 1

        case .keyboardInteractive(let handler):
            kbdIntContext?.handler = handler
            defer { kbdIntContext?.handler = nil }
            let userLen32 = UInt32(userLen)
            let kbdOp: () -> Int32 = {
                libssh2_userauth_keyboard_interactive_ex(session, userPtr, userLen32, Self.kbdIntCallback)
            }
            let rc = try runUntilDone(kbdOp)
            if rc == LIBSSH2_ERROR_AUTHENTICATION_FAILED, kbdIntContext?.cancelled == true {
                throw SSHError.keyboardInteractiveCancelled
            }
            return rc == 0 && libssh2_userauth_authenticated(session) == 1
        }
    }

    private func trace(_ message: String) { Log.debug(message) }

    private func authenticateWithKey(session: OpaquePointer, userPtr: UnsafePointer<CChar>, userLen: Int,
                                     material: PrivateKeyMaterial) throws -> Int32 {
        // Stable C buffers for the duration of the (possibly retried) call; zeroed before release.
        guard let privateKey = cCopy(material.privateKey) else { throw SSHError.invalidState("empty private key") }
        let publicKey = material.publicKey.flatMap { cCopy($0) }
        var passphrase: UnsafePointer<CChar>? = nil
        if let secret = material.passphrase, let copy = strdup(secret.value) { passphrase = UnsafePointer(copy) }
        defer {
            privateKey.wipe()
            publicKey?.wipe()
            if let passphrase { free(UnsafeMutableRawPointer(mutating: passphrase)) }
        }
        let session = session, userPtr = userPtr, userLen = userLen
        let pubPtr = publicKey?.pointer, pubLen = publicKey?.count ?? 0
        let privPtr = privateKey.pointer, privLen = privateKey.count
        let keyOp: () -> Int32 = {
            libssh2_userauth_publickey_frommemory(session, userPtr, userLen, pubPtr, pubLen, privPtr, privLen, passphrase)
        }
        return try runUntilDone(keyOp)
    }

    /// A heap copy of bytes addressable as `const char *`.
    private struct CCopy {
        let pointer: UnsafePointer<CChar>
        let count: Int
        let raw: UnsafeMutableRawPointer

        func wipe() {
            memset(raw, 0, count)
            free(raw)
        }
    }

    private func cCopy(_ data: Data) -> CCopy? {
        guard !data.isEmpty, let raw = malloc(data.count) else { return nil }
        data.copyBytes(to: raw.assumingMemoryBound(to: UInt8.self), count: data.count)
        return CCopy(pointer: UnsafePointer(raw.assumingMemoryBound(to: CChar.self)), count: data.count, raw: raw)
    }

    private func authenticateWithAgent(session: OpaquePointer, userPtr: UnsafePointer<CChar>, userLen: Int,
                                       username: String, socketPath: String?) throws -> Int32 {
        guard let agent = libssh2_agent_init(session) else {
            throw SSHError.agent("could not create agent handle")
        }
        defer {
            libssh2_agent_disconnect(agent)
            libssh2_agent_free(agent)
        }
        var previousSocket: String? = nil
        if let socketPath {
            previousSocket = ProcessInfo.processInfo.environment["SSH_AUTH_SOCK"]
            setenv("SSH_AUTH_SOCK", socketPath, 1)
        }
        defer {
            if socketPath != nil {
                if let previousSocket { setenv("SSH_AUTH_SOCK", previousSocket, 1) } else { unsetenv("SSH_AUTH_SOCK") }
            }
        }
        do {
            let rc = try runUntilDone { libssh2_agent_connect(agent) }
            guard rc == 0 else { throw SSHError.agent("connect failed: \(SSHError.sessionError(session, fallback: rc)) (SSH_AUTH_SOCK=\(ProcessInfo.processInfo.environment["SSH_AUTH_SOCK"] ?? "unset"))") }
            let listRC = try runUntilDone { libssh2_agent_list_identities(agent) }
            guard listRC == 0 else { throw SSHError.agent("list identities failed: \(SSHError.sessionError(session, fallback: listRC))") }
        } catch let error as SSHError {
            throw SSHError.agent(error.description)
        }
        var identity: UnsafeMutablePointer<libssh2_agent_publickey>? = nil
        var previous: UnsafeMutablePointer<libssh2_agent_publickey>? = nil
        while libssh2_agent_get_identity(agent, &identity, previous) == 0, let identity {
            let comment = identity.pointee.comment.map { String(cString: $0) } ?? ""
            let rc = try runUntilDone { libssh2_agent_userauth(agent, username, identity) }
            trace("auth: agent identity \"\(comment)\" userauth rc=\(rc)")
            if rc == 0 { return 0 }
            previous = identity
        }
        return LIBSSH2_ERROR_AUTHENTICATION_FAILED
    }

    // MARK: - Event loop

    private func startLoop() {
        queue.async { [self] in
            let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
            source.setEventHandler { [weak self] in self?.readable() }
            source.setCancelHandler { [fd] in Darwin.close(fd) }
            readSource = source
            source.resume()

            libssh2_keepalive_config(session, 1, UInt32(max(1, options.keepAliveInterval)))
            if options.keepAliveInterval > 0 {
                let timer = DispatchSource.makeTimerSource(queue: queue)
                timer.schedule(deadline: .now() + options.keepAliveInterval, repeating: options.keepAliveInterval,
                               leeway: .seconds(1))
                timer.setEventHandler { [weak self] in self?.sendKeepAlive() }
                keepAliveTimer = timer
                timer.resume()
            }
        }
    }

    /// Called whenever the socket has data (or has closed).
    private func readable() {
        guard !closed else { return }
        servicePending()
        readAllChannels()
        servicePending()
        updateWriteTimer()
    }

    private func servicePending() {
        guard !pending.isEmpty else { return }
        for op in pending { op.step() }
        pending.removeAll { $0.isDone }
        if let failure = connectionFailure() {
            transportDidFail(failure)
        }
    }

    /// Detects a dead socket by asking libssh2 for its last error.
    private func connectionFailure() -> SSHError? {
        guard let session else { return SSHError.channelClosed }
        switch libssh2_session_last_errno(session) {
        case LIBSSH2_ERROR_SOCKET_DISCONNECT, LIBSSH2_ERROR_SOCKET_RECV, LIBSSH2_ERROR_SOCKET_SEND, LIBSSH2_ERROR_SOCKET_NONE:
            return SSHError.connect("The connection was closed")
        default:
            return nil
        }
    }

    private func readAllChannels() {
        for (id, record) in channels {
            guard !record.closed else { continue }
            readChannel(id, record)
        }
    }

    private func readChannel(_ id: ChannelID, _ record: ChannelRecord) {
        var buffer = [CChar](repeating: 0, count: Self.readChunk)
        while !record.closed {
            let n = Int(libssh2_channel_read_ex(record.pointer, 0, &buffer, buffer.count))
            if n > 0 {
                record.inbound.append(buffer.withUnsafeBufferPointer {
                    Data(buffer: UnsafeBufferPointer(start: $0.baseAddress!, count: n))
                })
                deliver(to: record)
                if record.inbound.count >= Self.inboundHighWater { break }
            } else if n == 0 {
                break
            } else if n == Int(LIBSSH2_ERROR_EAGAIN) {
                break
            } else {
                let error = SSHError.sessionError(session, fallback: Int32(n))
                if case .connect = error {
                    transportDidFail(error)
                } else {
                    finish(record, error: error)
                }
                break
            }
        }
        if !record.eof, libssh2_channel_eof(record.pointer) == 1 {
            record.eof = true
            deliver(to: record)
        }
    }

    private func deliver(to record: ChannelRecord) {
        while !record.readers.isEmpty {
            if record.inbound.isEmpty {
                if record.eof || record.closed {
                    record.readers.removeFirst().resume(returning: Data())
                } else {
                    break
                }
            } else {
                let count = min(Self.readChunk, record.inbound.count)
                let chunk = record.inbound.prefix(count)
                record.inbound.removeFirst(count)
                record.readers.removeFirst().resume(returning: Data(chunk))
            }
        }
    }

    private func flushChannel(_ record: ChannelRecord) {
        while !record.outbound.isEmpty, !record.closed {
            let n: Int = record.outbound.withUnsafeBytes { raw in
                Int(libssh2_channel_write_ex(record.pointer, 0, raw.bindMemory(to: CChar.self).baseAddress, raw.count))
            }
            if n > 0 {
                record.outbound.removeFirst(n)
            } else if n == Int(LIBSSH2_ERROR_EAGAIN) {
                break
            } else {
                let error = SSHError.sessionError(session, fallback: Int32(n))
                if case .connect = error {
                    transportDidFail(error)
                } else {
                    finish(record, error: error)
                }
                break
            }
        }
        if record.outbound.count < Self.outboundLowWater || record.closed {
            let waiters = record.writers
            record.writers.removeAll()
            for waiter in waiters {
                if let failure = record.failure { waiter.resume(throwing: failure) } else { waiter.resume() }
            }
        }
    }

    /// Marks a channel finished: fails waiters, frees the libssh2 channel.
    private func finish(_ record: ChannelRecord, error: SSHError?) {
        guard !record.closed else { return }
        record.closed = true
        record.failure = error ?? SSHError.channelClosed
        deliver(to: record)
        let readers = record.readers
        record.readers.removeAll()
        let failure = record.failure ?? .channelClosed
        for reader in readers { reader.resume(throwing: failure) }
        let writers = record.writers
        record.writers.removeAll()
        for writer in writers { writer.resume(throwing: failure) }
        record.outbound.removeAll()
        // The LIBSSH2_CHANNEL is gone after this; records with `closed == true` must never be
        // passed to libssh2 again (libssh2 itself never frees a channel implicitly).
        libssh2_channel_free(record.pointer)
    }

    private func transportDidFail(_ error: SSHError) {
        guard !closed else { return }
        closed = true
        stopSources()
        for (_, record) in channels { finish(record, error: error) }
        channels.removeAll()
        let ops = pending
        pending.removeAll()
        for op in ops { op.fail(error) }
        if let session { tearDown(session: session, announce: false) }
        onDisconnect?(error)
    }

    /// Final teardown, on the queue. `libssh2_session_free` returns `EAGAIN` and frees *nothing*
    /// while a channel close is still waiting for the peer's CHANNEL_CLOSE, so the socket is shut
    /// down first: libssh2 then sees the disconnect and settles every pending close at once.
    private func tearDown(session: OpaquePointer, announce: Bool) {
        if announce {
            _ = try? runUntilDone(timeout: 2) {
                libssh2_session_disconnect_ex(session, SSH_DISCONNECT_BY_APPLICATION, "closed by SShailer", "")
            }
        }
        Darwin.shutdown(fd, Int32(SHUT_RDWR))
        _ = try? runUntilDone(timeout: 2) { libssh2_session_free(session) }
        self.session = nil
    }

    private func updateWriteTimer() {
        let wantsWrite = channels.values.contains { !$0.outbound.isEmpty } || wantsOutbound()
        if wantsWrite, !writeTimerRunning {
            let timer = DispatchSource.makeTimerSource(queue: queue)
            timer.schedule(deadline: .now(), repeating: options.writePollInterval, leeway: .milliseconds(2))
            timer.setEventHandler { [weak self] in self?.writableTick() }
            writeTimer = timer
            timer.resume()
            writeTimerRunning = true
        }
    }

    /// True when libssh2's last operation is waiting for the socket to become writable.
    private func wantsOutbound() -> Bool {
        guard let session else { return false }
        return libssh2_session_last_errno(session) == LIBSSH2_ERROR_EAGAIN
            && libssh2_session_block_directions(session) & LIBSSH2_SESSION_BLOCK_OUTBOUND != 0
    }

    private func writableTick() {
        guard !closed else { return }
        for (_, record) in channels where !record.outbound.isEmpty && !record.closed {
            flushChannel(record)
        }
        servicePending()
        let stillWantsWrite = channels.values.contains { !$0.outbound.isEmpty } || wantsOutbound()
        if !stillWantsWrite {
            writeTimer?.cancel()
            writeTimer = nil
            writeTimerRunning = false
        }
    }

    private func sendKeepAlive() {
        guard !closed, let session else { return }
        var seconds: Int32 = 0
        libssh2_keepalive_send(session, &seconds)
        servicePending()
        updateWriteTimer()
    }

    private func stopSources() {
        readSource?.cancel()
        readSource = nil
        writeTimer?.cancel()
        writeTimer = nil
        writeTimerRunning = false
        keepAliveTimer?.cancel()
        keepAliveTimer = nil
    }

    // MARK: - Generic op execution with EAGAIN retry

    /// Runs `op` on the transport queue, retrying whenever it returns `EAGAIN`, and returns its value.
    /// `name` is only used for `SSHAILER_DEBUG` tracing. With `timeout`, an operation that is still
    /// pending when the deadline passes fails with `SSHError.timeout` instead of waiting forever.
    func execute<T>(name: String = "", timeout: TimeInterval? = nil, _ op: @escaping () -> OpResult<T>,
                    onError: @escaping (Int32) -> any Error) async throws -> T {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<T, any Error>) in
            let pending = PendingOperationImpl(op: op, continuation: continuation, onError: onError, name: name)
            queue.async { [self] in
                if closed {
                    pending.fail(SSHError.channelClosed)
                    return
                }
                self.pending.append(pending)
                pending.step()
                self.servicePending()
                self.updateWriteTimer()
                guard let timeout else { return }
                self.queue.asyncAfter(deadline: .now() + timeout) { [weak self, weak pending] in
                    guard let self, let pending, !pending.isDone else { return }
                    self.pending.removeAll { $0 === pending }
                    pending.fail(SSHError.timeout)
                }
            }
        }
    }

    // MARK: - Channel API (queue hops only; value types cross)

    func openSessionChannel(windowSize: UInt32 = 2 * 1024 * 1024, packetSize: UInt32 = 32 * 1024) async throws -> ChannelID {
        try await execute({ [self] in
            guard let channel = libssh2_channel_open_ex(session, "session", 7, windowSize, packetSize, nil, 0) else {
                return .failure(libssh2_session_last_errno(session))
            }
            libssh2_channel_set_blocking(channel, 0)
            let id = ChannelID(nextChannelID)
            nextChannelID += 1
            channels[id] = ChannelRecord(pointer: channel)
            return .success(id)
        }, onError: { [self] rc in SSHError.sessionError(self.session, fallback: rc) })
    }

    func openDirectTCPIP(host: String, port: Int, originHost: String, originPort: Int) async throws -> ChannelID {
        try await execute({ [self] () -> OpResult<ChannelID> in
            guard let channel = host.withCString({ hostPtr in
                originHost.withCString { originPtr in
                    libssh2_channel_direct_tcpip_ex(session, hostPtr, Int32(port), originPtr, Int32(originPort))
                }
            }) else {
                return .failure(libssh2_session_last_errno(session))
            }
            libssh2_channel_set_blocking(channel, 0)
            let id = ChannelID(nextChannelID)
            nextChannelID += 1
            channels[id] = ChannelRecord(pointer: channel)
            return .success(id)
        }, onError: { [self] rc in SSHError.sessionError(self.session, fallback: rc) })
    }

    /// Runs `body` with the channel's `LIBSSH2_CHANNEL` on the queue, driving `EAGAIN` to completion.
    /// Negative results are errors (e.g. `LIBSSH2_ERROR_CHANNEL_REQUEST_DENIED` for a request the server refused).
    func channelPointer(_ id: ChannelID, timeout: TimeInterval? = nil,
                        _ body: @escaping (OpaquePointer) -> Int32) async throws -> Int32 {
        try await execute(timeout: timeout, { [self] () -> OpResult<Int32> in
            guard let record = channels[id], !record.closed else { return .failure(LIBSSH2_ERROR_CHANNEL_CLOSED) }
            return .status(body(record.pointer))
        }, onError: { [self] rc in SSHError.sessionError(self.session, fallback: rc) })
    }

    /// Reads the next chunk. An empty `Data` means EOF.
    func read(_ id: ChannelID) async throws -> Data {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Data, any Error>) in
            queue.async { [self] in
                if closed, channels[id] == nil { continuation.resume(throwing: SSHError.channelClosed); return }
                guard let record = channels[id] else {
                    // Already finished: deliver EOF rather than an error so readers can drain cleanly.
                    continuation.resume(returning: Data())
                    return
                }
                if let failure = record.failure, record.inbound.isEmpty {
                    continuation.resume(throwing: failure)
                    return
                }
                record.readers.append(continuation)
                deliver(to: record)
            }
        }
    }

    /// Buffers `data` for the channel and returns once the buffer is under the high-water mark.
    func write(_ id: ChannelID, _ data: Data) async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, any Error>) in
            queue.async { [self] in
                guard let record = channels[id], !record.closed else {
                    continuation.resume(throwing: SSHError.channelClosed)
                    return
                }
                record.outbound.append(data)
                flushChannel(record)
                if record.closed {
                    continuation.resume(throwing: record.failure ?? SSHError.channelClosed)
                } else if record.outbound.count < Self.outboundHighWater {
                    continuation.resume()
                } else {
                    record.writers.append(continuation)
                }
                updateWriteTimer()
            }
        }
    }

    /// Closes one channel while the connection stays up. EOF and CHANNEL_CLOSE go through the
    /// pending-op machinery so they complete (the peer must answer CHANNEL_CLOSE) and nothing is
    /// left mid-request on the session's shared packet layer. Bounded so a peer that never
    /// answers cannot hang the caller; the channel is then reclaimed at `close()`.
    func closeChannel(_ id: ChannelID) async {
        _ = try? await channelPointer(id, timeout: 5) { libssh2_channel_send_eof($0) }
        _ = try? await channelPointer(id, timeout: 5) { libssh2_channel_close($0) }
        await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
            queue.async { [self] in
                if let record = channels[id], !record.closed { finish(record, error: nil) }
                channels[id] = nil
                servicePending()
                continuation.resume()
            }
        }
    }

    func exitStatus(_ id: ChannelID) async -> Int32? {
        await withCheckedContinuation { (continuation: CheckedContinuation<Int32?, Never>) in
            queue.async { [self] in
                guard let record = channels[id], !record.closed else { continuation.resume(returning: nil); return }
                let status = libssh2_channel_get_exit_status(record.pointer)
                continuation.resume(returning: status >= 0 ? status : nil)
            }
        }
    }

    var isClosed: Bool {
        queue.sync { closed }
    }

    /// Last libssh2 error number. Transport-queue only.
    func lastErrno() -> Int32 {
        session.map { libssh2_session_last_errno($0) } ?? 0
    }

    /// Waits until every channel reaches EOF/closed (used by `exec`).
    func waitForChannelsToDrain() async {
        while !(await channelsAllClosed()) { try? await Task.sleep(for: .milliseconds(20)) }
    }

    /// Waits (bounded) until one channel has seen EOF and its buffers are drained.
    func waitForChannelToDrain(_ id: ChannelID, timeout: TimeInterval = 30) async {
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            if await channelIsDrained(id) { return }
            try? await Task.sleep(for: .milliseconds(20))
        }
    }

    private func channelIsDrained(_ id: ChannelID) async -> Bool {
        await withCheckedContinuation { (continuation: CheckedContinuation<Bool, Never>) in
            queue.async { [self] in
                guard let record = channels[id] else { continuation.resume(returning: true); return }
                continuation.resume(returning: record.closed || (record.eof && record.inbound.isEmpty && record.outbound.isEmpty))
            }
        }
    }

    private func channelsAllClosed() async -> Bool {
        await withCheckedContinuation { (continuation: CheckedContinuation<Bool, Never>) in
            queue.async { [self] in
                continuation.resume(returning: closed || channels.values.allSatisfy { $0.closed || ($0.eof && $0.inbound.isEmpty && $0.outbound.isEmpty) })
            }
        }
    }

    // MARK: - SFTP

    /// Creates the SFTP session. The pointer stays on the transport queue; callers only get an `SFTPClient`.
    func sftpInit() async throws -> SFTPSession {
        let handle: SFTPSession = try await execute({ [self] in
            guard let sftp = libssh2_sftp_init(session) else { return .failure(libssh2_session_last_errno(session)) }
            return .success(SFTPSession(transport: self, pointer: sftp))
        }, onError: { [self] rc in SSHError.sessionError(self.session, fallback: rc) })
        queue.async { [self] in sftpSessions.append(handle) }
        return handle
    }

    func sftpExecute<T>(name: String = "", _ sftp: SFTPSession, _ op: @escaping (OpaquePointer) -> OpResult<T>) async throws -> T {
        try await execute(name: name.isEmpty ? "" : "sftp.\(name)", { () -> OpResult<T> in
            guard let pointer = sftp.pointer else { return .failure(LIBSSH2_ERROR_CHANNEL_CLOSED) }
            return op(pointer)
        }, onError: { [self] rc in
            sftp.pointer.map { SSHError.sftpError($0, fallback: rc) } ?? SSHError.sessionError(self.session, fallback: rc)
        })
    }

    /// Closes the SFTP session (driven to completion; `libssh2_sftp_shutdown` frees the handle
    /// only once it stops returning `EAGAIN`). The SSH connection stays open.
    func sftpShutdown(_ sftp: SFTPSession) async {
        _ = try? await execute(name: "sftp.shutdown", { () -> OpResult<Void> in
            guard let pointer = sftp.pointer else { return .success(()) }
            return .code(libssh2_sftp_shutdown(pointer))
        }, onError: { [self] rc in SSHError.sessionError(self.session, fallback: rc) })
        queue.async { [self] in
            sftp.pointer = nil
            sftpSessions.removeAll { $0 === sftp }
        }
    }

    // MARK: - Close

    func close() async {
        await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
            queue.async { [self] in
                guard !closed else { continuation.resume(); return }
                closed = true
                // With a read source its cancel handler closes the socket; without one (closed before
                // the loop started) nobody would.
                let closeFDHere = readSource == nil
                stopSources()
                // Best effort: tell the peer what we are doing. Replies are never awaited; the socket
                // shutdown in `tearDown` makes every pending close settle immediately instead.
                for sftp in sftpSessions where sftp.pointer != nil {
                    _ = libssh2_sftp_shutdown(sftp.pointer)
                }
                sftpSessions.removeAll()
                for (_, record) in channels where !record.closed {
                    libssh2_channel_send_eof(record.pointer)
                    libssh2_channel_close(record.pointer)
                    finish(record, error: nil)
                }
                channels.removeAll()
                if let session { tearDown(session: session, announce: true) }
                let ops = pending
                pending.removeAll()
                for op in ops { op.fail(SSHError.channelClosed) }
                if closeFDHere { Darwin.close(fd) }
                continuation.resume()
            }
        }
    }

    private func abort() async {
        await close()
    }

    // MARK: - Blocking helpers used only before the loop starts (handshake / auth)

    /// Runs `op` until it stops returning `EAGAIN`, polling the socket in the direction libssh2 asks for.
    private func runUntilDone(timeout: TimeInterval? = nil, _ op: () -> Int32) throws -> Int32 {
        let deadline = timeout.map { Date().addingTimeInterval($0) }
        while true {
            let rc = op()
            if rc != LIBSSH2_ERROR_EAGAIN { return rc }
            let direction = session.map { libssh2_session_block_directions($0) } ?? Int32(LIBSSH2_SESSION_BLOCK_INBOUND)
            try waitForSocket(direction: direction, deadline: deadline)
        }
    }

    private func waitForSocket(direction: Int32, deadline: Date?) throws {
        var descriptor = pollfd(fd: fd, events: Int16(direction), revents: 0)
        let remaining = deadline.map { max(0, $0.timeIntervalSinceNow) }
        let milliseconds: Int32 = remaining.map { Int32(($0 * 1000).rounded(.up)) } ?? -1
        let rc = Darwin.poll(&descriptor, 1, milliseconds)
        if rc < 0 {
            if errno == EINTR { return }
            throw SSHError.connect("poll failed: \(String(cString: strerror(errno)))")
        }
        if rc == 0 { throw SSHError.timeout }
        if descriptor.revents & Int16(POLLNVAL) != 0 { throw SSHError.connect("invalid socket") }
        if descriptor.revents & Int16(POLLERR) != 0 {
            var error: Int32 = 0
            var length = socklen_t(MemoryLayout<Int32>.size)
            getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &length)
            throw SSHError.connect(String(cString: strerror(error)))
        }
    }

    // MARK: - Socket setup

    /// Resolved socket address plus its real length (what `connect()` needs).
    private struct ResolvedAddress: Sendable {
        var storage: sockaddr_storage
        var length: socklen_t
    }

    private static func resolve(host: String, port: Int) async throws -> ResolvedAddress {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<ResolvedAddress, any Error>) in
            DispatchQueue.global(qos: .userInitiated).async {
                var hints = addrinfo()
                hints.ai_family = AF_UNSPEC
                hints.ai_socktype = SOCK_STREAM
                var info: UnsafeMutablePointer<addrinfo>? = nil
                let rc = getaddrinfo(host, String(port), &hints, &info)
                guard rc == 0, let first = info else {
                    continuation.resume(throwing: SSHError.nameResolution(host))
                    return
                }
                defer { freeaddrinfo(info) }
                var storage = sockaddr_storage()
                let length = min(first.pointee.ai_addrlen, socklen_t(MemoryLayout<sockaddr_storage>.size))
                memcpy(&storage, first.pointee.ai_addr, Int(length))
                continuation.resume(returning: ResolvedAddress(storage: storage, length: length))
            }
        }
    }

    private static func connectSocket(to address: ResolvedAddress, timeout: TimeInterval) throws -> Int32 {
        var storage = address.storage
        let family: Int32 = storage.ss_family == AF_INET6 ? PF_INET6 : PF_INET
        let fd = socket(family, SOCK_STREAM, 0)
        guard fd >= 0 else { throw SSHError.connect("socket(): \(String(cString: strerror(errno)))") }

        // Non-blocking for the duration of connect() so we can honour the timeout.
        let flags = fcntl(fd, F_GETFL)
        _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)

        let result: Int32 = withUnsafePointer(to: &storage) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockaddrPtr in
                Darwin.connect(fd, sockaddrPtr, address.length)
            }
        }
        if result < 0 && errno != EINPROGRESS {
            let message = String(cString: strerror(errno))
            Darwin.close(fd)
            throw SSHError.connect(message)
        }
        if result < 0 {
            var descriptor = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
            let rc = Darwin.poll(&descriptor, 1, Int32(timeout * 1000))
            if rc == 0 { Darwin.close(fd); throw SSHError.timeout }
            if rc < 0 { let message = String(cString: strerror(errno)); Darwin.close(fd); throw SSHError.connect(message) }
            var error: Int32 = 0
            var length = socklen_t(MemoryLayout<Int32>.size)
            getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &length)
            if error != 0 { Darwin.close(fd); throw SSHError.connect(String(cString: strerror(error))) }
        }
        // Keep the socket non-blocking: libssh2 runs in non-blocking mode.
        var one: Int32 = 1
        setsockopt(fd, Int32(IPPROTO_TCP), TCP_NODELAY, &one, socklen_t(MemoryLayout<Int32>.size))
        return fd
    }

    // MARK: - Keyboard-interactive callback plumbing

    /// Context handed to libssh2 as the session `abstract`; the C callback reads it back.
    private final class KbdIntContext: @unchecked Sendable {
        var handler: KeyboardInteractiveHandler?
        var cancelled = false
        /// Answers from the previous round, reused if libssh2 re-invokes the callback on an EAGAIN retry.
        var cachedPrompts: [KeyboardInteractivePrompt] = []
        var cachedAnswers: [String]?
    }

    private static let kbdIntCallback: @convention(c) (UnsafePointer<CChar>?, Int32, UnsafePointer<CChar>?, Int32,
                                                       Int32, UnsafePointer<LIBSSH2_USERAUTH_KBDINT_PROMPT>?,
                                                       UnsafeMutablePointer<LIBSSH2_USERAUTH_KBDINT_RESPONSE>?,
                                                       UnsafeMutablePointer<UnsafeMutableRawPointer?>?) -> Void =
    { name, nameLen, instruction, instructionLen, numPrompts, prompts, responses, abstract in
        guard let abstract, let raw = abstract.pointee else { return }
        let context = Unmanaged<KbdIntContext>.fromOpaque(raw).takeUnretainedValue()
        let nameText = name.map { String(cString: $0) } ?? ""
        let instructionText = instruction.map { String(cString: $0) } ?? ""
        let count = Int(numPrompts)
        var parsed: [KeyboardInteractivePrompt] = []
        if let prompts {
            for i in 0..<count {
                let p = prompts[i]
                let text = p.text.map { String(decoding: UnsafeBufferPointer(start: $0, count: p.length), as: UTF8.self) } ?? ""
                parsed.append(KeyboardInteractivePrompt(text: text, echo: p.echo != 0))
            }
        }

        var answers: [String]?
        if parsed == context.cachedPrompts, let cached = context.cachedAnswers {
            answers = cached
        } else {
            guard let handler = context.handler else { return }
            let box = AnswerBox()
            let semaphore = DispatchSemaphore(value: 0)
            Task.detached {
                box.value = await handler(parsed, nameText, instructionText)
                semaphore.signal()
            }
            semaphore.wait()
            answers = box.value
            context.cachedPrompts = parsed
            context.cachedAnswers = answers
            if answers == nil { context.cancelled = true }
        }

        guard let prompts, let responses, let answers else { return }
        for i in 0..<count {
            if i < answers.count {
                let duplicate = strdup(answers[i])
                responses[i].text = duplicate
                responses[i].length = duplicate.map { UInt32(strlen($0)) } ?? 0
            } else {
                responses[i].text = nil
                responses[i].length = 0
            }
        }
    }

    private final class AnswerBox: @unchecked Sendable { var value: [String]? }
}

/// Opaque SFTP handle. The pointer is only touched on the owning transport's queue.
final class SFTPSession: @unchecked Sendable {
    let transport: Transport
    var pointer: OpaquePointer?

    init(transport: Transport, pointer: OpaquePointer) {
        self.transport = transport
        self.pointer = pointer
    }
}
