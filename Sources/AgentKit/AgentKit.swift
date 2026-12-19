import CryptoKit
import Foundation
import Network
import os
import Security

// In-process ssh-agent (draft-miller-ssh-agent): serves identities whose private halves never leave
// the Secure Enclave or memory. Every private-key operation goes through the identity's own gate
// (Touch ID for the Secure Enclave), so a client that can reach the socket still cannot sign silently.

// MARK: - SSH wire encoding (RFC 4251 §5)

extension Data {
    /// Appends an RFC 4251 string: uint32 length followed by the bytes.
    mutating func appendSSHString(_ bytes: Data) {
        Swift.withUnsafeBytes(of: UInt32(bytes.count).bigEndian) { append(contentsOf: $0) }
        append(bytes)
    }

    mutating func appendSSHString(_ text: String) { appendSSHString(Data(text.utf8)) }

    /// Appends an RFC 4251 mpint: unsigned big-endian, no leading zeros, 0x00 in front when the high bit is set.
    mutating func appendSSHMPInt(_ integer: Data) {
        var bytes = Data(integer.drop { $0 == 0 })
        if let first = bytes.first, first & 0x80 != 0 { bytes.insert(0x00, at: 0) }
        appendSSHString(bytes)
    }

    /// First string of a public key blob: the algorithm name, e.g. "ecdsa-sha2-nistp256".
    public var sshAlgorithmName: String? {
        var reader = SSHWireReader(self)
        return (try? reader.string()).flatMap { String(data: $0, encoding: .utf8) }
    }
}

/// Field-by-field reader for SSH wire messages; every read throws instead of running past the end.
struct SSHWireReader {
    private let bytes: [UInt8]
    private var offset = 0

    init(_ data: Data) { bytes = Array(data) }

    mutating func byte() throws -> UInt8 {
        guard offset < bytes.count else { throw AgentError.protocolError("truncated message") }
        defer { offset += 1 }
        return bytes[offset]
    }

    mutating func uint32() throws -> UInt32 {
        guard offset + 4 <= bytes.count else { throw AgentError.protocolError("truncated message") }
        defer { offset += 4 }
        return UInt32(bytes[offset]) << 24 | UInt32(bytes[offset + 1]) << 16 | UInt32(bytes[offset + 2]) << 8 | UInt32(bytes[offset + 3])
    }

    mutating func string() throws -> Data {
        let length = Int(try uint32())
        guard offset + length <= bytes.count else { throw AgentError.protocolError("string runs past the end") }
        defer { offset += length }
        return Data(bytes[offset..<offset + length])
    }
}

public enum AgentError: Error, CustomStringConvertible {
    case protocolError(String)
    case unknownIdentity
    case unavailable(String)

    public var description: String {
        switch self {
        case .protocolError(let detail): return "agent protocol: \(detail)"
        case .unknownIdentity: return "agent: no such identity"
        case .unavailable(let detail): return "agent unavailable: \(detail)"
        }
    }
}

// MARK: - Identities

/// A key the agent serves. `publicKeyBlob` is the SSH wire key; `signature(for:flags:)` returns an SSH
/// signature blob (`string algorithm, string signature`) for `data`, the raw bytes the client asked to sign
/// (its session id followed by the auth request); hashing is the identity's job, as the agent protocol says.
public protocol AgentIdentity: Sendable {
    var comment: String { get }
    var publicKeyBlob: Data { get }
    func signature(for data: Data, flags: UInt32) throws -> Data
}

/// P-256 key held by Security.framework, signed through `SecKey` because the agent receives an
/// SHA-256 digest and CryptoKit offers no way to build a `Digest` from raw bytes.
/// - `init(comment:)`: generated in the Secure Enclave; every signature needs Touch ID (`.userPresence`);
///   the private key cannot be exported and dies with the Mac.
/// - `inMemory(comment:)`: software key that lives in this process only, no prompt (vault keys later).
public final class P256Identity: AgentIdentity, @unchecked Sendable {
    public static var isSecureEnclaveAvailable: Bool { SecureEnclave.isAvailable }

    public let comment: String
    public let isSecureEnclave: Bool
    private let privateKey: SecKey

    /// The enclave key lives for this process only. Persisting it (`kSecAttrIsPermanent`) needs the
    /// `keychain-access-groups` entitlement, which macOS grants only to Apple-issued signing identities
    /// (ad-hoc signing fails with -34018, the entitlement itself gets the process killed); Phase 3 adds
    /// that path once a Developer ID exists.
    public init(comment: String) throws {
        guard SecureEnclave.isAvailable else { throw AgentError.unavailable("Secure Enclave not available") }
        var failure: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(kCFAllocatorDefault, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                                                           [.privateKeyUsage, .userPresence], &failure) else {
            throw failure?.takeRetainedValue() as Error? ?? AgentError.unavailable("could not create access control")
        }
        let attributes: [CFString: Any] = [
            kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits: 256,
            kSecAttrTokenID: kSecAttrTokenIDSecureEnclave,
            kSecPrivateKeyAttrs: [kSecAttrIsPermanent: false, kSecAttrAccessControl: access],
        ]
        guard let privateKey = SecKeyCreateRandomKey(attributes as CFDictionary, &failure) else {
            throw failure?.takeRetainedValue() as Error? ?? AgentError.unavailable("SecKeyCreateRandomKey failed")
        }
        self.privateKey = privateKey
        self.comment = comment
        isSecureEnclave = true
    }

    public static func inMemory(comment: String) throws -> P256Identity {
        let attributes: [CFString: Any] = [kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom, kSecAttrKeySizeInBits: 256]
        var failure: Unmanaged<CFError>?
        guard let privateKey = SecKeyCreateRandomKey(attributes as CFDictionary, &failure) else {
            throw failure?.takeRetainedValue() as Error? ?? AgentError.unavailable("SecKeyCreateRandomKey failed")
        }
        return P256Identity(privateKey: privateKey, comment: comment, isSecureEnclave: false)    }

    private init(privateKey: SecKey, comment: String, isSecureEnclave: Bool) {
        self.privateKey = privateKey
        self.comment = comment
        self.isSecureEnclave = isSecureEnclave
    }

    /// The public half as an uncompressed point, 0x04 || X || Y.
    public var point: Data {
        SecKeyCopyExternalRepresentation(SecKeyCopyPublicKey(privateKey)!, nil)! as Data
    }

    public var publicKeyBlob: Data {
        var blob = Data()
        blob.appendSSHString("ecdsa-sha2-nistp256")
        blob.appendSSHString("nistp256")
        blob.appendSSHString(point)
        return blob
    }

    /// The line to append to a server's `authorized_keys`.
    public var authorizedKeysLine: String {
        "ecdsa-sha2-nistp256 \(publicKeyBlob.base64EncodedString()) \(comment)"
    }

    /// Signs the SHA-256 of `data` (the ecdsa-sha2 algorithm hashes the session-bound request, never the key).
    public func signature(for data: Data, flags: UInt32) throws -> Data {
        let digest = Data(SHA256.hash(data: data))
        var failure: Unmanaged<CFError>?
        guard let der = SecKeyCreateSignature(privateKey, .ecdsaSignatureDigestX962, digest as CFData, &failure) else {
            let error = failure?.takeRetainedValue() as Error?
            throw error ?? AgentError.unavailable("SecKeyCreateSignature failed")
        }
        let raw = try P256.Signing.ECDSASignature(derRepresentation: der as Data).rawRepresentation  // r || s, 32 bytes each
        var fields = Data()
        fields.appendSSHMPInt(raw.prefix(32))
        fields.appendSSHMPInt(raw.dropFirst(32))
        var blob = Data()
        blob.appendSSHString("ecdsa-sha2-nistp256")
        blob.appendSSHString(fields)
        return blob
    }
}

// MARK: - Server

public final class SSHAgentServer: @unchecked Sendable {
    /// Same layout as ssh-agent's launchd socket: a per-user 0700 directory under /tmp.
    public static let defaultSocketPath = "/tmp/sshailer-\(getuid())/agent.sock"
    /// OpenSSH's SSH_MAX_MSG_LEN; anything longer is a malformed client.
    private static let maxMessageLength = 262_144

    private enum Message: UInt8 {
        case failure = 5, success = 6
        case requestIdentities = 11, identitiesAnswer = 12
        case signRequest = 13, signResponse = 14
    }

    public let socketPath: String
    private let identities: [any AgentIdentity]
    private let queue = DispatchQueue(label: "com.sshailer.agent")
    private var listener: NWListener?
    private let log = Logger(subsystem: "com.sshailer.agent", category: "server")

    public init(identities: [any AgentIdentity], socketPath: String = SSHAgentServer.defaultSocketPath) {
        self.identities = identities
        self.socketPath = socketPath
    }

    public func start() async throws {
        try prepareSocketPath()
        let parameters = NWParameters.tcp
        parameters.requiredLocalEndpoint = NWEndpoint.unix(path: socketPath)
        let listener = try NWListener(using: parameters)
        self.listener = listener
        let (states, continuation) = AsyncStream<NWListener.State>.makeStream()
        listener.stateUpdateHandler = { continuation.yield($0) }
        listener.newConnectionHandler = { [weak self] connection in self?.serve(connection) }
        listener.start(queue: queue)
        for await state in states {
            if case .ready = state { break }
            if case .failed(let error) = state { throw error }
            if case .cancelled = state { throw AgentError.unavailable("listener cancelled before it was ready") }
        }
        // NWListener creates the socket world-accessible; only the owner's processes may connect.
        chmod(socketPath, 0o600)
    }

    public func stop() {
        listener?.cancel()
        listener = nil
        // NWListener leaves the socket file behind.
        try? FileManager.default.removeItem(atPath: socketPath)
    }

    /// Creates the private directory and clears a stale socket, refusing if a live agent still owns the path.
    private func prepareSocketPath() throws {
        let directory = (socketPath as NSString).deletingLastPathComponent
        try FileManager.default.createDirectory(atPath: directory, withIntermediateDirectories: true,
                                                attributes: [.posixPermissions: 0o700])
        guard FileManager.default.fileExists(atPath: socketPath) else { return }
        let probe = socket(AF_UNIX, SOCK_STREAM, 0)
        defer { close(probe) }
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        let path = Array(socketPath.utf8CString)
        guard path.count <= MemoryLayout.size(ofValue: address.sun_path) else { throw AgentError.unavailable("socket path too long") }
        withUnsafeMutableBytes(of: &address.sun_path) { buffer in
            for (index, byte) in path.enumerated() { buffer[index] = UInt8(bitPattern: byte) }
        }
        let inUse = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(probe, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) == 0 }
        }
        if inUse { throw AgentError.unavailable("another agent is already listening on \(socketPath)") }
        try FileManager.default.removeItem(atPath: socketPath)
    }

    /// One serial queue per connection: a Touch ID prompt on one socket never stalls the others.
    private func serve(_ connection: NWConnection) {
        let queue = DispatchQueue(label: "com.sshailer.agent.connection")
        connection.start(queue: queue)
        readMessage(connection, on: queue)
    }

    private func readMessage(_ connection: NWConnection, on queue: DispatchQueue) {
        connection.receive(minimumIncompleteLength: 4, maximumLength: 4) { [weak self] header, _, _, _ in
            guard let self, let header, header.count == 4 else { connection.cancel(); return }
            let length = header.withUnsafeBytes { Int(UInt32(bigEndian: $0.loadUnaligned(as: UInt32.self))) }
            // OpenSSH clients open with an empty message to probe for a legacy agent; failure is the expected answer.
            guard length > 0, length <= Self.maxMessageLength else {
                self.send(connection, on: queue, Data([Message.failure.rawValue]))
                return
            }
            connection.receive(minimumIncompleteLength: length, maximumLength: length) { [weak self] body, _, _, _ in
                guard let self, let body, body.count == length else { connection.cancel(); return }
                self.send(connection, on: queue, self.reply(to: body))
            }
        }
    }

    private func send(_ connection: NWConnection, on queue: DispatchQueue, _ body: Data) {
        var framed = Data()
        Swift.withUnsafeBytes(of: UInt32(body.count).bigEndian) { framed.append(contentsOf: $0) }
        framed.append(body)
        connection.send(content: framed, completion: .contentProcessed { [weak self] _ in
            self?.readMessage(connection, on: queue)
        })
    }

    /// Runs on the connection's queue, so an identity may block on its Touch ID prompt.
    private func reply(to message: Data) -> Data {
        var reader = SSHWireReader(message)
        do {
            let type = try reader.byte()
            switch Message(rawValue: type) {
            case .requestIdentities:
                var answer = Data([Message.identitiesAnswer.rawValue])
                Swift.withUnsafeBytes(of: UInt32(identities.count).bigEndian) { answer.append(contentsOf: $0) }
                for identity in identities {
                    answer.appendSSHString(identity.publicKeyBlob)
                    answer.appendSSHString(identity.comment)
                }
                return answer
            case .signRequest:
                let blob = try reader.string()
                let data = try reader.string()
                let flags = try reader.uint32()
                guard let identity = identities.first(where: { $0.publicKeyBlob == blob }) else { throw AgentError.unknownIdentity }
                let started = Date()
                let signature = try identity.signature(for: data, flags: flags)
                log.debug("signed for \(identity.comment, privacy: .public) in \(Int(-started.timeIntervalSinceNow * 1000)) ms")
                var answer = Data([Message.signResponse.rawValue])
                answer.appendSSHString(signature)
                return answer
            case .none:
                throw AgentError.protocolError("unsupported message type \(type)")
            case .failure, .success, .identitiesAnswer, .signResponse:
                throw AgentError.protocolError("client sent a server message (type \(type))")
            }
        } catch {
            log.error("request refused: \(error.localizedDescription, privacy: .public)")
            return Data([Message.failure.rawValue])
        }
    }
}
