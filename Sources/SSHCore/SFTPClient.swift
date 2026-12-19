import Foundation
import libssh2

/// File metadata as reported by the SFTP server. Missing fields are nil (server didn't send them).
public struct SFTPAttributes: Sendable, Hashable {
    /// Which fields the server actually sent (`LIBSSH2_SFTP_ATTR_*` bits).
    public var flags: UInt
    public var size: UInt64?
    public var uid: UInt32?
    public var gid: UInt32?
    /// Full `st_mode` including the file-type bits, as reported by the server.
    public var permissions: UInt32?
    public var accessTime: Date?
    public var modifiedTime: Date?

    init(_ attrs: LIBSSH2_SFTP_ATTRIBUTES) {
        flags = attrs.flags
        if attrs.flags & UInt(LIBSSH2_SFTP_ATTR_SIZE) != 0 { size = attrs.filesize }
        if attrs.flags & UInt(LIBSSH2_SFTP_ATTR_UIDGID) != 0 {
            uid = UInt32(truncatingIfNeeded: attrs.uid)
            gid = UInt32(truncatingIfNeeded: attrs.gid)
        }
        if attrs.flags & UInt(LIBSSH2_SFTP_ATTR_PERMISSIONS) != 0 { permissions = UInt32(truncatingIfNeeded: attrs.permissions) }
        if attrs.flags & UInt(LIBSSH2_SFTP_ATTR_ACMODTIME) != 0 {
            accessTime = Date(timeIntervalSince1970: TimeInterval(attrs.atime))
            modifiedTime = Date(timeIntervalSince1970: TimeInterval(attrs.mtime))
        }
    }

    private static let typeMask: UInt32 = 0o170000
    public var isDirectory: Bool { (permissions ?? 0) & Self.typeMask == 0o040000 }
    public var isRegularFile: Bool { (permissions ?? 0) & Self.typeMask == 0o100000 }
    public var isSymbolicLink: Bool { (permissions ?? 0) & Self.typeMask == 0o120000 }
    /// Permission bits only (type bits stripped), e.g. `0o755`.
    public var permissionBits: UInt32 { (permissions ?? 0) & 0o7777 }

    /// "drwxr-xr-x" style rendering for browsers.
    public var permissionString: String {
        guard let p = permissions else { return "----------" }
        let type: Character = isDirectory ? "d" : isSymbolicLink ? "l" : "-"
        var result = String(type)
        for shift in stride(from: 6, through: 0, by: -3) {
            let bits = (p >> UInt32(shift)) & 0o7
            result += bits & 4 != 0 ? "r" : "-"
            result += bits & 2 != 0 ? "w" : "-"
            result += bits & 1 != 0 ? "x" : "-"
        }
        return result
    }
}

/// One directory entry.
public struct SFTPEntry: Sendable, Hashable {
    public let filename: String
    public let longName: String
    public let attributes: SFTPAttributes
}

private func decodeUTF8(_ buffer: [UInt8], count: Int) -> String {
    String(decoding: buffer.prefix(count), as: UTF8.self)
}

/// An open remote file. The pointer is only touched on the transport queue.
public final class SFTPFile: @unchecked Sendable {
    private let transport: Transport
    private let session: SFTPSession
    private var pointer: OpaquePointer?
    private let writable: Bool
    public let chunkSize: Int

    init(transport: Transport, session: SFTPSession, pointer: OpaquePointer, chunkSize: Int, writable: Bool) {
        self.transport = transport
        self.session = session
        self.pointer = pointer
        self.chunkSize = chunkSize
        self.writable = writable
    }

    /// Next chunk; empty `Data` means EOF.
    public func read() async throws -> Data {
        try await transport.sftpExecute(session) { [self] _ -> OpResult<Data> in
            guard let pointer else { return .failure(LIBSSH2_ERROR_CHANNEL_CLOSED) }
            var buffer = [UInt8](repeating: 0, count: chunkSize)
            let n: Int = buffer.withUnsafeMutableBytes { raw in
                Int(libssh2_sftp_read(pointer, raw.bindMemory(to: CChar.self).baseAddress, raw.count))
            }
            if n > 0 { return .success(Data(buffer.prefix(n))) }
            if n == 0 { return .success(Data()) }
            return .failure(Int32(n))
        }
    }

    /// Writes all of `data` (loops until the server has accepted every byte).
    public func write(_ data: Data) async throws {
        var offset = 0
        while offset < data.count {
            let written: Int = try await transport.sftpExecute(session) { [self] _ -> OpResult<Int> in
                guard let pointer else { return .failure(LIBSSH2_ERROR_CHANNEL_CLOSED) }
                let n: Int = data.withUnsafeBytes { raw in
                    Int(libssh2_sftp_write(pointer, raw.bindMemory(to: CChar.self).baseAddress! + offset, raw.count - offset))
                }
                return n >= 0 ? .success(n) : .failure(Int32(n))
            }
            offset += written
        }
    }

    public func seek(to offset: UInt64) async throws {
        _ = try await transport.sftpExecute(session) { [self] _ -> OpResult<Void> in
            guard let pointer else { return .failure(LIBSSH2_ERROR_CHANNEL_CLOSED) }
            libssh2_sftp_seek64(pointer, offset)
            return .success(())
        }
    }

    public var attributes: SFTPAttributes? {
        get async {
            try? await transport.sftpExecute(session) { [self] _ -> OpResult<SFTPAttributes> in
                guard let pointer else { return .failure(LIBSSH2_ERROR_CHANNEL_CLOSED) }
                var attrs = LIBSSH2_SFTP_ATTRIBUTES()
                let rc = libssh2_sftp_fstat_ex(pointer, &attrs, 0)
                return rc == 0 ? .success(SFTPAttributes(attrs)) : .failure(rc)
            }
        }
    }

    /// Flushes a file opened for writing (when the server supports the extension) and closes the
    /// handle. Each step is driven to completion so a half-sent request never leaks into the next one.
    public func close() async {
        guard let pointer else { return }
        if writable {
            _ = try? await transport.sftpExecute(session) { _ in .code(libssh2_sftp_fsync(pointer)) }
        }
        _ = try? await transport.sftpExecute(session) { _ in .code(libssh2_sftp_close_handle(pointer)) }
        self.pointer = nil
    }
}

/// SFTP client multiplexed over an `SSHConnection`'s single transport.
public final class SFTPClient: @unchecked Sendable {
    private let transport: Transport
    private let session: SFTPSession
    public var chunkSize: Int = 64 * 1024

    init(transport: Transport, session: SFTPSession) {
        self.transport = transport
        self.session = session
    }

    public var isConnected: Bool { session.pointer != nil }

    // MARK: - Metadata

    public func stat(_ path: String, followSymlinks: Bool = true) async throws -> SFTPAttributes {
        try await transport.sftpExecute(name: "stat", session) { sftp -> OpResult<SFTPAttributes> in
            var attrs = LIBSSH2_SFTP_ATTRIBUTES()
            let rc = libssh2_sftp_stat_ex(sftp, path, UInt32(path.utf8.count),
                                          followSymlinks ? LIBSSH2_SFTP_STAT : LIBSSH2_SFTP_LSTAT, &attrs)
            return rc == 0 ? .success(SFTPAttributes(attrs)) : .failure(rc)
        }
    }

    public func exists(_ path: String) async -> Bool {
        (try? await stat(path)) != nil
    }

    public func list(_ path: String = ".") async throws -> [SFTPEntry] {
        let directory: OpaquePointer = try await transport.sftpExecute(name: "opendir", session) { [self] sftp -> OpResult<OpaquePointer> in
            guard let dir = libssh2_sftp_open_ex(sftp, path, UInt32(path.utf8.count), 0, 0, LIBSSH2_SFTP_OPENDIR) else {
                return .failure(transport.lastErrno())
            }
            return .success(dir)
        }
        do {
            let entries = try await readDirectory(directory)
            await closeHandle(directory)
            return entries
        } catch {
            await closeHandle(directory)
            throw error
        }
    }

    private func closeHandle(_ handle: OpaquePointer) async {
        _ = try? await transport.sftpExecute(session) { _ in .code(libssh2_sftp_close_handle(handle)) }
    }

    private func readDirectory(_ handle: OpaquePointer) async throws -> [SFTPEntry] {
        var entries: [SFTPEntry] = []
        while true {
            // One closure may consume several `readdir` results: "." and ".." are skipped
            // without ending the listing. nil = end of directory.
            let entry: (name: String, longName: String, attrs: SFTPAttributes)? = try await transport.sftpExecute(name: "readdir", session) { _ -> OpResult<(String, String, SFTPAttributes)?> in
                var buffer = [UInt8](repeating: 0, count: 4096)
                var longEntry = [UInt8](repeating: 0, count: 4096)
                while true {
                    var attrs = LIBSSH2_SFTP_ATTRIBUTES()
                    let rc: Int = buffer.withUnsafeMutableBytes { nameRaw in
                        longEntry.withUnsafeMutableBytes { longRaw in
                            Int(libssh2_sftp_readdir_ex(handle,
                                                        nameRaw.bindMemory(to: CChar.self).baseAddress, nameRaw.count,
                                                        longRaw.bindMemory(to: CChar.self).baseAddress, longRaw.count,
                                                        &attrs))
                        }
                    }
                    if rc < 0 { return .failure(Int32(rc)) }
                    if rc == 0 { return .success(nil) }
                    let name = decodeUTF8(buffer, count: rc)
                    if name == "." || name == ".." { continue }
                    let longName = String(decoding: longEntry.prefix { $0 != 0 }, as: UTF8.self)
                    return .success((name, longName, SFTPAttributes(attrs)))
                }
            }
            guard let entry else { return entries }
            entries.append(SFTPEntry(filename: entry.name, longName: entry.longName, attributes: entry.attrs))
        }
    }

    public func mkdir(_ path: String, mode: UInt32 = 0o755) async throws {
        _ = try await transport.sftpExecute(session) { sftp in
            .code(libssh2_sftp_mkdir_ex(sftp, path, UInt32(path.utf8.count), Int(mode)))
        }
    }

    public func rmdir(_ path: String) async throws {
        _ = try await transport.sftpExecute(session) { sftp in
            .code(libssh2_sftp_rmdir_ex(sftp, path, UInt32(path.utf8.count)))
        }
    }

    public func rename(_ from: String, to: String, overwrite: Bool = false) async throws {
        _ = try await transport.sftpExecute(session) { sftp in
            let flags: Int = overwrite ? Int(LIBSSH2_SFTP_RENAME_OVERWRITE | LIBSSH2_SFTP_RENAME_NATIVE) : 0
            return .code(libssh2_sftp_rename_ex(sftp, from, UInt32(from.utf8.count), to, UInt32(to.utf8.count), flags))
        }
    }

    public func remove(_ path: String) async throws {
        _ = try await transport.sftpExecute(session) { sftp in
            .code(libssh2_sftp_unlink_ex(sftp, path, UInt32(path.utf8.count)))
        }
    }

    public func chmod(_ path: String, mode: UInt32) async throws {
        _ = try await transport.sftpExecute(session) { sftp in
            var attrs = LIBSSH2_SFTP_ATTRIBUTES()
            attrs.flags = UInt(LIBSSH2_SFTP_ATTR_PERMISSIONS)
            attrs.permissions = UInt(mode)
            return .code(libssh2_sftp_stat_ex(sftp, path, UInt32(path.utf8.count), LIBSSH2_SFTP_SETSTAT, &attrs))
        }
    }

    public func symlink(_ target: String, at linkPath: String) async throws {
        _ = try await transport.sftpExecute(session) { sftp -> OpResult<Void> in
            target.withCString { targetPtr in
                // libssh2 declares the link path mutable because the same call doubles as
                // readlink/realpath's output buffer; libssh2 copies it while building the packet.
                guard let linkCopy = strdup(linkPath) else { return .failure(LIBSSH2_ERROR_ALLOC) }
                defer { free(linkCopy) }
                return .code(libssh2_sftp_symlink_ex(sftp, targetPtr, UInt32(target.utf8.count),
                                                     linkCopy, UInt32(linkPath.utf8.count),
                                                     Int32(LIBSSH2_SFTP_SYMLINK)))
            }
        }
    }

    public func readLink(_ path: String) async throws -> String {
        try await transport.sftpExecute(session) { sftp -> OpResult<String> in
            var buffer = [UInt8](repeating: 0, count: 4096)
            let rc: Int = buffer.withUnsafeMutableBytes { raw in
                Int(libssh2_sftp_symlink_ex(sftp, path, UInt32(path.utf8.count),
                                            raw.bindMemory(to: CChar.self).baseAddress, UInt32(raw.count), Int32(LIBSSH2_SFTP_READLINK)))
            }
            return rc >= 0 ? .success(decodeUTF8(buffer, count: rc)) : .failure(Int32(rc))
        }
    }

    public func realPath(_ path: String) async throws -> String {
        try await transport.sftpExecute(session) { sftp -> OpResult<String> in
            var buffer = [UInt8](repeating: 0, count: 4096)
            let rc: Int = buffer.withUnsafeMutableBytes { raw in
                Int(libssh2_sftp_symlink_ex(sftp, path, UInt32(path.utf8.count),
                                            raw.bindMemory(to: CChar.self).baseAddress, UInt32(raw.count), Int32(LIBSSH2_SFTP_REALPATH)))
            }
            return rc >= 0 ? .success(decodeUTF8(buffer, count: rc)) : .failure(Int32(rc))
        }
    }

    // MARK: - Files

    public func openRead(_ path: String) async throws -> SFTPFile {
        let handle = try await openHandle(name: "open-read", path, flags: LIBSSH2_FXF_READ, mode: 0)
        return SFTPFile(transport: transport, session: session, pointer: handle, chunkSize: chunkSize, writable: false)
    }

    public func openWrite(_ path: String, mode: UInt32 = 0o644, append: Bool = false) async throws -> SFTPFile {
        let flags: Int32 = LIBSSH2_FXF_WRITE | LIBSSH2_FXF_CREAT | (append ? LIBSSH2_FXF_APPEND : LIBSSH2_FXF_TRUNC)
        let handle = try await openHandle(name: "open-write", path, flags: flags, mode: mode)
        return SFTPFile(transport: transport, session: session, pointer: handle, chunkSize: chunkSize, writable: true)
    }

    private func openHandle(name: String, _ path: String, flags: Int32, mode: UInt32) async throws -> OpaquePointer {
        try await transport.sftpExecute(name: "open", session) { [self] sftp -> OpResult<OpaquePointer> in
            guard let handle = libssh2_sftp_open_ex(sftp, path, UInt32(path.utf8.count), UInt(flags), Int(mode), LIBSSH2_SFTP_OPENFILE) else {
                return .failure(transport.lastErrno())
            }
            return .success(handle)
        }
    }

    /// Reads a whole (small) file into memory.
    public func read(_ path: String) async throws -> Data {
        let file = try await openRead(path)
        defer { Task { await file.close() } }
        var result = Data()
        while true {
            let chunk = try await file.read()
            if chunk.isEmpty { return result }
            result.append(chunk)
        }
    }

    /// Writes a whole (small) file from memory.
    public func write(_ path: String, data: Data, mode: UInt32 = 0o644) async throws {
        let file = try await openWrite(path, mode: mode)
        do {
            try await file.write(data)
            await file.close()
        } catch {
            await file.close()
            throw error
        }
    }

    /// Downloads to a local file in chunks. `progress` gets (bytesDone, totalOrNil).
    public func download(_ remotePath: String, to localURL: URL,
                         progress: (@Sendable (UInt64, UInt64?) -> Void)? = nil) async throws {
        let file = try await openRead(remotePath)
        defer { Task { await file.close() } }
        let total = await file.attributes?.size
        try FileManager.default.createDirectory(at: localURL.deletingLastPathComponent(), withIntermediateDirectories: true)
        guard FileManager.default.createFile(atPath: localURL.path(percentEncoded: false), contents: nil),
              let output = FileHandle(forWritingAtPath: localURL.path(percentEncoded: false)) else {
            throw SSHError.invalidState("cannot open \(localURL.path(percentEncoded: false)) for writing")
        }
        defer { try? output.close() }
        var done: UInt64 = 0
        while true {
            let chunk = try await file.read()
            if chunk.isEmpty { break }
            try output.write(contentsOf: chunk)
            done += UInt64(chunk.count)
            progress?(done, total)
        }
    }

    /// Uploads a local file in chunks.
    public func upload(from localURL: URL, to remotePath: String, mode: UInt32 = 0o644,
                       progress: (@Sendable (UInt64, UInt64?) -> Void)? = nil) async throws {
        let attributes = try FileManager.default.attributesOfItem(atPath: localURL.path(percentEncoded: false))
        let total = (attributes[.size] as? NSNumber)?.uint64Value
        guard let input = FileHandle(forReadingAtPath: localURL.path(percentEncoded: false)) else {
            throw SSHError.invalidState("cannot open \(localURL.path(percentEncoded: false)) for reading")
        }
        defer { try? input.close() }
        let file = try await openWrite(remotePath, mode: mode)
        do {
            var done: UInt64 = 0
            while true {
                let chunk = input.readData(ofLength: chunkSize * 4)
                if chunk.isEmpty { break }
                try await file.write(chunk)
                done += UInt64(chunk.count)
                progress?(done, total)
            }
            await file.close()
        } catch {
            await file.close()
            throw error
        }
    }

    /// Closes the SFTP session (the SSH connection stays open).
    public func close() async {
        await transport.sftpShutdown(session)
    }
}
