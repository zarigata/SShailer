import Foundation
import libssh2

/// One multiplexed channel on an `SSHConnection`. Shell, exec, and TCP-forward channels all use this type.
///
/// Reads return an empty `Data` exactly once at EOF, then throw `SSHError.channelClosed`.
public final class SSHChannel: @unchecked Sendable {
    public let id: ChannelID
    let transport: Transport

    init(id: ChannelID, transport: Transport) {
        self.id = id
        self.transport = transport
    }

    /// Next chunk of stdout/stderr (stderr is interleaved unless `separateStderr` was requested). Empty = EOF.
    public func read() async throws -> Data {
        try await transport.read(id)
    }

    public func write(_ data: Data) async throws {
        try await transport.write(id, data)
    }

    public func write(_ text: String) async throws {
        try await write(Data(text.utf8))
    }

    /// Convenience: reads until EOF and returns everything.
    public func readToEnd() async throws -> Data {
        var result = Data()
        while true {
            let chunk = try await read()
            if chunk.isEmpty { return result }
            result.append(chunk)
        }
    }

    /// Signals that we will not send more data (Ctrl-D at the protocol level).
    public func sendEOF() async throws {
        _ = try await transport.channelPointer(id) { libssh2_channel_send_eof($0) }
    }

    /// Resizes the PTY (COLS x ROWS, optional pixel size).
    public func resize(cols: Int, rows: Int, pixelWidth: Int = 0, pixelHeight: Int = 0) async throws {
        _ = try await transport.channelPointer(id) {
            libssh2_channel_request_pty_size_ex($0, Int32(cols), Int32(rows), Int32(pixelWidth), Int32(pixelHeight))
        }
    }

    /// Sends a signal (e.g. "INT", "TERM") to the remote process when the server supports it.
    public func signal(_ name: String) async throws {
        _ = try await transport.channelPointer(id) { libssh2_channel_signal_ex($0, name, name.utf8.count) }
    }

    /// Exit status once the remote side has closed; nil before that or when none was provided.
    public var exitStatus: Int32? {
        get async { await transport.exitStatus(id) }
    }

    /// True once the remote side signalled EOF.
    public var isEOF: Bool {
        get async { (try? await transport.channelPointer(id) { libssh2_channel_eof($0) }) == 1 }
    }

    /// Closes the channel. Safe to call more than once.
    public func close() async {
        await transport.closeChannel(id)
    }

    /// Sends EOF and waits (bounded) for the remote process to finish; returns the exit status when available.
    public func finish() async -> Int32? {
        try? await sendEOF()
        await transport.waitForChannelToDrain(id)
        let status = await exitStatus
        await close()
        return status
    }
}
