import Foundation
import libssh2

/// One authenticated SSH connection (= one TCP connection + one SSH session).
/// All channels (shells, exec, SFTP, forwards) are multiplexed over it.
public final class SSHConnection: @unchecked Sendable {
    private let transport: Transport
    public let host: String
    public let port: Int
    public let username: String
    public let hostKey: HostKey

    private init(transport: Transport, host: String, port: Int, username: String, hostKey: HostKey) {
        self.transport = transport
        self.host = host
        self.port = port
        self.username = username
        self.hostKey = hostKey
    }

    /// Called once if the connection dies unexpectedly (nil = closed by us).
    public var onDisconnect: (@Sendable (SSHError?) -> Void)? {
        get { transport.onDisconnect }
        set { transport.onDisconnect = newValue }
    }

    public var isClosed: Bool { transport.isClosed }

    /// Connects, verifies the host key, then tries each auth method in order.
    public static func connect(host: String,
                               port: Int = 22,
                               username: String,
                               auth methods: [AuthMethod],
                               verifier: HostKeyVerifier,
                               options: SSHOptions = SSHOptions()) async throws -> SSHConnection {
        let transport = try await Transport.connect(host: host, port: port, username: username,
                                                    methods: methods, verifier: verifier, options: options)
        guard let key = transport.hostKey else {
            await transport.close()
            throw SSHError.invalidState("no host key after handshake")
        }
        return SSHConnection(transport: transport, host: host, port: port, username: username, hostKey: key)
    }

    // MARK: - Session channels

    /// Opens a PTY + shell. `modes` is the raw terminal-modes string (TTY_OP codes); nil uses server defaults.
    public func openShell(term: String = "xterm-256color",
                          cols: Int = 80,
                          rows: Int = 24,
                          env: [String: String] = [:],
                          modes: Data? = nil) async throws -> SSHChannel {
        let channel = try await openSessionChannel()
        do {
            for (name, value) in env {
                // Best effort like the OpenSSH client: servers only accept names listed in AcceptEnv,
                // and a refused variable must not make the session unopenable.
                do {
                    _ = try await transport.channelPointer(channel) { pointer in
                        libssh2_channel_setenv_ex(pointer, name, UInt32(name.utf8.count), value, UInt32(value.utf8.count))
                    }
                } catch {
                    Log.debug("setenv \(name) refused: \(error)")
                }
            }
            _ = try await requestPTY(on: channel, term: term, cols: cols, rows: rows, modes: modes)
            _ = try await transport.channelPointer(channel) { libssh2_channel_process_startup($0, "shell", 5, nil, 0) }
            return SSHChannel(id: channel, transport: transport)
        } catch {
            await transport.closeChannel(channel)
            throw error
        }
    }

    /// Runs a command without a PTY. Read its output from the returned channel.
    public func exec(_ command: String) async throws -> SSHChannel {
        let channel = try await openSessionChannel()
        do {
            _ = try await transport.channelPointer(channel) { pointer in
                libssh2_channel_process_startup(pointer, "exec", 4, command, UInt32(command.utf8.count))
            }
            return SSHChannel(id: channel, transport: transport)
        } catch {
            await transport.closeChannel(channel)
            throw error
        }
    }

    /// Runs a command under a PTY (for sudo/sudo-like prompts and interactive programs).
    public func execWithPTY(_ command: String, term: String = "xterm-256color", cols: Int = 80, rows: Int = 24) async throws -> SSHChannel {
        let channel = try await openSessionChannel()
        do {
            _ = try await requestPTY(on: channel, term: term, cols: cols, rows: rows, modes: nil)
            _ = try await transport.channelPointer(channel) { pointer in
                libssh2_channel_process_startup(pointer, "exec", 4, command, UInt32(command.utf8.count))
            }
            return SSHChannel(id: channel, transport: transport)
        } catch {
            await transport.closeChannel(channel)
            throw error
        }
    }

    /// Run a command and capture (stdout+stderr, exit status).
    public func run(_ command: String) async throws -> (output: Data, exitStatus: Int32?) {
        let channel = try await exec(command)
        let output = try await channel.readToEnd()
        return (output, await channel.finish())
    }

    public func openSFTP() async throws -> SFTPClient {
        let session = try await transport.sftpInit()
        return SFTPClient(transport: transport, session: session)
    }

    /// Direct TCP/IP forwarding: the returned channel is a byte stream to `host:port` via the server.
    public func openDirectTCPIP(host: String, port: Int, originHost: String = "127.0.0.1", originPort: Int = 0) async throws -> SSHChannel {
        let channel = try await transport.openDirectTCPIP(host: host, port: port, originHost: originHost, originPort: originPort)
        return SSHChannel(id: channel, transport: transport)
    }

    public func close() async {
        await transport.close()
    }

    // MARK: - Helpers

    private func openSessionChannel() async throws -> ChannelID {
        try await transport.openSessionChannel()
    }

    private func requestPTY(on channel: ChannelID, term: String, cols: Int, rows: Int, modes: Data?) async throws {
        _ = try await transport.channelPointer(channel) { pointer in
            term.withCString { termPtr in
                let rc: Int32
                if let modes {
                    rc = modes.withUnsafeBytes { raw in
                        libssh2_channel_request_pty_ex(pointer, termPtr, UInt32(term.utf8.count),
                                                       raw.bindMemory(to: CChar.self).baseAddress, UInt32(raw.count),
                                                       Int32(cols), Int32(rows), 0, 0)
                    }
                } else {
                    rc = libssh2_channel_request_pty_ex(pointer, termPtr, UInt32(term.utf8.count), nil, 0,
                                                        Int32(cols), Int32(rows), 0, 0)
                }
                return rc
            }
        }
    }
}
