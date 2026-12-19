import Foundation
import Core
import SSHCore

/// One SSH connection per (host, port, user). Terminal tabs, SFTP and tunnels all lease from here, so
/// opening a second tab on a host costs a channel, not a TCP connection.
actor ConnectionPool {
    struct Key: Hashable, Sendable {
        let host: String
        let port: Int
        let username: String
    }

    private struct Entry {
        let connection: SSHConnection
        var leases: Int
    }

    private var entries: [Key: Entry] = [:]
    /// Connects in flight, so two tabs opened at once share one handshake.
    private var connecting: [Key: Task<SSHConnection, Error>] = [:]
    /// Told when a connection died (port forwards reconnect on that).
    private var onInvalidate: (@Sendable (Key) -> Void)?

    func observeInvalidation(_ handler: @escaping @Sendable (Key) -> Void) {
        onInvalidate = handler
    }

    /// Returns a leased connection. Call `release` once per successful call.
    func acquire(key: Key, auth: [AuthMethod], verifier: HostKeyVerifier, options: SSHOptions) async throws -> SSHConnection {
        if entries[key] != nil {
            entries[key]!.leases += 1
            return entries[key]!.connection
        }
        if let inFlight = connecting[key] {
            let connection = try await inFlight.value
            entries[key]?.leases += 1
            return connection
        }
        let task = Task { try await SSHConnection.connect(host: key.host, port: key.port, username: key.username,
                                                          auth: auth, verifier: verifier, options: options) }
        connecting[key] = task
        defer { connecting[key] = nil }
        let connection = try await task.value
        // A dead transport must not be handed out again; the tabs learn through their shell channels.
        connection.onDisconnect = { [weak self] _ in
            Task { await self?.invalidate(key) }
        }
        entries[key] = Entry(connection: connection, leases: 1)
        return connection
    }

    func release(_ key: Key) {
        guard var entry = entries[key] else { return }
        entry.leases -= 1
        guard entry.leases <= 0 else {
            entries[key] = entry
            return
        }
        entries[key] = nil
        Task { await entry.connection.close() }
    }

    /// Drops a connection that died so the next lease reconnects.
    func invalidate(_ key: Key) {
        guard let entry = entries.removeValue(forKey: key) else { return }
        Task { await entry.connection.close() }
        onInvalidate?(key)
    }

    func closeAll() {
        let all = entries.values.map(\.connection)
        entries.removeAll()
        Task { for connection in all { await connection.close() } }
    }
}
