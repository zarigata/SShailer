import Foundation

/// One port forward of a host, in the shape `ssh -L` / `ssh -D` uses.
public struct ForwardRule: Codable, Hashable, Sendable, Identifiable {
    public enum Kind: String, Codable, Sendable, CaseIterable {
        /// Local listener → `direct-tcpip` to a fixed host:port through the server.
        case local
        /// Local SOCKS5 listener; each CONNECT becomes a `direct-tcpip` channel.
        case dynamic

        public var label: String {
            switch self {
            case .local: "Local"
            case .dynamic: "SOCKS5"
            }
        }
    }

    public var id: UUID
    public var kind: Kind
    /// Address the listener binds to. Empty, `0.0.0.0` or `::` listen on every interface.
    public var bindHost: String
    /// Local port; 0 picks a free port.
    public var localPort: Int
    /// Destination as the server resolves it (local forwards only).
    public var targetHost: String
    public var targetPort: Int
    public var enabled: Bool

    public init(id: UUID = UUID(), kind: Kind = .local, bindHost: String = "127.0.0.1", localPort: Int = 0,
                targetHost: String = "", targetPort: Int = 80, enabled: Bool = true) {
        self.id = id
        self.kind = kind
        self.bindHost = bindHost
        self.localPort = localPort
        self.targetHost = targetHost
        self.targetPort = targetPort
        self.enabled = enabled
    }

    /// "8080 → host:80" or "1080 (SOCKS5)".
    public var summary: String {
        kind == .local ? "\(localPort) → \(targetHost):\(targetPort)" : "\(localPort) (SOCKS5)"
    }

    /// The equivalent line for an OpenSSH config `Host` block.
    public var configLine: String {
        let bind = bindHost.isEmpty ? "" : "\(bindHost):"
        return kind == .local
            ? "LocalForward \(bind)\(localPort) \(targetHost):\(targetPort)"
            : "DynamicForward \(bind)\(localPort)"
    }
}
