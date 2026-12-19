import Foundation

/// How one host authenticates. Tried in the order the user chose; the first that succeeds wins.
public enum AuthChoice: Codable, Hashable, Sendable, Identifiable {
    /// Any key in the user's ssh-agent (`SSH_AUTH_SOCK`) or SShailer's built-in agent.
    case agent
    /// A private key file on disk (OpenSSH, PEM or PKCS#8). The passphrase is asked for when needed.
    case keyFile(path: String)
    /// A password, asked for on connect (saved in the Keychain once Phase 3 lands).
    case password
    /// Keyboard-interactive (PAM / 2FA): the server's prompts are shown as they arrive.
    case keyboardInteractive

    public var id: String {
        switch self {
        case .agent: "agent"
        case .keyFile(let path): "key:\(path)"
        case .password: "password"
        case .keyboardInteractive: "keyboard-interactive"
        }
    }

    public var label: String {
        switch self {
        case .agent: "SSH agent"
        case .keyFile: "Private key file"
        case .password: "Password"
        case .keyboardInteractive: "Keyboard-interactive"
        }
    }

    /// Every method in its default order.
    public static let all: [AuthChoice] = [.agent, .keyFile(path: ""), .password, .keyboardInteractive]
}

/// A saved host. The record shape is the vault record shape (id, updatedAt, tombstone), so hosts can
/// later live in a `.ssvlt` vault without a migration.
public struct HostProfile: Codable, Identifiable, Hashable, Sendable {
    public var id: UUID
    public var name: String
    public var hostname: String
    public var port: Int
    public var username: String
    public var auth: [AuthChoice]
    public var group: String
    public var tags: [String]
    public var notes: String
    public var updatedAt: Date
    public var deletedAt: Date?
    /// Port forwards; nil in files written before forwards existed.
    private var storedForwards: [ForwardRule]?

    public var forwards: [ForwardRule] {
        get { storedForwards ?? [] }
        set { storedForwards = newValue }
    }

    public init(id: UUID = UUID(),
                name: String = "",
                hostname: String = "",
                port: Int = 22,
                username: String = "",
                auth: [AuthChoice] = [.agent, .password, .keyboardInteractive],
                group: String = "",
                tags: [String] = [],
                notes: String = "",
                forwards: [ForwardRule] = [],
                updatedAt: Date = .now,
                deletedAt: Date? = nil) {
        self.id = id
        self.name = name
        self.hostname = hostname
        self.port = port
        self.username = username
        self.auth = auth
        self.group = group
        self.tags = tags
        self.notes = notes
        self.storedForwards = forwards
        self.updatedAt = updatedAt
        self.deletedAt = deletedAt
    }

    private enum CodingKeys: String, CodingKey {
        case id, name, hostname, port, username, auth, group, tags, notes, updatedAt, deletedAt
        case storedForwards = "forwards"
    }

    /// Name, or `user@host` when the name is empty.
    public var displayName: String {
        name.isEmpty ? "\(username)@\(hostname)" : name
    }

    public var isDeleted: Bool { deletedAt != nil }

    /// `user@host` with the port when it is not 22, for status lines and window titles.
    public var endpoint: String {
        port == 22 ? "\(username)@\(hostname)" : "\(username)@\(hostname):\(port)"
    }

    /// Parses Quick Connect input: `host`, `user@host`, `host:2222`, `user@host:2222`, `[v6host]:2222`.
    /// IPv6 literals must be bracketed; a bare `::1` is taken as a hostname without a port.
    public init(quickConnect input: String, defaultUsername: String) {
        var text = input.trimmingCharacters(in: .whitespacesAndNewlines)
        var username = defaultUsername
        var port = 22
        if let at = text.lastIndex(of: "@") {
            username = String(text[..<at])
            text = String(text[text.index(after: at)...])
        }
        if text.hasPrefix("[") {
            if let close = text.firstIndex(of: "]") {
                let rest = text[text.index(after: close)...]
                if rest.hasPrefix(":"), let p = Int(rest.dropFirst()) { port = p }
                text = String(text[text.index(after: text.startIndex)..<close])
            }
        } else if let colon = text.lastIndex(of: ":"), text.filter({ $0 == ":" }).count == 1 {
            if let p = Int(text[text.index(after: colon)...]) {
                port = p
                text = String(text[..<colon])
            }
        }
        self.init(name: "", hostname: text, port: port, username: username)
    }

    /// How long a deleted host stays in the file (as a tombstone) before it is purged.
    public static let tombstoneRetention: TimeInterval = 30 * 24 * 3600
}
