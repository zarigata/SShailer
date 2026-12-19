import Foundation

/// A secret value that never renders itself in logs, dumps, or string interpolation.
public struct Secret: Sendable, Hashable {
    public var value: String

    public init(_ value: String) { self.value = value }

    public static var empty: Secret { Secret("") }

    public var description: String { "••••••" }
    public var debugDescription: String { "Secret(••••••)" }
}

/// Private key material held in memory (never written to disk by SSHCore).
public struct PrivateKeyMaterial: Sendable {
    /// OpenSSH, PEM or PKCS#8 encoded private key bytes. PuTTY `.ppk` must be converted first.
    public var privateKey: Data
    /// Optional public key blob/base64. When nil, libssh2 derives it from the private key.
    public var publicKey: Data?
    /// Passphrase for encrypted private keys.
    public var passphrase: Secret?

    public init(privateKey: Data, publicKey: Data? = nil, passphrase: Secret? = nil) {
        self.privateKey = privateKey
        self.publicKey = publicKey
        self.passphrase = passphrase
    }
}

/// One prompt from a keyboard-interactive (2FA / PAM) authentication round.
public struct KeyboardInteractivePrompt: Sendable, Hashable {
    public let text: String
    /// True when the answer may be shown (e.g. a username); false for one-time codes.
    public let echo: Bool

    public init(text: String, echo: Bool) {
        self.text = text
        self.echo = echo
    }
}

/// Returns one answer per prompt, or nil to cancel.
public typealias KeyboardInteractiveHandler = @Sendable (_ prompts: [KeyboardInteractivePrompt],
                                                         _ name: String, _ instruction: String) async -> [String]?

/// Authentication methods, tried in order until one succeeds.
public enum AuthMethod: Sendable {
    case none
    case password(Secret)
    case publicKey(PrivateKeyMaterial)
    /// Uses an ssh-agent. `socketPath` overrides `SSH_AUTH_SOCK` (used by SShailer's built-in agent).
    case agent(socketPath: String?)
    case keyboardInteractive(KeyboardInteractiveHandler)
}

/// Tunables for a connection.
public struct SSHOptions: Sendable {
    public var connectTimeout: TimeInterval = 15
    public var keepAliveInterval: TimeInterval = 30
    public var banner: String = "SSH-2.0-SShailer_0.1"
    /// How often the transport checks whether libssh2 wants to write (only while data is pending).
    public var writePollInterval: TimeInterval = 0.01

    public init() {}
}
