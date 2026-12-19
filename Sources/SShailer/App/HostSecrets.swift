import Core
import Foundation
import KeychainCore

/// Per-host secrets (password, key passphrase) stored in the Keychain, keyed by host id.
/// Hosts.json never contains a secret; deleting a host removes its items.
enum HostSecrets {
    static let service = "com.sshailer.host"

    enum Kind: String {
        case password, passphrase
    }

    static func get(_ kind: Kind, host: HostProfile) -> Secret? {
        try? Keychain.get(service: service, account: account(kind, host))
    }

    /// Returns false when the Keychain refused the item (reported by the caller, never fatal).
    @discardableResult
    static func set(_ secret: Secret, kind: Kind, host: HostProfile) -> Bool {
        do {
            try Keychain.set(secret, service: service, account: account(kind, host))
            return true
        } catch {
            return false
        }
    }

    static func forget(_ kind: Kind, host: HostProfile) {
        try? Keychain.delete(service: service, account: account(kind, host))
    }

    static func forgetAll(host: HostProfile) {
        for kind in [Kind.password, .passphrase] { forget(kind, host: host) }
    }

    private static func account(_ kind: Kind, _ host: HostProfile) -> String {
        "\(host.id.uuidString).\(kind.rawValue)"
    }
}
