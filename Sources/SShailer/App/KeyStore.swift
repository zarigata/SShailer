import Core
import Foundation
import KeychainCore
import KeyOps

/// The private keys the app knows: every key file directly inside `~/.ssh` and the app's `Keys`
/// folder, re-read on demand (keys can also appear from outside the app).
@MainActor
@Observable
final class KeyStore {
    /// Where keys are looked for; the first is also where Generate and Import write.
    static var directories: [URL] {
        [URL(fileURLWithPath: NSHomeDirectory() + "/.ssh", isDirectory: true),
         AppData.directory.appendingPathComponent("Keys", isDirectory: true)]
    }

    private(set) var keys: [SSHKey.FileKey] = []

    init() { scan() }

    func scan() {
        keys = Self.directories.flatMap { SSHKey.keys(in: $0) }
            .sorted { $0.url.lastPathComponent.localizedCaseInsensitiveCompare($1.url.lastPathComponent) == .orderedAscending }
    }
}

/// Private key passphrases in the Keychain, keyed by the key's fingerprint: one entry per key, found
/// by every host that uses the key (hosts.json never contains a secret).
enum KeySecrets {
    static let service = "com.sshailer.key"

    static func passphrase(fingerprint: String) -> Secret? {
        try? Keychain.get(service: service, account: fingerprint)
    }

    @discardableResult
    static func set(_ secret: Secret, fingerprint: String) -> Bool {
        (try? Keychain.set(secret, service: service, account: fingerprint)) != nil
    }

    static func forget(fingerprint: String) {
        try? Keychain.delete(service: service, account: fingerprint)
    }

    /// The passphrase saved for the key in `path`.
    static func passphrase(forFileAt path: String) -> Secret? {
        publicInfo(forFileAt: path).flatMap { passphrase(fingerprint: $0.fingerprint) }
    }

    /// Saves the passphrase under the fingerprint of every encrypted key in `paths` that it opens.
    static func remember(_ secret: Secret, keyPaths: [String]) {
        for path in keyPaths {
            guard let data = try? Data(contentsOf: URL(fileURLWithPath: (path as NSString).expandingTildeInPath)),
                  let info = try? SSHKey.inspect(data, passphrase: secret), info.isEncrypted else { continue }
            set(secret, fingerprint: info.fingerprint)
        }
    }

    static func forget(keyPaths: [String]) {
        for path in keyPaths {
            if let info = publicInfo(forFileAt: path) { forget(fingerprint: info.fingerprint) }
        }
    }

    /// The key's public details without asking for a passphrase: from the file when it is readable
    /// (PuTTY, unencrypted), else from the `.pub` sibling.
    private static func publicInfo(forFileAt path: String) -> KeyInfo? {
        let url = URL(fileURLWithPath: (path as NSString).expandingTildeInPath)
        let read = { (url: URL) -> KeyInfo? in (try? Data(contentsOf: url)).flatMap { try? SSHKey.inspect($0) } }
        return read(url) ?? read(URL(fileURLWithPath: url.path + ".pub"))
    }
}
