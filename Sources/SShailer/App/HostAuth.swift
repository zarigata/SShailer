import Core
import Foundation
import SSHCore

/// How a host authenticates, built the same way by every consumer (terminal tabs, SFTP windows).
@MainActor
enum HostAuth {
    /// Secrets to start a connection with (from the vault); the Keychain fills the gaps.
    struct Secrets {
        var password: Secret?
        var passphrase: Secret?

        init(password: Secret? = nil, passphrase: Secret? = nil) {
            self.password = password
            self.passphrase = passphrase
        }
    }

    static func keyPaths(of host: HostProfile) -> [String] {
        host.auth.compactMap { if case .keyFile(let path) = $0 { return path } else { return nil } }
    }

    /// Saved secrets come from the vault (for vault hosts) or the Keychain; a wrong one still gets a prompt.
    static func secrets(for host: HostProfile, overriding with: Secrets) -> Secrets {
        let keyPaths = keyPaths(of: host)
        return Secrets(
            password: with.password ?? (host.auth.contains(.password) ? HostSecrets.get(.password, host: host) : nil),
            // A passphrase is saved per key (fingerprint) and, for older hosts, per host.
            passphrase: with.passphrase
                ?? (keyPaths.isEmpty ? nil
                    : HostSecrets.get(.passphrase, host: host) ?? keyPaths.lazy.compactMap(KeySecrets.passphrase(forFileAt:)).first))
    }

    static func methods(for host: HostProfile, prompts: PromptCenter, secrets: Secrets) -> [AuthMethod] {
        host.auth.compactMap { choice in
            switch choice {
            case .agent:
                return .agent(socketPath: nil)
            case .keyFile(let path):
                let url = URL(fileURLWithPath: (path as NSString).expandingTildeInPath)
                guard let data = try? Data(contentsOf: url) else { return nil }
                return .publicKey(PrivateKeyMaterial(privateKey: data, passphrase: secrets.passphrase))
            case .password:
                return secrets.password.map(AuthMethod.password)
            case .keyboardInteractive:
                return .keyboardInteractive { round, name, instruction in
                    await PromptCenter.answer(round: round, name: name, instruction: instruction, center: prompts)
                }
            }
        }
    }

    static func verifier(prompts: PromptCenter, knownHosts: KnownHostsStore) -> HostKeyVerifier {
        KnownHostsVerifier(store: knownHosts) { host, port, key, match in
            await PromptCenter.confirmHostKey(host: host, port: port, key: key, match: match,
                                              center: prompts, knownHosts: knownHosts)
        }
    }
}
