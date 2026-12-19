import Core
import SSHCore

extension PromptCenter {
    /// Maps one keyboard-interactive round (PAM / 2FA) to a prompt sheet; nil cancels the authentication.
    @MainActor
    static func answer(round: [KeyboardInteractivePrompt], name: String, instruction: String,
                       center: PromptCenter) async -> [String]? {
        let fields = round.map { PromptField(label: $0.text.isEmpty ? "Answer" : $0.text, secure: !$0.echo) }
        return await center.ask(title: name.isEmpty ? "Two-factor authentication" : name, message: instruction, fields: fields)
    }

    /// Asks the user to trust an unknown host key (TOFU), or to accept a changed one, which may be an attack.
    @MainActor
    static func confirmHostKey(host: String, port: Int, key: HostKey, match: KnownHostsStore.Match,
                               center: PromptCenter, knownHosts: KnownHostsStore) async -> Bool {
        let fingerprint = key.fingerprint
        switch match {
        case .match:
            return true
        case .mismatch:
            let trusted = await center.ask(
                title: "Host key changed: \(host)",
                message: "Someone may be intercepting this connection. Continue only if the server was reinstalled or re-keyed on purpose.\n\nNew \(key.algorithm) key: \(fingerprint)",
                fields: [], confirmLabel: "Trust the new key") != nil
            if trusted { knownHosts.add(host: host, port: port, key: key) }
            return trusted
        case .notFound:
            let trusted = await center.ask(
                title: "Unknown host: \(host)",
                message: "\(host) presents a \(key.algorithm) key:\n\(fingerprint)\n\nCompare it with the copy the server administrator published. Continuing trusts this key from now on.",
                fields: [], confirmLabel: "Trust and connect") != nil
            if trusted { knownHosts.add(host: host, port: port, key: key) }
            return trusted
        }
    }
}
