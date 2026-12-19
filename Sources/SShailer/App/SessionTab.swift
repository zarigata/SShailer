import AppKit
import Core
import Observation
import SSHCore
import SwiftTerm
import TerminalKit

/// One terminal tab bound to a saved host. Owns its `TerminalView` and the shell session; the SSH
/// connection itself is leased from the `ConnectionPool`.
@MainActor
@Observable
final class SessionTab: Identifiable {
    enum Phase: Equatable {
        case idle
        case connecting
        case connected
        /// The shell ended: the error, or nil for a clean exit.
        case ended(String?)
    }

    let id: UUID
    let host: HostProfile
    let terminal: TerminalView
    let session = SSHTerminalSession()
    private(set) var phase = Phase.idle
    private(set) var title: String

    private let pool: ConnectionPool
    private let prompts: PromptCenter
    private let knownHosts: KnownHostsStore
    private let secrets: (password: Secret?, passphrase: Secret?)
    private var connectTask: Task<Void, Never>?
    private var lease: ConnectionPool.Key?

    init(host: HostProfile, pool: ConnectionPool, prompts: PromptCenter, knownHosts: KnownHostsStore,
         font: NSFont, scrollbackLines: Int, secrets: (password: Secret?, passphrase: Secret?) = (nil, nil)) {
        id = UUID()
        self.host = host
        // Secrets from an unlocked vault (nil for ordinary hosts, which read the Keychain below).
        self.secrets = secrets
        self.pool = pool
        self.prompts = prompts
        self.knownHosts = knownHosts
        title = host.displayName
        var options = TerminalOptions.default
        options.scrollback = scrollbackLines
        terminal = TerminalView(frame: NSRect(x: 0, y: 0, width: 800, height: 500), font: font, options: options)
        terminal.terminalDelegate = session
        session.onTitleChange = { [weak self] newTitle in
            guard let self, !newTitle.isEmpty else { return }
            self.title = newTitle
        }
        session.onDisconnect = { [weak self] error in
            guard let self, self.phase == .connected else { return }
            self.phase = .ended(error.map(Self.describe))
        }
    }

    var isConnected: Bool { phase == .connected }

    /// Connects (or reconnects). Secrets are asked for only when the server demands them, so a host
    /// whose agent key works never shows a password prompt.
    func connect() {
        guard connectTask == nil else { return }
        phase = .connecting
        connectTask = Task {
            await self.establish()
            self.connectTask = nil
        }
    }

    /// Closes the shell and releases the connection lease. The tab and its scrollback stay.
    func disconnect() {
        connectTask?.cancel()
        connectTask = nil
        let lease = self.lease
        self.lease = nil
        Task {
            await session.close()
            if let lease { await pool.release(lease) }
            if phase != .idle { phase = .ended(nil) }
        }
    }

    // MARK: - Connection flow

    private func establish() async {
        // Saved secrets come from the vault (for vault hosts) or the Keychain; a wrong one still gets a prompt below.
        let keyPaths = host.auth.compactMap { if case .keyFile(let path) = $0 { return path } else { return nil } }
        var password: Secret? = secrets.password ?? (host.auth.contains(.password) ? HostSecrets.get(.password, host: host) : nil)
        // A passphrase is saved per key (fingerprint) and, for older hosts, per host.
        var passphrase: Secret? = secrets.passphrase
            ?? (keyPaths.isEmpty ? nil
                : HostSecrets.get(.passphrase, host: host) ?? keyPaths.lazy.compactMap(KeySecrets.passphrase(forFileAt:)).first)
        var askedPassword = false
        var askedPassphrase = false
        // shortcut: a password or passphrase needed mid-handshake costs a second connect (SSHCore takes
        // secrets before the handshake, not when the server rejects). Upgrade to a lazy AuthMethod in
        // SSHCore if the extra round trip ever matters (one local handshake, ~100 ms).
        for _ in 0..<3 {
            do {
                let key = ConnectionPool.Key(host: host.hostname, port: host.port, username: host.username)
                let connection = try await pool.acquire(key: key,
                                                       auth: authMethods(password: password, passphrase: passphrase),
                                                       verifier: makeVerifier(),
                                                       options: SSHOptions())
                if Task.isCancelled {
                    phase = .idle
                    await pool.release(key)
                    return
                }
                lease = key
                let dims = terminal.terminalDimensions
                let shell = try await connection.openShell(cols: dims.cols, rows: dims.rows)
                session.attach(shell, to: terminal)
                phase = .connected
                return
            } catch is CancellationError {
                phase = .idle
                return
            } catch {
                guard let retry = await retryDecision(for: error, askedPassword: askedPassword, askedPassphrase: askedPassphrase) else {
                    phase = .ended(Self.describe(error))
                    return
                }
                switch retry {
                case .password(let secret, let remember):
                    askedPassword = true
                    password = secret
                    if remember { HostSecrets.set(secret, kind: .password, host: host) } else { HostSecrets.forget(.password, host: host) }
                case .passphrase(let secret, let remember):
                    askedPassphrase = true
                    passphrase = secret
                    if remember {
                        HostSecrets.set(secret, kind: .passphrase, host: host)
                        KeySecrets.remember(secret, keyPaths: keyPaths)
                    } else {
                        HostSecrets.forget(.passphrase, host: host)
                        KeySecrets.forget(keyPaths: keyPaths)
                    }
                }
            }
        }
        phase = .ended("Authentication failed.")
    }

    private enum Retry { case password(Secret, remember: Bool), passphrase(Secret, remember: Bool) }

    /// Asks for the one secret that may unblock a failed connect, or nil to give up.
    private func retryDecision(for error: Error, askedPassword: Bool, askedPassphrase: Bool) async -> Retry? {
        // An encrypted key file without a passphrase: libssh2 answers KEYFILE_AUTH_FAILED (-48).
        if case SSHError.libssh2(let code, _) = error, code == -48, !askedPassphrase {
            return await askSecret(title: "Private key passphrase", message: "The private key for \(host.displayName) is encrypted.",
                                   label: "Passphrase").map(Retry.passphrase)
        }
        guard case SSHError.authFailed(let available) = error, !askedPassword,
              host.auth.contains(.password), available.contains("password") else { return nil }
        return await askSecret(title: "Password", message: host.endpoint, label: "Password").map(Retry.password)
    }

    private func askSecret(title: String, message: String, label: String) async -> (secret: Secret, remember: Bool)? {
        await prompts.askSecret(title: title, message: message, label: label, rememberLabel: "Save in Keychain")
    }

    private func authMethods(password: Secret?, passphrase: Secret?) -> [AuthMethod] {
        host.auth.compactMap { choice in
            switch choice {
            case .agent:
                return .agent(socketPath: nil)
            case .keyFile(let path):
                let url = URL(fileURLWithPath: (path as NSString).expandingTildeInPath)
                guard let data = try? Data(contentsOf: url) else { return nil }
                return .publicKey(PrivateKeyMaterial(privateKey: data, passphrase: passphrase))
            case .password:
                return password.map(AuthMethod.password)
            case .keyboardInteractive:
                let prompts = self.prompts
                return .keyboardInteractive { round, name, instruction in
                    await PromptCenter.answer(round: round, name: name, instruction: instruction, center: prompts)
                }
            }
        }
    }

    private func makeVerifier() -> HostKeyVerifier {
        let prompts = self.prompts
        let knownHosts = self.knownHosts
        return KnownHostsVerifier(store: knownHosts) { host, port, key, match in
            await PromptCenter.confirmHostKey(host: host, port: port, key: key, match: match,
                                              center: prompts, knownHosts: knownHosts)
        }
    }

    // MARK: - Errors

    static func describe(_ error: Error) -> String {
        if let sshError = error as? SSHError { return sshError.description }
        return error.localizedDescription
    }
}
