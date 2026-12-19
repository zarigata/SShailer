import AppKit
import Core
import Foundation
import KeychainCore
import KeyOps
import Observation
import VaultCore

/// The vault that is open right now, plus the vault files the user opened before. Every change is
/// saved at once, so a pulled-out stick never loses an edit. Locking drops the master key; it also
/// happens by itself when the volume holding the vault disappears or the Mac goes to sleep.
@MainActor
@Observable
final class VaultStore {
    /// Re-assigned after every change (same object), so views that read the open vault render again.
    private(set) var open: Vault?
    private(set) var working = false
    var error: String?
    /// Why the vault locked itself; shown once, cleared on the next unlock.
    private(set) var lockedReason: String?
    /// Paths of vault files the user opened, newest first.
    private(set) var recent: [String]

    private let file = JSONFile(url: AppData.directory.appendingPathComponent("vaults.json"))
    private var monitor: VolumeMonitor?
    private var sleepObserver: NSObjectProtocol?

    init() {
        recent = file.load([String].self) ?? []
    }

    var isOpen: Bool { open != nil }

    // MARK: - Open and close

    func unlock(url: URL, password: Secret) async {
        await opening(url) { try await Vault.open(url: url, password: password) }
    }

    func unlock(url: URL, mnemonic: String) async {
        await opening(url) { try Vault.open(url: url, mnemonic: mnemonic) }
    }

    func create(url: URL, name: String, password: Secret?, mnemonic: String?, kdf: KDFParameters) async {
        await opening(url) { try await Vault.create(url: url, name: name, password: password, mnemonic: mnemonic, kdf: kdf) }
    }

    func lock(reason: String? = nil) {
        guard open != nil else { return }
        open = nil
        monitor = nil
        if let sleepObserver { NSWorkspace.shared.notificationCenter.removeObserver(sleepObserver) }
        sleepObserver = nil
        lockedReason = reason
    }

    func forgetRecent(_ path: String) {
        recent.removeAll { $0 == path }
        try? file.save(recent)
    }

    // MARK: - Changes (each one saves)

    func add(password: Secret, kdf: KDFParameters) async {
        guard let vault = open else { return }
        working = true
        defer { working = false }
        do {
            try await vault.add(password: password, kdf: kdf)
            try vault.save()
            refresh()
        } catch { self.error = "Adding the password failed: \(error)" }
    }

    func add(mnemonic phrase: String) {
        change("Adding the recovery phrase") { try $0.add(mnemonic: phrase) }
    }

    func revokeWrapper(_ type: VaultWrapper.Kind) {
        change("Removing the unlock method") { try $0.revokeWrapper(type) }
    }

    /// Puts the app's hosts into the vault together with their Keychain secrets.
    func addHosts(_ hosts: [HostProfile]) {
        change("Adding hosts") { vault in
            for host in hosts {
                try vault.upsert(VaultHost(profile: host,
                                           password: HostSecrets.get(.password, host: host),
                                           keyPassphrase: HostSecrets.get(.passphrase, host: host)))
            }
        }
    }

    /// Copies the vault's hosts into the app; the vault's version replaces the app's.
    func copyHosts(to store: HostStore) {
        guard let vault = open else { return }
        do {
            for entry in try vault.hosts() {
                store.upsert(entry.profile)
                if let password = entry.password { HostSecrets.set(password, kind: .password, host: entry.profile) }
                if let passphrase = entry.keyPassphrase { HostSecrets.set(passphrase, kind: .passphrase, host: entry.profile) }
            }
        } catch { self.error = "Reading the vault hosts failed: \(error)" }
    }

    /// Puts key files into the vault together with the passphrase saved for each key.
    func addKeys(_ keys: [SSHKey.FileKey]) {
        change("Adding keys") { vault in
            for key in keys where !key.isPPK {
                guard let data = try? Data(contentsOf: key.url) else { continue }
                try vault.upsert(VaultKey(name: key.url.lastPathComponent, privateKey: data,
                                          passphrase: KeySecrets.passphrase(fingerprint: key.info.fingerprint),
                                          publicKeyLine: key.info.publicKeyLine))
            }
        }
    }

    /// Writes a vault key into `~/.ssh`; its passphrase goes to the Keychain.
    func saveKey(_ key: VaultKey) {
        do {
            try SSHKey.write(privateKey: key.privateKey, publicKeyLine: key.publicKeyLine,
                             to: KeyStore.directories[0].appendingPathComponent(key.name))
            if let passphrase = key.passphrase, let info = try? SSHKey.inspect(key.privateKey, passphrase: passphrase) {
                KeySecrets.set(passphrase, fingerprint: info.fingerprint)
            }
        } catch { self.error = "Saving \(key.name) failed: \(error)" }
    }

    // MARK: - Helpers

    private func opening(_ url: URL, _ body: () async throws -> Vault) async {
        working = true
        error = nil
        defer { working = false }
        do {
            open = try await body()
            lockedReason = nil
            remember(url.path)
            startAutoLock()
        } catch { self.error = "\(url.lastPathComponent) did not open: \(error)" }
    }

    private func change(_ what: String, _ body: (Vault) throws -> Void) {
        guard let vault = open else { return }
        do {
            try body(vault)
            try vault.save()
            refresh()
        } catch { self.error = "\(what) failed: \(error)" }
    }

    /// Re-assigns the same vault so views that read it render again.
    private func refresh() {
        if let vault = open { open = vault }
    }

    private func remember(_ path: String) {
        recent.removeAll { $0 == path }
        recent.insert(path, at: 0)
        try? file.save(recent)
    }

    private func startAutoLock() {
        monitor = VolumeMonitor(onUnmount: { [weak self] volume in
            guard let self, let vault = self.open, VolumeMonitor.path(vault.url.path, isOn: volume) else { return }
            self.lock(reason: "The volume with \(vault.url.lastPathComponent) was removed, so the vault is locked.")
        })
        sleepObserver = NSWorkspace.shared.notificationCenter.addObserver(forName: NSWorkspace.willSleepNotification,
                                                                           object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated { self?.lock(reason: "The Mac went to sleep, so the vault is locked.") }
        }
    }
}
