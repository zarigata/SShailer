import AppKit
import Core
import Observation
import SSHCore
import SwiftTerm
import VaultCore

/// The whole app state: hosts, settings, open tabs, prompts, and the one connection pool.
@MainActor
@Observable
final class AppModel {
    let hosts: HostStore
    let keys = KeyStore()
    let vaults = VaultStore()
    let settings: SettingsStore
    let prompts = PromptCenter()
    let pool = ConnectionPool()
    let knownHosts: KnownHostsStore
    let forwards: ForwardManager
    private(set) var tabs: [SessionTab] = []
    var selectedTabID: UUID?

    /// `--self-test` or `--launch-check`: the main window runs the check and exits instead of serving the user.
    let testMode: String?

    init() {
        hosts = HostStore()
        settings = SettingsStore()
        // Test modes never touch the user's real known_hosts.
        testMode = CommandLine.arguments.first { $0 == "--self-test" || $0 == "--launch-check" }
        let knownHostsPath = testMode == nil
            ? settings.value.knownHostsPath
            : AppData.directory.appendingPathComponent("known_hosts").path
        knownHosts = KnownHostsStore(path: (knownHostsPath as NSString).expandingTildeInPath)
        forwards = ForwardManager(pool: pool, prompts: prompts, knownHosts: knownHosts)
        restoreTabs()
    }

    /// Brings the port forward listeners in line with the saved hosts.
    func refreshForwards() {
        guard testMode == nil else { return }
        forwards.apply(hosts: hosts.hosts)
    }

    var selectedTab: SessionTab? { tabs.first { $0.id == selectedTabID } }

    /// Opens a new tab for the host and connects it.
    @discardableResult
    func connect(to profile: HostProfile, secrets: (password: Secret?, passphrase: Secret?) = (nil, nil)) -> SessionTab {
        let tab = openTab(for: profile, secrets: secrets)
        tab.connect()
        return tab
    }

    /// Quick Connect input (`user@host[:port]`): a tab without saving the host.
    func quickConnect(_ text: String) {
        let profile = HostProfile(quickConnect: text, defaultUsername: settings.value.defaultUsername)
        guard !profile.hostname.isEmpty else { return }
        connect(to: profile)
    }

    func disconnect(_ id: UUID) {
        tabs.first { $0.id == id }?.disconnect()
    }

    func closeTab(_ id: UUID) {
        guard let index = tabs.firstIndex(where: { $0.id == id }) else { return }
        tabs[index].disconnect()
        tabs.remove(at: index)
        if selectedTabID == id {
            selectedTabID = tabs.indices.contains(index) ? tabs[index].id : tabs.last?.id
        }
        persistOpenTabs()
    }

    func selectTab(_ id: UUID) {
        selectedTabID = id
    }

    /// Applies the current font and theme to a tab's terminal (called when the view updates).
    func applyAppearance(to terminal: TerminalView) {
        let s = settings.value
        terminal.font = NSFont(name: s.fontName, size: s.fontSize) ?? NSFont.monospacedSystemFont(ofSize: s.fontSize, weight: .regular)
        TerminalTheme.named(s.theme).apply(to: terminal)
    }

    // MARK: - Helpers

    /// Opens a new tab for the host without connecting.
    /// Hosts in the open vault, for the sidebar's Vault section.
    var vaultHosts: [VaultHost] {
        (try? vaults.open?.hosts()) ?? []
    }

    @discardableResult
    func openTab(for profile: HostProfile, secrets: (password: Secret?, passphrase: Secret?) = (nil, nil)) -> SessionTab {
        let s = settings.value
        let font = NSFont(name: s.fontName, size: s.fontSize) ?? NSFont.monospacedSystemFont(ofSize: s.fontSize, weight: .regular)
        let tab = SessionTab(host: profile, pool: pool, prompts: prompts, knownHosts: knownHosts,
                             font: font, scrollbackLines: s.scrollbackLines, secrets: secrets)
        TerminalTheme.named(s.theme).apply(to: tab.terminal)
        tab.onConnected = { [weak self] in self?.refreshForwards() }
        tabs.append(tab)
        selectedTabID = tab.id
        persistOpenTabs()
        return tab
    }

    /// Tabs that were open at quit come back as idle tabs (never an automatic connection to a server).
    private func restoreTabs() {
        guard settings.value.reopenTabs,
              let ids = UserDefaults.standard.stringArray(forKey: "openTabs") else { return }
        for id in ids {
            guard let uuid = UUID(uuidString: id), let host = hosts.host(with: uuid) else { continue }
            _ = openTab(for: host)
        }
        selectedTabID = tabs.last?.id
    }

    private func persistOpenTabs() {
        UserDefaults.standard.set(tabs.map { $0.host.id.uuidString }, forKey: "openTabs")
    }
}
