import SwiftUI
import Core
import SwiftTerm
import VaultCore

/// Main window: host sidebar on the left, terminal tabs on the right.
struct MainWindowView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.openWindow) private var openWindow
    @State private var selectedHostID: UUID?
    @State private var editingHost: HostProfile?
    @State private var showingKeys = false
    @State private var showingVaults = false
    @State private var showingForwards = false
    @State private var deletingHost: HostProfile?
    @State private var search = ""
    @State private var quickConnect = ""
    @FocusState private var quickConnectFocused: Bool

    var body: some View {
        @Bindable var model = model
        NavigationSplitView {
            sidebar
                .navigationSplitViewColumnWidth(min: 200, ideal: 240, max: 420)
        } detail: {
            WorkspaceView()
        }
        .sheet(item: $editingHost) { host in
            HostEditorView(host: host)
        }
        .sheet(isPresented: $showingKeys) { KeysView() }
        .sheet(isPresented: $showingVaults) { VaultsView() }
        .sheet(isPresented: $showingForwards) { ForwardsView() }
        .onReceive(NotificationCenter.default.publisher(for: .sshailerLockVault)) { _ in model.vaults.lock() }
        .sheet(item: model.prompts.presentation) { prompt in
            PromptSheet(prompt: prompt)
        }
        .confirmationDialog("Delete “\(deletingHost?.displayName ?? "")”?",
                            isPresented: Binding(get: { deletingHost != nil }, set: { if !$0 { deletingHost = nil } }),
                            titleVisibility: .visible) {
            Button("Delete", role: .destructive) {
                if let host = deletingHost {
                    HostSecrets.forgetAll(host: host)
                    model.hosts.delete(id: host.id)
                    model.refreshForwards()
                }
                deletingHost = nil
            }
        } message: {
            Text("The host is removed from the sidebar. Its entry in known_hosts stays.")
        }
        .onReceive(NotificationCenter.default.publisher(for: .sshailerFocusQuickConnect)) { _ in
            quickConnectFocused = true
        }
        .task {
            model.windowReady()
            model.refreshForwards()
        }
    }

    // MARK: - Sidebar

    private var sidebar: some View {
        VStack(spacing: 0) {
            TextField("Quick Connect: user@host:port", text: $quickConnect)
                .textFieldStyle(.roundedBorder)
                .focused($quickConnectFocused)
                .onSubmit {
                    model.quickConnect(quickConnect)
                    quickConnect = ""
                }
                .padding(8)

            List(selection: $selectedHostID) {
                if !model.vaultHosts.isEmpty {
                    Section("Vault") {
                        ForEach(model.vaultHosts, id: \.profile.id) { entry in
                            HostRow(host: entry.profile)
                                .onTapGesture(count: 2) { connect(entry) }
                                .contextMenu {
                                    Button("Connect") { connect(entry) }
                                    Button("SFTP…") { openWindow(id: "sftp", value: entry.profile.id) }
                                }
                        }
                    }
                }
                ForEach(model.hosts.groups, id: \.name) { group in
                    let hosts = filtered(group.hosts)
                    if !hosts.isEmpty {
                        Section(group.name) {
                            ForEach(hosts) { host in
                                HostRow(host: host)
                                    .tag(host.id)
                                    .onTapGesture(count: 2) { model.connect(to: host) }
                                    .contextMenu {
                                        Button("Connect") { model.connect(to: host) }
                                        Button("SFTP…") { openWindow(id: "sftp", value: host.id) }
                                        Button("Edit…") { editingHost = host }
                                        Divider()
                                        Button("Delete…", role: .destructive) { deletingHost = host }
                                    }
                            }
                        }
                    }
                }
                let keys = model.keys.keys
                if !keys.isEmpty {
                    Section("Keys") {
                        ForEach(keys) { key in
                            VStack(alignment: .leading, spacing: 1) {
                                Text(key.url.lastPathComponent)
                                Text("\(key.info.kind.rawValue) \(key.info.fingerprint)")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            .padding(.vertical, 2)
                            .onTapGesture(count: 2) { showingKeys = true }
                        }
                    }
                }
            }
            .searchable(text: $search, placement: .sidebar, prompt: "Filter hosts")
        }
        .toolbar {
            ToolbarItemGroup(placement: .primaryAction) {
                Button { editingHost = HostProfile() } label: { Image(systemName: "plus") }
                    .help("Add host")
                Button { showingKeys = true } label: { Image(systemName: "key") }
                Button { showingVaults = true } label: { Image(systemName: "lock") }
                    .help("Vaults")
                Button { showingForwards = true } label: { Image(systemName: "arrow.triangle.branch") }
                    .help("Port forwards")
                    .help("Keys")
                Button {
                    if let host = selectedHostID.flatMap({ model.hosts.host(with: $0) }) { model.connect(to: host) }
                } label: { Image(systemName: "bolt.horizontal") }
                .help("Connect")
                .disabled(selectedHostID == nil)
            }
        }
    }

    private func connect(_ entry: VaultHost) {
        model.connect(to: entry.profile, secrets: (entry.password, entry.keyPassphrase))
    }

    private func filtered(_ hosts: [HostProfile]) -> [HostProfile] {
        search.isEmpty ? hosts : model.hosts.search(search)
    }
}

struct HostRow: View {
    let host: HostProfile

    var body: some View {
        VStack(alignment: .leading, spacing: 1) {
            Text(host.displayName)
            Text(host.endpoint)
                .font(.caption)
                .foregroundStyle(.secondary)
        }
        .padding(.vertical, 2)
    }
}
