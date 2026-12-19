import AppKit
import Core
import SSHCore
import SwiftUI
import UniformTypeIdentifiers

/// Body of an SFTP window: finds the host (saved, or in the open vault) and starts the session.
struct SFTPWindowView: View {
    @Environment(AppModel.self) private var model
    let hostID: UUID?

    var body: some View {
        if let entry = hostID.flatMap({ id in model.vaultHosts.first { $0.profile.id == id } }) {
            SFTPBrowserView(host: entry.profile, secrets: .init(password: entry.password, passphrase: entry.keyPassphrase))
        } else if let host = hostID.flatMap(model.hosts.host(with:)) {
            SFTPBrowserView(host: host)
        } else {
            ContentUnavailableView("Host removed", systemImage: "externaldrive.badge.exclamationmark",
                                   description: Text("The host this window was opened for no longer exists."))
        }
    }
}

/// One remote folder: path bar, listing, the usual file operations, upload by button or drag.
struct SFTPBrowserView: View {
    @Environment(AppModel.self) private var model
    let host: HostProfile
    let secrets: HostAuth.Secrets
    @State private var session: SFTPSession?
    @State private var location = ""
    @State private var selection: String?
    @State private var naming: Naming?
    @State private var permissions: SFTPEntry?
    @State private var deleting: SFTPEntry?
    @State private var dropTargeted = false

    init(host: HostProfile, secrets: HostAuth.Secrets = HostAuth.Secrets()) {
        self.host = host
        self.secrets = secrets
    }

    var body: some View {
        Group {
            if let session { content(session) } else { ProgressView().controlSize(.large) }
        }
        .frame(minWidth: 560, minHeight: 360)
        .task {
            let session = SFTPSession(host: host, secrets: secrets, pool: model.pool, prompts: model.prompts, knownHosts: model.knownHosts)
            self.session = session
            await session.start()
        }
        .onDisappear { session?.close() }
    }

    // MARK: - Layout

    private func content(_ session: SFTPSession) -> some View {
        VStack(spacing: 0) {
            HStack(spacing: 6) {
                Button { Task { await session.goBack() } } label: { Image(systemName: "chevron.left") }
                    .disabled(!session.canGoBack).help("Back")
                Button { Task { await session.goUp() } } label: { Image(systemName: "arrow.up") }
                    .disabled(session.phase != .connected || session.path == "/").help("Parent folder")
                Button { Task { await session.goHome() } } label: { Image(systemName: "house") }
                    .disabled(session.phase != .connected).help("Home folder")
                TextField("Path", text: $location)
                    .textFieldStyle(.roundedBorder)
                    .disabled(session.phase != .connected)
                    .onSubmit { Task { await session.navigate(to: location) } }
                Button { Task { await session.refresh() } } label: { Image(systemName: "arrow.clockwise") }
                    .disabled(session.phase != .connected).help("Refresh")
            }
            .padding(6)
            Divider()
            listing(session)
            Divider()
            HStack {
                Text(session.status ?? "\(session.visibleEntries.count) items")
                Spacer()
            }
            .font(.caption)
            .foregroundStyle(.secondary)
            .padding(.horizontal, 8)
            .frame(height: 20)
        }
        .navigationTitle("\(host.displayName) — SFTP")
        .toolbar { toolbar(session) }
        .onChange(of: session.path) { _, new in location = new }
        .sheet(item: $naming) { NamingSheet(naming: $0) }
        .sheet(isPresented: Binding(get: { permissions != nil }, set: { if !$0 { permissions = nil } })) {
            if let entry = permissions {
                PermissionsSheet(entry: entry) { mode in Task { await session.chmod(entry, mode: mode) } }
            }
        }
        .confirmationDialog("Delete “\(deleting?.filename ?? "")”?",
                            isPresented: Binding(get: { deleting != nil }, set: { if !$0 { deleting = nil } }),
                            titleVisibility: .visible) {
            Button("Delete", role: .destructive) {
                if let entry = deleting { Task { await session.delete(entry) } }
                deleting = nil
            }
        } message: {
            Text("A folder is deleted with everything in it. This cannot be undone.")
        }
    }

    @ViewBuilder
    private func listing(_ session: SFTPSession) -> some View {
        switch session.phase {
        case .idle, .connecting:
            ProgressView("Connecting to \(host.endpoint)…")
                .frame(maxWidth: .infinity, maxHeight: .infinity)
        case .ended(let reason):
            VStack(spacing: 12) {
                Text(reason ?? "Disconnected").foregroundStyle(.secondary)
                Button("Reconnect") { Task { await session.start() } }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        case .connected:
            List(selection: $selection) {
                ForEach(session.visibleEntries, id: \.filename) { entry in row(entry, session) }
            }
            .overlay {
                if session.visibleEntries.isEmpty {
                    ContentUnavailableView(session.showHidden ? "Empty folder" : "Nothing here",
                                           systemImage: "folder",
                                           description: session.showHidden ? nil : Text("Hidden files are not shown."))
                }
            }
            .overlay {
                if dropTargeted {
                    RoundedRectangle(cornerRadius: 8)
                        .strokeBorder(Color.accentColor, style: StrokeStyle(lineWidth: 3, dash: [6]))
                        .padding(8)
                }
            }
            .onDrop(of: [.fileURL], isTargeted: $dropTargeted) { handleDrop($0, session) }
        }
    }

    private func row(_ entry: SFTPEntry, _ session: SFTPSession) -> some View {
        HStack(spacing: 8) {
            Image(systemName: entry.attributes.isDirectory ? "folder" : "doc")
                .foregroundStyle(entry.attributes.isDirectory ? Color.accentColor : Color.secondary)
                .frame(width: 18)
            VStack(alignment: .leading, spacing: 1) {
                Text(entry.filename + (entry.attributes.isSymbolicLink ? " ↗" : ""))
                Text(detail(entry)).font(.caption).foregroundStyle(.secondary)
            }
            Spacer()
        }
        .padding(.vertical, 2)
        .tag(entry.filename)
        .contentShape(Rectangle())
        .onTapGesture(count: 2) { Task { await session.enter(entry) } }
        .contextMenu {
            Button("Open") { Task { await session.enter(entry) } }
            Divider()
            Button("Rename…") { naming = Naming(title: "Rename", initial: entry.filename) { await session.rename(entry, to: $0) } }
            Button("Permissions…") { permissions = entry }
            Divider()
            Button("Delete…", role: .destructive) { deleting = entry }
        }
    }

    @ToolbarContentBuilder
    private func toolbar(_ session: SFTPSession) -> some ToolbarContent {
        ToolbarItemGroup(placement: .primaryAction) {
            Button { upload(session) } label: { Image(systemName: "square.and.arrow.up") }
                .disabled(session.phase != .connected).help("Upload files to this folder")
            Button { download(session) } label: { Image(systemName: "square.and.arrow.down") }
                .disabled(selected(session) == nil).help("Download to a chosen place")
            Menu {
                Button("New Folder") { naming = Naming(title: "New folder", initial: "") { await session.mkdir(name: $0) } }
                Button("Rename…") {
                    if let entry = selected(session) {
                        naming = Naming(title: "Rename", initial: entry.filename) { await session.rename(entry, to: $0) }
                    }
                }
                .disabled(selected(session) == nil)
                Button("Permissions…") { permissions = selected(session) }
                    .disabled(selected(session) == nil)
                Divider()
                Button("Delete…", role: .destructive) { deleting = selected(session) }
                    .disabled(selected(session) == nil)
                Divider()
                Toggle("Show hidden files", isOn: Binding(get: { session.showHidden }, set: { session.showHidden = $0 }))
            } label: {
                Image(systemName: "ellipsis.circle")
            }
            .help("More actions")
        }
    }

    // MARK: - Actions

    private func selected(_ session: SFTPSession) -> SFTPEntry? {
        session.visibleEntries.first { $0.filename == selection }
    }

    private func upload(_ session: SFTPSession) {
        let panel = NSOpenPanel()
        panel.allowsMultipleSelection = true
        panel.canChooseDirectories = false
        panel.message = "Upload to \(session.path)"
        guard panel.runModal() == .OK else { return }
        Task { for url in panel.urls { await session.upload(url) } }
    }

    private func download(_ session: SFTPSession) {
        guard let entry = selected(session) else { return }
        let panel = NSSavePanel()
        panel.nameFieldStringValue = entry.filename
        guard panel.runModal() == .OK, let url = panel.url else { return }
        Task { await session.download(entry, to: url) }
    }

    /// Files dropped on the listing upload into the folder shown.
    private func handleDrop(_ providers: [NSItemProvider], _ session: SFTPSession) -> Bool {
        let files = providers.filter { $0.hasItemConformingToTypeIdentifier(UTType.fileURL.identifier) }
        for provider in files {
            Task {
                if let url = await droppedFileURL(provider) { await session.upload(url) }
            }
        }
        return !files.isEmpty
    }

    /// Finder hands over the file URL as `Data` (sometimes as `URL`).
    private func droppedFileURL(_ provider: NSItemProvider) async -> URL? {
        await withCheckedContinuation { continuation in
            provider.loadItem(forTypeIdentifier: UTType.fileURL.identifier, options: nil) { item, _ in
                switch item {
                case let url as URL: continuation.resume(returning: url)
                case let data as Data: continuation.resume(returning: URL(dataRepresentation: data, relativeTo: nil))
                default: continuation.resume(returning: nil)
                }
            }
        }
    }

    private func detail(_ entry: SFTPEntry) -> String {
        var parts = [String(entry.attributes.permissionString)]
        if !entry.attributes.isDirectory, let size = entry.attributes.size {
            parts.append(ByteCountFormatter.string(fromByteCount: Int64(size), countStyle: .file))
        }
        if let date = entry.attributes.modifiedTime {
            parts.append(date.formatted(date: .abbreviated, time: .shortened))
        }
        return parts.joined(separator: "  ·  ")
    }
}

/// A one-line question: the new folder name, or the new file name.
private struct Naming: Identifiable {
    let id = UUID()
    let title: String
    let initial: String
    let action: (String) async -> Void
}

private struct NamingSheet: View {
    let naming: Naming
    @Environment(\.dismiss) private var dismiss
    @State private var text = ""

    var body: some View {
        VStack(spacing: 16) {
            TextField(naming.title, text: $text)
                .frame(width: 320)
            HStack {
                Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
                Button("OK", action: confirm).keyboardShortcut(.return, modifiers: []).disabled(text.isEmpty)
            }
        }
        .padding(24)
        .onAppear { text = naming.initial }
    }

    private func confirm() {
        let action = naming.action, value = text
        dismiss()
        Task { await action(value) }
    }
}

/// chmod in octal (644, 755 …).
private struct PermissionsSheet: View {
    let entry: SFTPEntry
    let apply: (UInt32) -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var octal = ""

    private var mode: UInt32? { octal.count <= 4 ? UInt32(octal, radix: 8) : nil }

    var body: some View {
        VStack(spacing: 16) {
            Text("Permissions for \(entry.filename)")
            HStack(spacing: 8) {
                TextField("644", text: $octal)
                    .frame(width: 80)
                Text(entry.attributes.permissionString)
                    .font(.system(.body, design: .monospaced))
                    .foregroundStyle(.secondary)
            }
            HStack {
                Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Apply") {
                    if let mode { apply(mode) }
                    dismiss()
                }
                .keyboardShortcut(.return, modifiers: [])
                .disabled(mode == nil)
            }
        }
        .padding(24)
        .onAppear { octal = String(entry.attributes.permissionBits, radix: 8) }
    }
}
