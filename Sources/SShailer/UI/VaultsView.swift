import AppKit
import Core
import KeyOps
import SwiftUI
import UniformTypeIdentifiers
import VaultCore

/// Wraps a vault file URL so a sheet can be presented for it.
private struct VaultLocation: Identifiable {
    let url: URL
    var id: String { url.path }
}

/// The vault manager: open or create a `.ssvlt` file (typically on a USB stick), then move hosts
/// and keys in and out of it while it is unlocked.
struct VaultsView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var unlocking: VaultLocation?
    @State private var creating: VaultLocation?
    @State private var addingPassword = false
    @State private var newPhrase: String?

    var body: some View {
        NavigationStack {
            Group {
                if let vault = model.vaults.open { unlocked(vault) } else { locked }
            }
            .navigationTitle("Vaults")
            .toolbar {
                ToolbarItemGroup(placement: .primaryAction) {
                    if model.vaults.isOpen {
                        Button("Lock") { model.vaults.lock() }
                        Button("Done") { dismiss() }
                    }
                }
            }
            .sheet(item: $unlocking) { UnlockVaultView(url: $0.url) }
            .sheet(item: $creating) { NewVaultView(url: $0.url) }
            .sheet(isPresented: $addingPassword) { AddVaultPasswordView() }
            .alert("Recovery phrase", isPresented: Binding(get: { newPhrase != nil }, set: { if !$0 { newPhrase = nil } })) {
                Button("Copy") { if let newPhrase { copyToPasteboard(newPhrase) } }
                Button("OK", role: .cancel) {}
            } message: {
                Text("Write these 24 words down and keep them offline. The vault opens with the password or with this phrase; this is the only time it is shown.\n\n\(newPhrase ?? "")")
            }
        }
        .frame(minWidth: 620, minHeight: 440)
    }

    // MARK: - Locked

    private var locked: some View {
        List {
            if let reason = model.vaults.lockedReason {
                Text(reason)
            }
            if let error = model.vaults.error {
                Text(error).foregroundStyle(.red)
            }
            if !model.vaults.recent.isEmpty {
                Section("Recent vaults") {
                    ForEach(model.vaults.recent, id: \.self) { path in
                        HStack {
                            Text(path).lineLimit(1).truncationMode(.middle)
                            Spacer()
                            Button("Open…") { unlocking = VaultLocation(url: URL(fileURLWithPath: path)) }
                        }
                        .contextMenu {
                            Button("Remove from list") { model.vaults.forgetRecent(path) }
                        }
                    }
                }
            }
            Section {
                Button("Open vault…") { chooseExisting() }
                Button("New vault…") { chooseNew() }
            }
        }
        .task { if model.vaults.recent.isEmpty || model.vaults.recent.allSatisfy({ !FileManager.default.fileExists(atPath: $0) }) { chooseExisting() } }
    }

    // MARK: - Unlocked

    private func unlocked(_ vault: Vault) -> some View {
        List {
            Section("Hosts in the vault") {
                ForEach((try? vault.hosts()) ?? [], id: \.profile.id) { entry in
                    VStack(alignment: .leading, spacing: 1) {
                        Text(entry.profile.displayName)
                        Text(entry.profile.endpoint).font(.caption).foregroundStyle(.secondary)
                    }
                }
                Button("Copy all hosts into the app") { model.vaults.copyHosts(to: model.hosts) }
                    .disabled(vault.liveRecords(.host).isEmpty)
                Button("Add the app's hosts to the vault") { model.vaults.addHosts(model.hosts.hosts) }
                    .disabled(model.hosts.isEmpty)
            }

            Section("Keys in the vault") {
                ForEach((try? vault.keys()) ?? []) { key in
                    HStack {
                        Image(systemName: "key")
                        Text(key.name)
                        Spacer()
                        Button("Save to ~/.ssh") { model.vaults.saveKey(key) }
                    }
                }
                Button("Add the app's keys to the vault") { model.vaults.addKeys(model.keys.keys) }
                    .disabled(model.keys.keys.isEmpty)
            }

            Section("Ways to unlock") {
                ForEach(vault.header.wrappers, id: \.type) { wrapper in
                    HStack {
                        Text(wrapper.type == .password ? "Password" : "Recovery phrase (24 words)")
                        Spacer()
                        Button("Remove", role: .destructive) { model.vaults.revokeWrapper(wrapper.type) }
                            .disabled(vault.header.wrappers.count == 1)
                    }
                }
                Button("Add password…") { addingPassword = true }
                Button("Add recovery phrase") {
                    let phrase = Mnemonic.generate()
                    model.vaults.add(mnemonic: phrase)
                    newPhrase = phrase
                }
            }

            if let error = model.vaults.error {
                Section { Text(error).foregroundStyle(.red) }
            }
        }
    }

    // MARK: - File panels

    private func chooseExisting() {
        let panel = NSOpenPanel()
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.allowedContentTypes = [UTType(filenameExtension: "ssvlt") ?? .data]
        if panel.runModal() == .OK, let url = panel.url { unlocking = VaultLocation(url: url) }
    }

    private func chooseNew() {
        let panel = NSSavePanel()
        panel.allowedContentTypes = [UTType(filenameExtension: "ssvlt") ?? .data]
        panel.nameFieldStringValue = "SShailer.ssvlt"
        panel.message = "Choose a place for the vault, for example on a USB stick."
        if panel.runModal() == .OK, let url = panel.url { creating = VaultLocation(url: url) }
    }
}

/// Argon2id cost choices for a password, named for the user.
private enum Strength: String, CaseIterable {
    case fast, balanced, paranoid

    var parameters: KDFParameters {
        switch self {
        case .fast: .fast
        case .balanced: .balanced
        case .paranoid: .paranoid
        }
    }

    var label: String {
        switch self {
        case .fast: "Fast (64 MiB)"
        case .balanced: "Balanced (256 MiB)"
        case .paranoid: "Paranoid (512 MiB)"
        }
    }
}

/// Opens a vault with its password or its recovery phrase.
struct UnlockVaultView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    let url: URL

    private enum Way: String, CaseIterable {
        case password = "Password", phrase = "Recovery phrase"
    }

    @State private var way = Way.password
    @State private var password = ""
    @State private var phrase = ""

    var body: some View {
        NavigationStack {
            Form {
                LabeledContent("Vault") { Text(url.path).lineLimit(1).truncationMode(.middle) }
                Picker("Using", selection: $way) {
                    ForEach(Way.allCases, id: \.self) { Text($0.rawValue).tag($0) }
                }
                .pickerStyle(.segmented)
                if way == .password {
                    SecureField("Password", text: $password)
                } else {
                    TextField("24 words", text: $phrase, axis: .vertical)
                        .lineLimit(2...4)
                        .font(.system(.body, design: .monospaced))
                }
                if model.vaults.working { ProgressView() }
                if let error = model.vaults.error { Text(error).foregroundStyle(.red).font(.caption) }
            }
            .formStyle(.grouped)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Unlock") {
                        Task {
                            if way == .password {
                                await model.vaults.unlock(url: url, password: Secret(password))
                            } else {
                                await model.vaults.unlock(url: url, mnemonic: phrase)
                            }
                            if model.vaults.isOpen { dismiss() }
                        }
                    }
                    .disabled(model.vaults.working || (way == .password ? password.isEmpty : phrase.isEmpty))
                }
            }
        }
        .frame(width: 480)
    }
}

/// Creates a vault file at a chosen location, unlocked by a password or by a generated recovery phrase.
struct NewVaultView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    let url: URL

    @State private var name: String
    @State private var usePhrase = false
    @State private var password = ""
    @State private var confirmation = ""
    @State private var phrase = ""
    @State private var writtenDown = false
    @State private var strength = Strength.balanced

    init(url: URL) {
        self.url = url
        _name = State(initialValue: url.deletingPathExtension().lastPathComponent)
    }

    var body: some View {
        NavigationStack {
            Form {
                Section("Vault file") {
                    LabeledContent("Location") { Text(url.path).lineLimit(1).truncationMode(.middle) }
                    TextField("Name", text: $name)
                }
                Section("Unlock with") {
                    Picker("Method", selection: $usePhrase) {
                        Text("Password").tag(false)
                        Text("Recovery phrase").tag(true)
                    }
                    .pickerStyle(.segmented)
                    if !usePhrase {
                        SecureField("Password", text: $password)
                        SecureField("Repeat password", text: $confirmation)
                        Picker("Password strength", selection: $strength) {
                            ForEach(Strength.allCases, id: \.self) { Text($0.label).tag($0) }
                        }
                    } else {
                        Text(phrase)
                            .font(.system(.body, design: .monospaced))
                            .textSelection(.enabled)
                        Toggle("I wrote the phrase down", isOn: $writtenDown)
                    }
                }
                if model.vaults.working { ProgressView() }
                if let error = model.vaults.error { Text(error).foregroundStyle(.red).font(.caption) }
            }
            .formStyle(.grouped)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Create") {
                        Task {
                            await model.vaults.create(url: url, name: name,
                                                      password: usePhrase ? nil : Secret(password),
                                                      mnemonic: usePhrase ? phrase : nil,
                                                      kdf: strength.parameters)
                            if model.vaults.isOpen { dismiss() }
                        }
                    }
                    .disabled(model.vaults.working || !valid)
                }
            }
        }
        .frame(width: 500)
        .onAppear { if phrase.isEmpty { phrase = Mnemonic.generate() } }
    }

    private var valid: Bool {
        !name.trimmingCharacters(in: .whitespaces).isEmpty
            && (usePhrase ? writtenDown : (!password.isEmpty && password == confirmation))
    }
}

/// Adds a password as another way to unlock the open vault.
struct AddVaultPasswordView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var password = ""
    @State private var confirmation = ""
    @State private var strength = Strength.balanced

    var body: some View {
        NavigationStack {
            Form {
                SecureField("Password", text: $password)
                SecureField("Repeat password", text: $confirmation)
                Picker("Strength", selection: $strength) {
                    ForEach(Strength.allCases, id: \.self) { Text($0.label).tag($0) }
                }
                if model.vaults.working { ProgressView() }
                if let error = model.vaults.error { Text(error).foregroundStyle(.red).font(.caption) }
            }
            .formStyle(.grouped)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Add") {
                        Task {
                            await model.vaults.add(password: Secret(password), kdf: strength.parameters)
                            if model.vaults.error == nil { dismiss() }
                        }
                    }
                    .disabled(model.vaults.working || password.isEmpty || password != confirmation)
                }
            }
        }
        .frame(width: 420)
    }
}
