import AppKit
import Core
import KeyOps
import SwiftUI
import UniformTypeIdentifiers

/// The Keys sheet: every private key in `~/.ssh` and the app's Keys folder, plus generate and import.
struct KeysView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var generating = false
    @State private var importing: ImportSource?
    @State private var failure: String?

    /// A PuTTY file to convert, and the folder the OpenSSH key goes into.
    struct ImportSource: Identifiable {
        let url: URL
        let isEncrypted: Bool
        let destination: URL
        var id: URL { url }
    }

    var body: some View {
        NavigationStack {
            List {
                ForEach(model.keys.keys) { key in
                    KeyRow(key: key) { importing = ImportSource(url: key.url, isEncrypted: key.info.isEncrypted,
                                                                destination: key.url.deletingLastPathComponent()) }
                }
            }
            .overlay {
                if model.keys.keys.isEmpty {
                    ContentUnavailableView("No keys", systemImage: "key",
                                           description: Text("Generate one, or import a PuTTY .ppk file."))
                }
            }
            .navigationTitle("Keys")
            .toolbar {
                ToolbarItemGroup(placement: .primaryAction) {
                    Button("Generate…") { generating = true }
                    Button("Import .ppk…") { pickPPK() }
                }
                ToolbarItem(placement: .cancellationAction) {
                    Button("Done") { dismiss() }
                }
            }
            .sheet(isPresented: $generating) { GenerateKeyView() }
            .sheet(item: $importing) { ImportKeyView(source: $0) }
            .task { model.keys.scan() }
            .alert("Cannot import", isPresented: Binding(get: { failure != nil }, set: { if !$0 { failure = nil } })) {
                Button("OK") { failure = nil }
            } message: { Text(failure ?? "") }
        }
        .frame(minWidth: 600, minHeight: 380)
    }

    private func pickPPK() {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [UTType(filenameExtension: "ppk") ?? .data]
        panel.allowsOtherFileTypes = false
        panel.directoryURL = KeyStore.directories[0]
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            let info = try SSHKey.inspect(try Data(contentsOf: url))
            importing = ImportSource(url: url, isEncrypted: info.isEncrypted, destination: KeyStore.directories[0])
        } catch { failure = "\(url.lastPathComponent): \(error)" }
    }
}

struct KeyRow: View {
    let key: SSHKey.FileKey
    let convert: () -> Void
    @Environment(AppModel.self) private var model

    private var connectedTabs: [SessionTab] { model.tabs.filter(\.isConnected) }

    var body: some View {
        HStack(spacing: 10) {
            Image(systemName: "key.fill").foregroundStyle(.secondary)
            VStack(alignment: .leading, spacing: 2) {
                Text(key.url.lastPathComponent)
                Text(detail).font(.caption).foregroundStyle(.secondary).textSelection(.enabled)
            }
            Spacer()
            Menu("Deploy to") {
                ForEach(connectedTabs) { tab in
                    Button(tab.title) { deploy(to: tab) }
                }
            }
            .fixedSize()
            .disabled(connectedTabs.isEmpty || key.info.publicKeyLine.isEmpty)
            .help("Adds the public key to ~/.ssh/authorized_keys on that open session")
            Button("Copy Public Key") { copyToPasteboard(key.info.publicKeyLine) }
                .buttonStyle(.borderless)
                .help("The authorized_keys line")
            if key.isPPK {
                Button("Convert…") { convert() }
                    .buttonStyle(.borderless)
                    .help("Writes an OpenSSH key with the same name next to the PuTTY file")
            }
        }
        .contextMenu {
            Button("Copy Public Key") { copyToPasteboard(key.info.publicKeyLine) }
            Button("Reveal in Finder") { NSWorkspace.shared.activateFileViewerSelecting([key.url]) }
        }
    }

    private var detail: String {
        var parts = [key.info.summary]
        if !key.info.comment.isEmpty { parts.append(key.info.comment) }
        if key.info.isEncrypted { parts.append("encrypted") }
        if key.isPPK { parts.append("PuTTY format") }
        return parts.joined(separator: " · ")
    }

    /// Types the append into the session's shell, so the user sees exactly what runs and can undo it.
    private func deploy(to tab: SessionTab) {
        let line = key.info.publicKeyLine.replacingOccurrences(of: "'", with: "'\\''")
        tab.terminal.send(txt: "mkdir -p ~/.ssh && chmod 700 ~/.ssh && grep -qF '\(line)' ~/.ssh/authorized_keys 2>/dev/null"
                          + " || echo '\(line)' >> ~/.ssh/authorized_keys\n")
    }
}

private func copyToPasteboard(_ text: String) {
    NSPasteboard.general.clearContents()
    NSPasteboard.general.setString(text, forType: .string)
}

/// Generates a key into `~/.ssh` (0600) and optionally saves its passphrase in the Keychain.
struct GenerateKeyView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var kind: KeyGeneration = .ed25519
    @State private var name = KeyGeneration.ed25519.defaultFileName
    @State private var comment = NSUserName()
    @State private var passphrase = ""
    @State private var savePassphrase = true
    @State private var failure: String?
    @State private var working = false

    private var target: URL {
        KeyStore.directories[0].appendingPathComponent(name.replacingOccurrences(of: "/", with: "-"))
    }

    var body: some View {
        NavigationStack {
            Form {
                Picker("Type", selection: $kind) {
                    ForEach(KeyGeneration.allCases, id: \.self) { Text($0.label).tag($0) }
                }
                .onChange(of: kind) { _, new in name = new.defaultFileName }
                TextField("File name", text: $name, prompt: Text("~/.ssh/"))
                TextField("Comment", text: $comment)
                SecureField("Passphrase (optional)", text: $passphrase)
                Toggle("Save passphrase in Keychain", isOn: $savePassphrase).disabled(passphrase.isEmpty)
                if let failure { Text(failure).foregroundStyle(.red) }
            }
            .formStyle(.grouped)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Generate") { Task { await generate() } }
                        .disabled(working || name.isEmpty || FileManager.default.fileExists(atPath: target.path))
                }
            }
        }
        .frame(width: 420)
    }

    private func generate() async {
        working = true
        defer { working = false }
        let (kind, comment) = (kind, comment)
        let secret = passphrase.isEmpty ? nil : Secret(passphrase)
        do {
            // RSA 4096 takes a moment; keep the sheet responsive.
            let made = try await Task.detached { try SSHKey.generate(kind, comment: comment, passphrase: secret) }.value
            let info = try SSHKey.inspect(made.privateKeyPEM, passphrase: secret ?? .empty)
            try SSHKey.write(privateKey: made.privateKeyPEM, publicKeyLine: made.publicKeyLine, to: target)
            if secret != nil, savePassphrase { KeySecrets.set(secret!, fingerprint: info.fingerprint) }
            model.keys.scan()
            dismiss()
        } catch { failure = "\(error)" }
    }
}

/// Converts a PuTTY `.ppk` file into an OpenSSH key (PKCS#8 PEM) with the same name.
struct ImportKeyView: View {
    let source: KeysView.ImportSource
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var name: String
    @State private var passphrase = ""
    @State private var savePassphrase = true
    @State private var failure: String?
    @State private var working = false

    init(source: KeysView.ImportSource) {
        self.source = source
        _name = State(initialValue: source.url.deletingPathExtension().lastPathComponent)
    }

    private var target: URL {
        source.destination.appendingPathComponent(name.replacingOccurrences(of: "/", with: "-"))
    }

    var body: some View {
        NavigationStack {
            Form {
                LabeledContent("PuTTY file") { Text(source.url.lastPathComponent) }
                TextField("Key file name", text: $name)
                LabeledContent("Saved in") { Text((source.destination.path as NSString).abbreviatingWithTildeInPath) }
                if source.isEncrypted {
                    SecureField("Passphrase", text: $passphrase)
                    Toggle("Save passphrase in Keychain", isOn: $savePassphrase)
                }
                if let failure { Text(failure).foregroundStyle(.red) }
            }
            .formStyle(.grouped)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Convert") { Task { await convert() } }
                        .disabled(working || name.isEmpty || (source.isEncrypted && passphrase.isEmpty)
                                  || FileManager.default.fileExists(atPath: target.path))
                }
            }
        }
        .frame(width: 440)
    }

    private func convert() async {
        working = true
        defer { working = false }
        do {
            let secret = Secret(passphrase)
            let pem = try await SSHKey.convertPPK(try Data(contentsOf: source.url), passphrase: secret)
            let info = try SSHKey.inspect(pem, passphrase: secret)
            try SSHKey.write(privateKey: pem, publicKeyLine: info.publicKeyLine, to: target)
            if source.isEncrypted, savePassphrase { KeySecrets.set(secret, fingerprint: info.fingerprint) }
            model.keys.scan()
            dismiss()
        } catch { failure = "\(error)" }
    }
}
