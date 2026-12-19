import Core
import SwiftUI

/// Add / edit a host profile.
struct HostEditorView: View {
    @Environment(\.dismiss) private var dismiss
    @Environment(AppModel.self) private var model
    @State var host: HostProfile
    @State private var newMethod: AuthChoice = .agent
    @State private var secretsVersion = 0

    var body: some View {
        NavigationStack {
            Form {
                Section("Host") {
                    TextField("Name", text: $host.name, prompt: Text("optional"))
                    TextField("Hostname", text: $host.hostname, prompt: Text("example.com"))
                    TextField("Port", value: $host.port, format: .number.grouping(.never))
                    TextField("Username", text: $host.username)
                }

                Section("Authentication (tried in order)") {
                    ForEach($host.auth) { $method in
                        HStack {
                            authLabel(method)
                            if case .keyFile = method {
                                keyFileField(for: $method)
                            }
                            Spacer()
                            Button { move(method, by: -1) } label: { Image(systemName: "chevron.up") }
                                .disabled(host.auth.first == method)
                            Button { move(method, by: 1) } label: { Image(systemName: "chevron.down") }
                                .disabled(host.auth.last == method)
                            Button(role: .destructive) { host.auth.removeAll { $0 == method } } label: { Image(systemName: "minus") }
                        }
                        .buttonStyle(.borderless)
                    }
                    HStack {
                        Picker("Add method", selection: $newMethod) {
                            Text("SSH agent").tag(AuthChoice.agent)
                            Text("Key file").tag(AuthChoice.keyFile(path: ""))
                            Text("Password").tag(AuthChoice.password)
                            Text("Keyboard-interactive").tag(AuthChoice.keyboardInteractive)
                        }
                        .labelsHidden()
                        Button("Add") { addMethod() }
                            .disabled(!canAdd)
                    }
                }

                Section("Saved secrets") {
                    LabeledContent("Password", value: HostSecrets.get(.password, host: host) != nil ? "saved in Keychain" : "not saved")
                    LabeledContent("Key passphrase", value: HostSecrets.get(.passphrase, host: host) != nil ? "saved in Keychain" : "not saved")
                    if secretsVersion >= 0, HostSecrets.get(.password, host: host) != nil || HostSecrets.get(.passphrase, host: host) != nil {
                        Button("Forget saved secrets", role: .destructive) {
                            HostSecrets.forgetAll(host: host)
                            secretsVersion += 1
                        }
                    }
                }

                Section("Organisation") {
                    TextField("Group", text: $host.group, prompt: Text("none"))
                    TextField("Tags (comma-separated)", text: Binding(
                        get: { host.tags.joined(separator: ", ") },
                        set: { host.tags = $0.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty } }))
                    TextEditor(text: $host.notes)
                        .frame(minHeight: 60)
                        .accessibilityLabel("Notes")
                }

                Section("Port forwards") {
                    ForEach($host.forwards) { $rule in
                        HStack {
                            Picker("Kind", selection: $rule.kind) {
                                ForEach(ForwardRule.Kind.allCases, id: \.self) { Text($0.label).tag($0) }
                            }
                            .labelsHidden()
                            .frame(width: 100)
                            TextField("Port", value: $rule.localPort, format: .number.grouping(.never), prompt: Text("free"))
                                .frame(width: 60)
                            .help("Local port; 0 picks a free one")
                            if rule.kind == .local {
                                Text("→")
                                TextField("Host", text: $rule.targetHost, prompt: Text("host as the server sees it"))
                                TextField("Port", value: $rule.targetPort, format: .number.grouping(.never))
                                    .frame(width: 60)
                            }
                            Toggle("On", isOn: $rule.enabled)
                            Button(role: .destructive) { host.forwards.removeAll { $0.id == rule.id } } label: { Image(systemName: "minus") }
                                .buttonStyle(.borderless)
                        }
                    }
                    Button("Add forward") {
                        host.forwards.append(ForwardRule(localPort: (host.forwards.map(\.localPort).max() ?? 8079) + 1, targetHost: "localhost"))
                    }
                }
            }
            .formStyle(.grouped)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Save") {
                        model.hosts.upsert(host)
                        model.refreshForwards()
                        dismiss()
                    }
                    .disabled(host.hostname.trimmingCharacters(in: .whitespaces).isEmpty)
                }
            }
        }
        .frame(width: 560, height: 600)
    }

    // MARK: - Helpers

    @ViewBuilder
    private func authLabel(_ method: AuthChoice) -> some View {
        Text(method.label)
            .frame(width: 130, alignment: .leading)
    }

    private func keyFileField(for method: Binding<AuthChoice>) -> some View {
        HStack {
            TextField("~/.ssh/id_ed25519", text: Binding(
                get: { if case .keyFile(let path) = method.wrappedValue { return path } else { return "" } },
                set: { method.wrappedValue = .keyFile(path: $0) }))
            Menu("Choose…") {
                ForEach(model.keys.keys.filter { !$0.isPPK }) { key in
                    Button(key.url.lastPathComponent) { method.wrappedValue = .keyFile(path: key.url.path) }
                }
                Divider()
                Button("Other file…") { chooseKeyFile(method) }
            }
            .fixedSize()
        }
    }

    private func chooseKeyFile(_ method: Binding<AuthChoice>) {
        let panel = NSOpenPanel()
        panel.allowsMultipleSelection = false
        panel.canChooseDirectories = false
        panel.directoryURL = URL(fileURLWithPath: NSHomeDirectory() + "/.ssh", isDirectory: true)
        if panel.runModal() == .OK, let url = panel.url {
            method.wrappedValue = .keyFile(path: url.path)
        }
    }

    private var canAdd: Bool {
        switch newMethod {
        case .keyFile: true // several key files may be tried in turn
        default: !host.auth.contains(newMethod)
        }
    }

    private func addMethod() {
        if case .keyFile = newMethod, host.auth.contains(newMethod) { return }
        host.auth.append(newMethod)
    }

    private func move(_ method: AuthChoice, by offset: Int) {
        guard let index = host.auth.firstIndex(of: method), host.auth.indices.contains(index + offset) else { return }
        host.auth.swapAt(index, index + offset)
    }
}
