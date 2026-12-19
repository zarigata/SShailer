import Core
import SwiftUI

/// The Port forwards sheet: one line per rule (listening or not) and the `ssh_config` equivalent.
struct ForwardsView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss

    private var rules: [ForwardRule] { model.hosts.hosts.flatMap(\.forwards) }

    var body: some View {
        NavigationStack {
            List(model.forwards.statuses) { status in
                HStack(spacing: 8) {
                    Circle()
                        .fill(status.isActive ? Color.green : Color.secondary.opacity(0.4))
                        .frame(width: 8, height: 8)
                    VStack(alignment: .leading, spacing: 1) {
                        Text("\(status.host) — \(status.rule.summary)")
                        Text(status.detail)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
            }
            .overlay {
                if model.forwards.statuses.isEmpty {
                    ContentUnavailableView("No port forwards", systemImage: "arrow.triangle.branch",
                                           description: Text("Add forwards in a host's editor (Edit… → Port forwards)."))
                }
            }
            .navigationTitle("Port forwards")
            .toolbar {
                ToolbarItemGroup(placement: .primaryAction) {
                    Button("Copy ssh_config") { copyToPasteboard(sshConfig) }
                        .disabled(rules.isEmpty)
                }
                ToolbarItem(placement: .cancellationAction) {
                    Button("Done") { dismiss() }
                }
            }
        }
        .frame(minWidth: 520, minHeight: 320)
    }

    /// One `Host` block per host with forwards, the way OpenSSH would write them.
    private var sshConfig: String {
        var blocks: [String] = []
        for host in model.hosts.hosts where !host.forwards.isEmpty {
            let alias = host.displayName.split(whereSeparator: \.isWhitespace).joined(separator: "-")
            let lines = ["Host \(alias)", "  HostName \(host.hostname)", "  User \(host.username)", "  Port \(host.port)"]
                + host.forwards.map { "  \($0.configLine)" }
            blocks.append(lines.joined(separator: "\n"))
        }
        return blocks.joined(separator: "\n\n")
    }
}
