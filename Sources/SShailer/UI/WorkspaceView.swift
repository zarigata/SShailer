import AppKit
import Core
import SwiftUI
import SwiftTerm

/// The terminal area: tab strip, the tabs themselves, and the status bar.
struct WorkspaceView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        if model.tabs.isEmpty {
            ContentUnavailableView("No open sessions", systemImage: "terminal",
                                   description: Text("Pick a host in the sidebar or type Quick Connect."))
        } else {
            VStack(spacing: 0) {
                TabStripView()
                ZStack {
                    // Every tab keeps its view so scrollback survives a tab switch; only the selected one is visible.
                    ForEach(model.tabs) { tab in
                        TerminalTabView(tab: tab, isSelected: tab.id == model.selectedTabID,
                                        font: font, theme: TerminalTheme.named(model.settings.value.theme))
                            .opacity(tab.id == model.selectedTabID ? 1 : 0)
                            .allowsHitTesting(tab.id == model.selectedTabID)
                    }
                    if let tab = model.selectedTab, tab.phase != .connected {
                        PhaseOverlayView(tab: tab)
                    }
                }
                StatusBarView()
            }
        }
    }

    private var font: NSFont {
        let s = model.settings.value
        return NSFont(name: s.fontName, size: s.fontSize) ?? NSFont.monospacedSystemFont(ofSize: s.fontSize, weight: .regular)
    }
}

struct TabStripView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        HStack(spacing: 0) {
            ForEach(model.tabs) { tab in
                TabStripItem(tab: tab, isSelected: tab.id == model.selectedTabID)
            }
            Spacer()
        }
        .frame(height: 30)
        .background(Color(nsColor: .controlBackgroundColor))
        .overlay(alignment: .bottom) { Divider() }
    }
}

private struct TabStripItem: View {
    @Environment(AppModel.self) private var model
    let tab: SessionTab
    let isSelected: Bool

    var body: some View {
        HStack(spacing: 6) {
            Circle()
                .fill(indicator)
                .frame(width: 7, height: 7)
            Text(tab.title)
                .lineLimit(1)
            Button {
                model.closeTab(tab.id)
            } label: {
                Image(systemName: "xmark")
                    .font(.system(size: 8, weight: .bold))
                    .foregroundStyle(.secondary)
            }
            .buttonStyle(.plain)
            .help("Close tab")
        }
        .padding(.horizontal, 10)
        .frame(height: 30)
        .background(isSelected ? Color(nsColor: .controlBackgroundColor) : Color(nsColor: .windowBackgroundColor).opacity(0.6))
        .contentShape(Rectangle())
        .onTapGesture { model.selectTab(tab.id) }
        .overlay(alignment: .trailing) { Divider() }
    }

    private var indicator: SwiftUI.Color {
        switch tab.phase {
        case .idle: Color(nsColor: .systemGray)
        case .connecting: Color(nsColor: .systemYellow)
        case .connected: Color(nsColor: .systemGreen)
        case .ended: Color(nsColor: .systemRed)
        }
    }
}

/// Shown over a tab that is not connected: connect button, progress, or the disconnect reason.
struct PhaseOverlayView: View {
    @Environment(AppModel.self) private var model
    let tab: SessionTab

    var body: some View {
        VStack(spacing: 12) {
            switch tab.phase {
            case .idle:
                Text(tab.host.endpoint)
                    .foregroundStyle(.secondary)
                Button("Connect") { tab.connect() }
                    .controlSize(.large)
            case .connecting:
                ProgressView()
                Text("Connecting to \(tab.host.endpoint)…")
                    .foregroundStyle(.secondary)
            case .ended(let reason):
                Text(reason ?? "Disconnected")
                    .font(.callout)
                    .textSelection(.enabled)
                HStack {
                    Button("Reconnect") { tab.connect() }
                    Button("Close Tab") { model.closeTab(tab.id) }
                }
            case .connected:
                EmptyView()
            }
        }
        .padding(28)
        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 12))
        .padding(40)
    }
}

struct StatusBarView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        HStack {
            if let tab = model.selectedTab {
                Text(stateText(tab))
                Spacer()
                Text(tab.host.endpoint)
            }
        }
        .font(.caption)
        .foregroundStyle(.secondary)
        .padding(.horizontal, 8)
        .frame(height: 20)
        .background(Color(nsColor: .controlBackgroundColor))
        .overlay(alignment: .top) { Divider() }
    }

    private func stateText(_ tab: SessionTab) -> String {
        switch tab.phase {
        case .idle: "Not connected"
        case .connecting: "Connecting…"
        case .connected: "Connected"
        case .ended(let reason): reason ?? "Disconnected"
        }
    }
}

/// Hosts a tab's `TerminalView` (created once per tab so its scrollback and PTY size persist).
struct TerminalTabView: NSViewRepresentable {
    let tab: SessionTab
    let isSelected: Bool
    let font: NSFont
    let theme: TerminalTheme

    final class Coordinator {
        var themeName: String?
        var wasSelected = false
    }

    func makeCoordinator() -> Coordinator { Coordinator() }

    func makeNSView(context: Context) -> NSView {
        let terminal = tab.terminal
        let container = NSView()
        container.addSubview(terminal)
        terminal.translatesAutoresizingMaskIntoConstraints = false
        NSLayoutConstraint.activate([
            terminal.topAnchor.constraint(equalTo: container.topAnchor),
            terminal.bottomAnchor.constraint(equalTo: container.bottomAnchor),
            terminal.leadingAnchor.constraint(equalTo: container.leadingAnchor),
            terminal.trailingAnchor.constraint(equalTo: container.trailingAnchor),
        ])
        return container
    }

    func updateNSView(_ container: NSView, context: Context) {
        let terminal = tab.terminal
        if terminal.font.fontName != font.fontName || terminal.font.pointSize != font.pointSize {
            terminal.font = font
        }
        if context.coordinator.themeName != theme.name {
            theme.apply(to: terminal)
            context.coordinator.themeName = theme.name
        }
        // Keyboard focus follows the tab selection; clicks into a terminal focus it on their own.
        if isSelected, !context.coordinator.wasSelected, let window = container.window, window.attachedSheet == nil {
            window.makeFirstResponder(terminal)
        }
        context.coordinator.wasSelected = isSelected
    }
}
