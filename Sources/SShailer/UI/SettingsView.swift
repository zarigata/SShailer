import Core
import SwiftUI

/// Preferences window (⌘,). `knownHostsPath` applies at the next launch.
struct SettingsView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        @Bindable var settings = model.settings
        TabView {
            Form {
                Toggle("Reopen tabs at launch", isOn: $settings.value.reopenTabs)
                TextField("Default username", text: $settings.value.defaultUsername)
                TextField("known_hosts path", text: $settings.value.knownHostsPath)
                    .textFieldStyle(.roundedBorder)
            }
            .formStyle(.grouped)
            .tabItem { Label("General", systemImage: "gearshape") }

            Form {
                TextField("Font name", text: $settings.value.fontName, prompt: Text("Menlo"))
                    .textFieldStyle(.roundedBorder)
                Stepper(value: $settings.value.fontSize, in: 8...24, step: 1) {
                    Text("Font size \(Int(settings.value.fontSize))")
                }
                Picker("Theme", selection: $settings.value.theme) {
                    ForEach(TerminalTheme.all) { Text($0.name).tag($0.name) }
                }
            }
            .formStyle(.grouped)
            .tabItem { Label("Terminal", systemImage: "terminal") }
        }
        .frame(width: 480, height: 280)
    }
}
