import Core
import SwiftUI

extension Notification.Name {
    /// ⌘N: focus the Quick Connect field.
    static let sshailerFocusQuickConnect = Notification.Name("sshailerFocusQuickConnect")
    /// ⇧⌘L: lock the vault.
    static let sshailerLockVault = Notification.Name("sshailerLockVault")
}

/// The app scene graph. Launched from `main.swift` (`SShailerApp.main()`) so spike modes can bypass it.
struct SShailerApp: App {
    @State private var model = AppModel()

    var body: some Scene {
        WindowGroup("SShailer") {
            MainWindowView()
                .environment(model)
        }
        .defaultSize(width: 1000, height: 640)
        .commands {
            CommandGroup(replacing: .newItem) {
                Button("New Connection") {
                    NotificationCenter.default.post(name: .sshailerFocusQuickConnect, object: nil)
                }
                .keyboardShortcut("n", modifiers: .command)
            }
            CommandGroup(after: .toolbar) {
                Button("Lock Vault") {
                    NotificationCenter.default.post(name: .sshailerLockVault, object: nil)
                }
                .keyboardShortcut("l", modifiers: [.shift, .command])
            }
        }
        Settings {
            SettingsView()
                .environment(model)
        }
    }
}
