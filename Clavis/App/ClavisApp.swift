import SwiftUI

@main
struct ClavisApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    @State private var model = AppModel()

    var body: some Scene {
        WindowGroup("Clavis", id: "main") {
            RootView()
                .environment(model)
                .frame(minWidth: 920, minHeight: 620)
        }
        .defaultSize(width: 1080, height: 720)
        .commands {
            CommandGroup(after: .appSettings) {
                Button("锁定 Agent") {
                    Task { await model.lock() }
                }
                .keyboardShortcut("l", modifiers: [.command, .shift])
                .disabled(!model.agentRunning)
            }
        }

        MenuBarExtra {
            MenuBarView()
                .environment(model)
        } label: {
            Image(systemName: model.locked ? "lock.shield.fill" : "key.horizontal.fill")
                .accessibilityLabel("Clavis")
        }
        .menuBarExtraStyle(.window)

        Settings {
            SettingsView()
                .environment(model)
                .frame(width: 660, height: 660)
        }
    }
}
