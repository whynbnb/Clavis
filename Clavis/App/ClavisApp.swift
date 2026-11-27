import SwiftUI

@main
struct ClavisApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    @State private var model = AppModel()

    var body: some Scene {
        WindowGroup("Clavis", id: "main") {
            RootView()
                .environment(model)
                .environment(\.locale, model.settings.effectiveLanguage.locale)
                .frame(minWidth: 920, minHeight: 620)
        }
        .defaultSize(width: 1080, height: 720)
        .commands {
            CommandGroup(after: .appSettings) {
                Button(L10n.t("锁定 Agent")) {
                    Task { await model.lock() }
                }
                .keyboardShortcut("l", modifiers: [.command, .shift])
                .disabled(!model.agentRunning)
            }
        }

        MenuBarExtra {
            MenuBarView()
                .environment(model)
                .environment(\.locale, model.settings.effectiveLanguage.locale)
        } label: {
            Image(systemName: model.locked ? "lock.shield.fill" : "key.horizontal.fill")
                .accessibilityLabel("Clavis")
        }
        .menuBarExtraStyle(.window)

        Window(Text(L10n.t("第三方集成")), id: "integrations") {
            IntegrationsView()
                .environment(model)
                .environment(\.locale, model.settings.effectiveLanguage.locale)
        }
        .defaultSize(width: 880, height: 720)

        Settings {
            SettingsView()
                .environment(model)
                .environment(\.locale, model.settings.effectiveLanguage.locale)
                .frame(width: 760, height: 640)
        }
    }
}
