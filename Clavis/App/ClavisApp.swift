import SwiftUI
import AppKit

@main
enum ClavisMain {
    static func main() {
        if CommandLine.arguments.contains("--agent-daemon") {
            AgentDaemonMain.run()
        } else if SingleInstanceGuard.claim() {
            ClavisApp.main()
        } else {
            SingleInstanceGuard.activateExisting()
            exit(0)
        }
    }
}

struct ClavisApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    @State private var model = AppModel.shared
    @State private var menuBar = MenuBarState.shared

    var body: some Scene {
        WindowGroup("Clavis", id: "main") {
            RootView()
                .environment(model)
                .environment(\.locale, model.settings.effectiveLanguage.locale)
                .frame(minWidth: 920, minHeight: 620)
        }
        .defaultSize(width: 1080, height: 720)
        .commands {
            AboutCommands()
            CommandGroup(after: .appSettings) {
                Button(L10n.t("锁定 Agent")) {
                    Task { await model.lock() }
                }
                .keyboardShortcut("l", modifiers: [.command, .shift])
                .disabled(!model.agentRunning)
            }
        }

        MenuBarExtra(isInserted: $menuBar.isInserted) {
            MenuBarView()
                .environment(model)
                .environment(\.locale, model.settings.effectiveLanguage.locale)
        } label: {
            MenuBarStatusLabel()
                .environment(model)
                .environment(\.locale, model.settings.effectiveLanguage.locale)
        }
        .menuBarExtraStyle(.window)

        Window(Text(L10n.t("第三方集成")), id: "integrations") {
            IntegrationsView()
                .environment(model)
                .environment(\.locale, model.settings.effectiveLanguage.locale)
        }
        .defaultSize(width: 880, height: 720)

        Window(Text(L10n.t("关于 Clavis")), id: "about") {
            AboutView()
                .environment(\.locale, model.settings.effectiveLanguage.locale)
        }
        .defaultSize(width: 420, height: 540)
        .windowResizability(.contentSize)
        .defaultPosition(.center)

        Settings {
            SettingsView()
                .environment(model)
                .environment(\.locale, model.settings.effectiveLanguage.locale)
                .frame(width: 760, height: 640)
        }
    }
}
