import AppKit
import UserNotifications
import Darwin

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate, UNUserNotificationCenterDelegate {
    private var model: AppModel { AppModel.shared }

    private lazy var launchedInBackground: Bool = {
        if CommandLine.arguments.contains("--show") { return false }
        if CommandLine.arguments.contains("--background") { return true }
        let requestedAt = UserDefaults.standard.double(forKey: "clavis.backgroundLaunchRequestedAt")
        guard requestedAt > 0 else { return false }
        return Date().timeIntervalSince1970 - requestedAt < 10
    }()

    func applicationWillFinishLaunching(_ notification: Notification) {
        signal(SIGPIPE, SIG_IGN)
        UserDefaults.standard.removeObject(forKey: "clavis.backgroundLaunchRequestedAt")
        if launchedInBackground {
            NSApp.setActivationPolicy(.accessory)
        }
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        AppTheme.apply(launchTheme)
        UNUserNotificationCenter.current().delegate = self
        NotificationService.shared.registerCategories()
        MenuBarState.shared.configure(
            mode: model.settings.menuBarMode,
            duration: model.settings.menuBarDisplayDuration
        )
        MenuBarController.shared.install()
        Task { await model.start() }
        if launchedInBackground {
            // SwiftUI creates the WindowGroup window after launch. Order it
            // out (do not close it) so the menu/timeout paths can still bring
            // it back and SwiftUI keeps the openWindow action alive.
            hideMainWindows()
            Task { @MainActor in
                try? await Task.sleep(nanoseconds: 400_000_000)
                hideMainWindows()
            }
        }
        DistributedNotificationCenter.default().addObserver(
            forName: .clavisShowMainWindow,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor in self?.showMainWindow() }
        }
    }

    private var launchTheme: AppTheme {
        #if DEBUG
        if let raw = ProcessInfo.processInfo.environment["CLAVIS_DEV_THEME"],
           let theme = AppTheme(rawValue: raw) {
            return theme
        }
        #endif
        return AppTheme(rawValue: UserDefaults.standard.string(forKey: AppTheme.defaultsKey) ?? "") ?? .system
    }

    private func hideMainWindows() {
        for window in NSApp.windows where window.canBecomeMain && !(window is NSPanel) {
            window.orderOut(nil)
        }
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        false
    }

    func applicationSupportsSecureRestorableState(_ app: NSApplication) -> Bool {
        true
    }

    /// Reopening the app from Finder/Spotlight while the background instance
    /// is hidden reveals the main window instead of doing nothing.
    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        guard !flag else { return true }
        showMainWindow()
        return false
    }

    func showMainWindow() {
        NSApp.setActivationPolicy(.regular)
        if let window = NSApp.windows.first(where: {
            $0.canBecomeMain && !($0 is NSPanel)
        }) {
            window.makeKeyAndOrderFront(nil)
        } else {
            AppWindowBridge.shared.openMain?()
        }
        NSApp.activate(ignoringOtherApps: true)
    }

    func applicationWillTerminate(_ notification: Notification) {
        ApprovalCenter.shared.cancelAll(detail: L10n.t("界面退出"))
        // The background agent is a separate process and deliberately keeps
        // running. Use the menu bar's “完全退出” item to stop it as well.
    }

    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification
    ) async -> UNNotificationPresentationOptions {
        [.banner, .sound, .list]
    }

    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        didReceive response: UNNotificationResponse,
        withCompletionHandler completionHandler: @escaping () -> Void
    ) {
        let requestIDString = response.notification.request.content.userInfo["requestID"] as? String
        let action = response.actionIdentifier
        Task { @MainActor in
            if let requestIDString, let requestID = UUID(uuidString: requestIDString) {
                ApprovalCenter.shared.handleNotificationAction(
                    requestID: requestID,
                    actionIdentifier: action
                )
            }
        }
        completionHandler()
    }
}

/// SwiftUI's `openWindow` action is only available in the view environment.
/// RootView registers it here so AppKit callbacks can reopen the main window.
@MainActor
final class AppWindowBridge {
    static let shared = AppWindowBridge()
    var openMain: (() -> Void)?
    var openSettings: (() -> Void)?
    var openAbout: (() -> Void)?

    private init() {}
}
