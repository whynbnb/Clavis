import AppKit
import UserNotifications
import Darwin

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate, UNUserNotificationCenterDelegate {
    private var model: AppModel { AppModel.shared }
    /// Incremented whenever the user or a notification explicitly reveals the
    /// main window, so a pending background-launch hide cannot undo it.
    private var revealGeneration: UInt64 = 0

    private lazy var launchedInBackground: Bool = {
        if CommandLine.arguments.contains("--show") { return false }
        if CommandLine.arguments.contains("--background") { return true }
        let requestedAt = UserDefaults.standard.double(forKey: "clavis.backgroundLaunchRequestedAt")
        guard requestedAt > 0 else { return false }
        return Date().timeIntervalSince1970 - requestedAt < 10
    }()

    func applicationWillFinishLaunching(_ notification: Notification) {
        signal(SIGPIPE, SIG_IGN)
        // Resolve the lazily computed flag *before* clearing the marker it
        // reads from. Otherwise the preferences-based fallback always sees 0
        // and only the `--background` argument can suppress the window.
        let background = launchedInBackground
        UserDefaults.standard.removeObject(forKey: "clavis.backgroundLaunchRequestedAt")
        if background {
            NSApp.setActivationPolicy(.accessory)
        }
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        AppTheme.apply(launchTheme)
        UNUserNotificationCenter.current().delegate = self
        NotificationService.shared.registerCategories()
        MenuBarState.shared.configure(
            mode: model.settings.menuBarMode,
            duration: model.settings.menuBarDisplayDuration,
            keepsVisibleWhenLocked: model.settings.showMenuBarWhenLocked
        )
        MenuBarController.shared.install()
        Task { await model.start() }
        if launchedInBackground {
            // SwiftUI creates the main window after launch. Order it out (do
            // not close it) so the menu/timeout paths can still bring it back
            // and SwiftUI keeps the openWindow action alive.
            let generation = revealGeneration
            hideMainWindows()
            Task { @MainActor [weak self] in
                try? await Task.sleep(nanoseconds: 400_000_000)
                guard let self, self.revealGeneration == generation else { return }
                self.hideMainWindows()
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
        for window in NSApp.windows
        where Self.shouldHideInBackground(
            level: window.level,
            isPanel: window is NSPanel,
            hasAttachedSheet: window.attachedSheet != nil
        ) {
            window.orderOut(nil)
        }
    }

    /// Only ordinary document/main windows belong to the app shell. Approval
    /// panels use `.modalPanel` and must survive a background launch that hides
    /// the main window, as must windows hosting a sheet. Kept as a pure
    /// function so the policy is unit-testable without creating windows.
    @MainActor
    static func shouldHideInBackground(
        level: NSWindow.Level,
        isPanel: Bool,
        hasAttachedSheet: Bool
    ) -> Bool {
        level == .normal && !isPanel && !hasAttachedSheet
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        // Closing the window keeps the menu bar entry point while the menu
        // bar is set to stay resident. Otherwise end the UI, but only if
        // doing so leaves the external agent serving (or the agent is
        // intentionally stopped). Decide after the close completes: AppKit
        // may still report the closing window as visible inside this callback.
        Task { @MainActor [weak self] in
            try? await Task.sleep(for: .milliseconds(150))
            guard let self else { return }
            guard AppModel.shouldQuitAfterLastWindowClosed(
                menuBarResident: MenuBarState.shared.mode == .always,
                canQuitUI: self.model.canTerminateUI()
            ) else { return }
            NSApp.terminate(nil)
        }
        return false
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
        revealGeneration &+= 1
        NSApp.setActivationPolicy(.regular)
        if let window = AppWindowBridge.shared.mainWindow {
            if window.isMiniaturized { window.deminiaturize(nil) }
            window.makeKeyAndOrderFront(nil)
        } else if AppWindowBridge.shared.openMain != nil {
            // The tracked window was closed and released; ask SwiftUI to
            // recreate the real main scene instead of promoting Settings.
            AppWindowBridge.shared.openMain?()
        } else if let window = NSApp.windows.first(where: {
            $0.level == .normal && $0.canBecomeMain && !($0 is NSPanel)
        }) {
            window.makeKeyAndOrderFront(nil)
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
        didReceive response: UNNotificationResponse
    ) async {
        let userInfo = response.notification.request.content.userInfo
        if NotificationService.isSuccessNotification(userInfo: userInfo) {
            // A result notification only reveals the app; it has no actions
            // and must not enter the approval or "request expired" paths.
            await MainActor.run { [weak self] in
                self?.showMainWindow()
            }
            return
        }
        let requestIDString = userInfo["requestID"] as? String
        let action = response.actionIdentifier
        // Processing finishes before the async delegate method returns, so the
        // system does not suspend the app before the decision is delivered.
        await MainActor.run {
            if let requestIDString, let requestID = UUID(uuidString: requestIDString) {
                ApprovalCenter.shared.handleNotificationAction(
                    requestID: requestID,
                    actionIdentifier: action
                )
            }
        }
    }
}

/// SwiftUI's `openWindow` action is only available in the view environment.
/// RootView registers it here so AppKit callbacks can reopen the main window.
@MainActor
final class AppWindowBridge {
    static let shared = AppWindowBridge()
    /// Weak reference to the hosting window of the `main` scene. RootView
    /// registers it so AppKit callbacks reveal the real main window even when
    /// Settings/Integrations are the only other normal windows open.
    weak var mainWindow: NSWindow?
    var openMain: (() -> Void)?
    var openSettings: (() -> Void)?
    var openAbout: (() -> Void)?

    private init() {}
}
