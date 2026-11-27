import AppKit
import UserNotifications
import Darwin

final class AppDelegate: NSObject, NSApplicationDelegate, UNUserNotificationCenterDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        signal(SIGPIPE, SIG_IGN)
        AppTheme.apply(launchTheme)
        UNUserNotificationCenter.current().delegate = self
        NotificationService.shared.registerCategories()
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

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        false
    }

    func applicationSupportsSecureRestorableState(_ app: NSApplication) -> Bool {
        true
    }

    func applicationWillTerminate(_ notification: Notification) {
        ApprovalCenter.shared.cancelAll(detail: L10n.t("应用退出"))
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
