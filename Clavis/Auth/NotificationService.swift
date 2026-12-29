import Foundation
import UserNotifications
import AppKit

@MainActor
final class NotificationService {
    static let shared = NotificationService()

    static let categoryID = "CLAVIS_SIGN_REQUEST"
    static let allowOnceAction = "CLAVIS_ALLOW_ONCE"
    static let allowSessionAction = "CLAVIS_ALLOW_SESSION"
    static let denyAction = "CLAVIS_DENY"
    /// Request notifications and success notifications are grouped separately
    /// in Notification Center and use different identifiers, so resolving or
    /// removing a request can never take the connection result with it.
    static let requestThreadIdentifier = "clavis.sign.request"
    static let successThreadIdentifier = "clavis.sign.success"
    nonisolated static let successKind = "signSuccess"

    /// Success notifications are informational and must never be routed through
    /// the approval action handler.
    nonisolated static func isSuccessNotification(userInfo: [AnyHashable: Any]) -> Bool {
        (userInfo["kind"] as? String) == successKind
    }

    private let center = UNUserNotificationCenter.current()

    private init() {}

    func registerCategories() {
        let allowOnce = UNNotificationAction(
            identifier: Self.allowOnceAction,
            title: L10n.t("允许一次"),
            options: [.authenticationRequired, .foreground]
        )
        let allowSession = UNNotificationAction(
            identifier: Self.allowSessionAction,
            title: L10n.t("允许并复用"),
            options: [.authenticationRequired, .foreground]
        )
        let deny = UNNotificationAction(
            identifier: Self.denyAction,
            title: L10n.t("拒绝"),
            options: [.destructive, .authenticationRequired]
        )
        let category = UNNotificationCategory(
            identifier: Self.categoryID,
            actions: [allowOnce, allowSession, deny],
            intentIdentifiers: [],
            options: [.customDismissAction]
        )
        center.setNotificationCategories([category])
    }

    func requestAuthorization() async -> UNAuthorizationStatus {
        let current = await authorizationStatus()
        if current == .notDetermined {
            _ = try? await center.requestAuthorization(options: [.alert, .sound, .badge])
        }
        return await authorizationStatus()
    }

    func authorizationStatus() async -> UNAuthorizationStatus {
        await withCheckedContinuation { continuation in
            center.getNotificationSettings { settings in
                continuation.resume(returning: settings.authorizationStatus)
            }
        }
    }

    /// Process identity shared by approval, menu-bar, and success notifications.
    nonisolated static func subtitle(for request: SignRequest) -> String {
        "\(request.client.processIdentityLabel) → \(request.record.name)"
    }

    /// Stable facts captured from kernel process APIs and code signing at
    /// connection time. Path and origin chain identify the actual process even
    /// when an AI coding agent or shell spawned it.
    nonisolated static func detailLines(for request: SignRequest) -> [String] {
        var lines = [
            L10n.t("路径：%@", request.client.executablePath),
            L10n.t("进程来源：%@", request.client.originChainLabel),
        ]
        if let signing = request.client.signingDetail {
            lines.append(L10n.t("签名：%@", signing))
        } else {
            lines.append(L10n.t("签名：未签名或无法读取"))
        }
        return lines
    }

    func postSignRequest(_ request: SignRequest, timeout: TimeInterval, settings: SettingsSnapshot) {
        guard settings.notificationsEnabled,
              request.record.resolvedApprovalMode.includesNotification else { return }
        if NSApp.isActive && !settings.notifyWhenActive { return }

        let content = UNMutableNotificationContent()
        content.title = L10n.t("Clavis 签名请求")
        content.subtitle = Self.subtitle(for: request)
        var bodyLines = Self.detailLines(for: request)
        bodyLines.append("\(request.record.algorithm.displayName) · \(request.record.fingerprint.prefix(24))…")
        bodyLines.append(L10n.t("点击“允许”后仍需完成本机认证。"))
        content.body = bodyLines.joined(separator: "\n")
        content.categoryIdentifier = Self.categoryID
        content.threadIdentifier = Self.requestThreadIdentifier
        content.userInfo = ["requestID": request.id.uuidString]
        content.interruptionLevel = .active
        if settings.soundEnabled {
            content.sound = .default
        }

        let notification = UNNotificationRequest(
            identifier: request.id.uuidString,
            content: content,
            trigger: nil
        )
        center.add(notification) { error in
            if let error {
                ClavisLog.ui.error("Notification add failed: \(error.localizedDescription, privacy: .public)")
            }
        }
    }

    /// Informational result notification posted after a signature succeeds
    /// (the SSH client is then able to authenticate its connection). This is
    /// deliberately independent from the per-key approval notification: it
    /// has no actions, its own thread/identifier, and defaults to on.
    nonisolated static func shouldPostSignSuccess(settings: SettingsSnapshot) -> Bool {
        settings.resolvedNotifyOnSignSuccess
    }

    func postSignSucceeded(_ request: SignRequest, settings: SettingsSnapshot) {
        guard Self.shouldPostSignSuccess(settings: settings) else { return }

        let content = UNMutableNotificationContent()
        content.title = L10n.t("连接成功")
        content.subtitle = Self.subtitle(for: request)
        var bodyLines = [L10n.t("已使用密钥「%@」完成 SSH 认证。", request.record.name)]
        bodyLines.append(contentsOf: Self.detailLines(for: request))
        bodyLines.append("\(request.record.algorithm.displayName) · \(request.record.fingerprint.prefix(24))…")
        content.body = bodyLines.joined(separator: "\n")
        content.threadIdentifier = Self.successThreadIdentifier
        content.userInfo = ["kind": Self.successKind]
        content.interruptionLevel = .active
        if settings.soundEnabled {
            content.sound = .default
        }

        let notification = UNNotificationRequest(
            identifier: "success-\(request.id.uuidString)",
            content: content,
            trigger: nil
        )
        center.add(notification) { [center] error in
            if let error {
                ClavisLog.ui.error("Success notification add failed: \(error.localizedDescription, privacy: .public)")
            }
            Self.trimDelivered(in: center)
        }
    }

    func postInfo(
        title: String,
        body: String,
        subtitle: String? = nil,
        identifier: String = UUID().uuidString,
        sound: Bool = false
    ) {
        let content = UNMutableNotificationContent()
        content.title = title
        if let subtitle, !subtitle.isEmpty {
            content.subtitle = subtitle
        }
        content.body = body
        content.interruptionLevel = .active
        if sound {
            content.sound = .default
        }
        let request = UNNotificationRequest(identifier: identifier, content: content, trigger: nil)
        center.add(request) { [center] _ in
            Self.trimDelivered(in: center)
        }
    }

    /// Informational notifications accumulate in Notification Center; keep the
    /// most recent ones so a chatty agent cannot grow the list without bound.
    nonisolated private static func trimDelivered(in center: UNUserNotificationCenter, limit: Int = 20) {
        center.getDeliveredNotifications { delivered in
            guard delivered.count > limit else { return }
            let stale = delivered
                .sorted { $0.date > $1.date }
                .dropFirst(limit)
                .map(\.request.identifier)
            center.removeDeliveredNotifications(withIdentifiers: Array(stale))
        }
    }

    func remove(requestID: UUID) {
        center.removeDeliveredNotifications(withIdentifiers: [requestID.uuidString])
        center.removePendingNotificationRequests(withIdentifiers: [requestID.uuidString])
    }

    func removeAllDelivered() {
        center.removeAllDeliveredNotifications()
    }

    func openSystemNotificationSettings() {
        if let url = URL(string: "x-apple.systempreferences:com.apple.Notifications-Settings.extension") {
            NSWorkspace.shared.open(url)
        }
    }
}
