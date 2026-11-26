import Foundation
import Observation
import AppKit
import UserNotifications

@MainActor
@Observable
final class ApprovalCenter {
    static let shared = ApprovalCenter()

    private struct Pending {
        let request: SignRequest
        let continuation: CheckedContinuation<ApprovalDecision, Never>
        let timeoutTask: Task<Void, Never>
    }

    @ObservationIgnored private let signer = SigningService.shared
    @ObservationIgnored private let panel = ApprovalPanelController()
    private var pending: [UUID: Pending] = [:]
    private var grants: [String: Date] = [:]

    private(set) var pendingCount = 0
    var settings = SettingsSnapshot()
    var notificationsAuthorized = false

    private init() {}

    var activeGrantCount: Int {
        grants.values.filter { $0 > Date() }.count
    }

    func request(_ request: SignRequest) async -> ApprovalDecision {
        #if DEBUG
        if ProcessInfo.processInfo.environment["CLAVIS_DEV_AUTOAPPROVE"] == "1" {
            // Auto-approval skips the panel, not the authentication gate:
            // protected keys still require a real LocalAuthentication check.
            do {
                try await signer.authorize(
                    record: request.record,
                    clientKey: request.clientKey,
                    reason: biometricReason(for: request),
                    reuse: 0,
                    allowPasswordFallback: settings.allowPasswordFallback
                )
                return ApprovalDecision(
                    action: .allowOnce,
                    pin: nil,
                    source: .panel,
                    detail: "开发模式自动批准"
                )
            } catch {
                let message = (error as? LocalizedError)?.errorDescription ?? error.localizedDescription
                return ApprovalDecision(
                    action: .deny,
                    pin: nil,
                    source: .panel,
                    detail: "开发模式认证失败：\(message)"
                )
            }
        }
        #endif
        if let grantExpiry = validGrant(for: request), request.record.kind != .yubikeyPIV {
            let remaining = grantExpiry.timeIntervalSinceNow
            do {
                try await signer.authorize(
                    record: request.record,
                    clientKey: request.clientKey,
                    reason: biometricReason(for: request),
                    reuse: max(remaining, 0),
                    allowPasswordFallback: settings.allowPasswordFallback
                )
                return ApprovalDecision(
                    action: .allowSession,
                    pin: nil,
                    source: .sessionGrant,
                    detail: "会话授权有效"
                )
            } catch {
                grants.removeValue(forKey: request.clientGrantKey)
            }
        }

        let notificationWillPost = settings.notificationsEnabled
            && settings.notificationMode.includesNotification
            && (!NSApp.isActive || settings.notifyWhenActive)
        let shouldShowPanel = settings.notificationMode.includesPanel
            || request.requiresPIN
            || !notificationsAuthorized
            || !notificationWillPost

        return await withCheckedContinuation { continuation in
            let timeoutSeconds = max(settings.approvalTimeout, 5)
            let timeoutTask = Task { @MainActor [weak self] in
                try? await Task.sleep(nanoseconds: UInt64(timeoutSeconds * 1_000_000_000))
                guard !Task.isCancelled else { return }
                self?.timeout(requestID: request.id)
            }
            pending[request.id] = Pending(
                request: request,
                continuation: continuation,
                timeoutTask: timeoutTask
            )
            pendingCount = pending.count

            if shouldShowPanel {
                panel.show(request: request, settings: settings) { [weak self] remember, pin in
                    self?.allow(requestID: request.id, remember: remember, pin: pin, source: .panel)
                } onDeny: { [weak self] in
                    self?.deny(requestID: request.id, detail: "用户在面板中拒绝", source: .panel)
                }
            }

            NotificationService.shared.postSignRequest(
                request,
                timeout: settings.approvalTimeout,
                settings: settings
            )
        }
    }

    func handleNotificationAction(requestID: UUID, actionIdentifier: String) {
        guard let entry = pending[requestID] else {
            NotificationService.shared.postInfo(
                title: "签名请求已过期",
                body: "这个请求已经结束，未执行任何操作。"
            )
            NSApp.activate(ignoringOtherApps: true)
            return
        }

        switch actionIdentifier {
        case NotificationService.allowOnceAction:
            if entry.request.requiresPIN {
                panel.show(request: entry.request, settings: settings) { [weak self] remember, pin in
                    self?.allow(requestID: requestID, remember: remember, pin: pin, source: .notification)
                } onDeny: { [weak self] in
                    self?.deny(requestID: requestID, detail: "用户在通知面板中拒绝", source: .notification)
                }
                panel.focus(requestID: requestID)
            } else {
                allow(requestID: requestID, remember: false, pin: nil, source: .notification)
            }

        case NotificationService.allowSessionAction:
            if entry.request.requiresPIN {
                panel.show(request: entry.request, settings: settings) { [weak self] remember, pin in
                    self?.allow(requestID: requestID, remember: remember, pin: pin, source: .notification)
                } onDeny: { [weak self] in
                    self?.deny(requestID: requestID, detail: "用户在通知面板中拒绝", source: .notification)
                }
                panel.focus(requestID: requestID)
            } else {
                allow(requestID: requestID, remember: true, pin: nil, source: .notification)
            }

        case NotificationService.denyAction, UNNotificationDismissActionIdentifier:
            deny(requestID: requestID, detail: "通过通知拒绝", source: .notification)

        default:
            deny(requestID: requestID, detail: "未知通知操作", source: .notification)
        }
    }

    func allow(requestID: UUID, remember: Bool, pin: String?, source: ApprovalSource) {
        guard let entry = pending[requestID] else { return }
        panel.setAuthenticating(requestID: requestID, true)

        let pinData: Data?
        if entry.request.requiresPIN {
            guard let pin, !pin.isEmpty else {
                panel.setError(requestID: requestID, message: "请输入 YubiKey PIN。")
                panel.setAuthenticating(requestID: requestID, false)
                return
            }
            pinData = Data(pin.utf8)
        } else {
            pinData = nil
        }

        Task { @MainActor [weak self] in
            guard let self else { return }
            do {
                try await self.signer.authorize(
                    record: entry.request.record,
                    clientKey: entry.request.clientKey,
                    reason: self.biometricReason(for: entry.request),
                    reuse: remember ? self.settings.sessionGrantDuration : 0,
                    allowPasswordFallback: self.settings.allowPasswordFallback
                )
                if remember, self.settings.sessionGrantDuration > 0 {
                    self.grants[entry.request.clientGrantKey] = Date().addingTimeInterval(
                        self.settings.sessionGrantDuration
                    )
                }
                self.resolve(
                    requestID: requestID,
                    decision: ApprovalDecision(
                        action: remember ? .allowSession : .allowOnce,
                        pin: pinData,
                        source: source,
                        detail: remember ? "允许并记住会话" : "允许一次"
                    )
                )
            } catch {
                let message = (error as? LocalizedError)?.errorDescription ?? error.localizedDescription
                self.panel.setAuthenticating(requestID: requestID, false)
                self.panel.setError(requestID: requestID, message: message)
                if source == .notification && !self.settings.notificationMode.includesPanel {
                    self.panel.show(
                        request: entry.request,
                        settings: self.settings
                    ) { [weak self] remember, pin in
                        self?.allow(requestID: requestID, remember: remember, pin: pin, source: .notification)
                    } onDeny: { [weak self] in
                        self?.deny(requestID: requestID, detail: "认证失败后拒绝", source: .notification)
                    }
                }
            }
        }
    }

    func deny(requestID: UUID, detail: String, source: ApprovalSource) {
        guard let entry = pending[requestID] else { return }
        grants.removeValue(forKey: entry.request.clientGrantKey)
        resolve(
            requestID: requestID,
            decision: ApprovalDecision(action: .deny, pin: nil, source: source, detail: detail)
        )
    }

    func timeout(requestID: UUID) {
        guard pending[requestID] != nil else { return }
        resolve(requestID: requestID, decision: .timeout())
    }

    func cancelAll(detail: String) {
        grants.removeAll()
        for id in Array(pending.keys) {
            resolve(
                requestID: id,
                decision: ApprovalDecision(action: .deny, pin: nil, source: .automatic, detail: detail)
            )
        }
    }

    func clearGrants() {
        grants.removeAll()
    }

    func updateSettings(_ settings: SettingsSnapshot) {
        self.settings = settings
    }

    private func resolve(requestID: UUID, decision: ApprovalDecision) {
        guard let entry = pending.removeValue(forKey: requestID) else { return }
        entry.timeoutTask.cancel()
        pendingCount = pending.count
        panel.close(requestID: requestID)
        NotificationService.shared.remove(requestID: requestID)
        entry.continuation.resume(returning: decision)
    }

    private func validGrant(for request: SignRequest) -> Date? {
        guard settings.sessionGrantDuration > 0,
              let expiry = grants[request.clientGrantKey],
              expiry > Date() else { return nil }
        return expiry
    }

    private func biometricReason(for request: SignRequest) -> String {
        "\(request.client.displayName) 请求使用「\(request.record.name)」进行 SSH 签名"
    }
}

private extension SignRequest {
    var clientGrantKey: String {
        "\(record.id.uuidString)|\(clientKey)"
    }
}
