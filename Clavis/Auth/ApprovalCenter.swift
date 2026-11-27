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

    enum GrantScope: Equatable {
        case none
        case timed
        case untilQuit
    }

    /// Pure policy decision, kept separate from UI so it can be tested.
    nonisolated static func grantScope(
        policy: KeyAccessPolicy,
        remember: Bool,
        sessionDuration: TimeInterval
    ) -> GrantScope {
        guard remember else { return .none }
        switch policy {
        case .allowUntilQuit:
            return .untilQuit
        case .allowSession, .ask:
            return sessionDuration > 0 ? .timed : .none
        case .allowSilent, .deny:
            return .none
        }
    }

    @ObservationIgnored private let signer = SigningService.shared
    @ObservationIgnored private let panel = ApprovalPanelController()
    private var pending: [UUID: Pending] = [:]
    private var grants: [String: Date] = [:]
    /// Clients approved for the lifetime of this Clavis run (allowUntilQuit).
    private var runGrants: Set<String> = []

    private(set) var pendingCount = 0
    var settings = SettingsSnapshot()
    var notificationsAuthorized = false

    private init() {}

    var activeGrantCount: Int {
        grants.values.filter { $0 > Date() }.count + runGrants.count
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
                    detail: L10n.t("开发模式自动批准")
                )
            } catch {
                let message = (error as? LocalizedError)?.errorDescription ?? error.localizedDescription
                return ApprovalDecision(
                    action: .deny,
                    pin: nil,
                    source: .panel,
                    detail: L10n.t("开发模式认证失败：%@", message)
                )
            }
        }
        #endif

        // "No ask" policy: never show a panel. YubiKey still needs its PIN, so
        // it always falls through to the panel below.
        if request.record.accessPolicy == .allowSilent, !request.requiresPIN {
            do {
                try await signer.authorize(
                    record: request.record,
                    clientKey: request.clientKey,
                    reason: biometricReason(for: request),
                    reuse: settings.sessionGrantDuration,
                    allowPasswordFallback: settings.allowPasswordFallback
                )
                return ApprovalDecision(
                    action: .allowOnce,
                    pin: nil,
                    source: .automatic,
                    detail: L10n.t("策略：不询问")
                )
            } catch {
                let message = (error as? LocalizedError)?.errorDescription ?? error.localizedDescription
                return ApprovalDecision(
                    action: .deny,
                    pin: nil,
                    source: .automatic,
                    detail: L10n.t("自动允许失败：%@", message)
                )
            }
        }

        // "Allow for this run" policy: the first request per client was
        // approved earlier; reuse it until Clavis quits or the agent locks.
        if request.record.accessPolicy == .allowUntilQuit,
           !request.requiresPIN,
           runGrants.contains(request.clientGrantKey) {
            do {
                try await signer.authorize(
                    record: request.record,
                    clientKey: request.clientKey,
                    reason: biometricReason(for: request),
                    reuse: settings.sessionGrantDuration,
                    allowPasswordFallback: settings.allowPasswordFallback
                )
                return ApprovalDecision(
                    action: .allowOnce,
                    pin: nil,
                    source: .automatic,
                    detail: L10n.t("本次运行已允许")
                )
            } catch {
                runGrants.remove(request.clientGrantKey)
            }
        }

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
                    detail: L10n.t("会话授权有效")
                )
            } catch {
                grants.removeValue(forKey: request.clientGrantKey)
            }
        }

        let approvalMode = request.record.resolvedApprovalMode
        let notificationWillPost = settings.notificationsEnabled
            && approvalMode.includesNotification
            && (!NSApp.isActive || settings.notifyWhenActive)
        let shouldShowPanel = approvalMode.includesPanel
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
                    self?.deny(requestID: request.id, detail: L10n.t("用户在面板中拒绝"), source: .panel)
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
                title: L10n.t("签名请求已过期"),
                body: L10n.t("这个请求已经结束，未执行任何操作。")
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
                    self?.deny(requestID: requestID, detail: L10n.t("用户在通知面板中拒绝"), source: .notification)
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
                    self?.deny(requestID: requestID, detail: L10n.t("用户在通知面板中拒绝"), source: .notification)
                }
                panel.focus(requestID: requestID)
            } else {
                allow(requestID: requestID, remember: true, pin: nil, source: .notification)
            }

        case NotificationService.denyAction, UNNotificationDismissActionIdentifier:
            deny(requestID: requestID, detail: L10n.t("通过通知拒绝"), source: .notification)

        default:
            deny(requestID: requestID, detail: L10n.t("未知通知操作"), source: .notification)
        }
    }

    func allow(requestID: UUID, remember: Bool, pin: String?, source: ApprovalSource) {
        guard let entry = pending[requestID] else { return }
        panel.setAuthenticating(requestID: requestID, true)

        let pinData: Data?
        if entry.request.requiresPIN {
            guard let pin, !pin.isEmpty else {
                panel.setError(requestID: requestID, message: L10n.t("请输入 YubiKey PIN。"))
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
                let scope = Self.grantScope(
                    policy: entry.request.record.accessPolicy,
                    remember: remember,
                    sessionDuration: self.settings.sessionGrantDuration
                )
                let detail: String
                switch scope {
                case .untilQuit:
                    self.runGrants.insert(entry.request.clientGrantKey)
                    detail = L10n.t("允许直到 Clavis 退出或锁定")
                case .timed:
                    self.grants[entry.request.clientGrantKey] = Date().addingTimeInterval(
                        self.settings.sessionGrantDuration
                    )
                    detail = L10n.t("允许并在 %@ 秒内复用", String(Int(self.settings.sessionGrantDuration)))
                case .none:
                    detail = L10n.t("允许一次")
                }
                self.resolve(
                    requestID: requestID,
                    decision: ApprovalDecision(
                        action: scope == .none ? .allowOnce : .allowSession,
                        pin: pinData,
                        source: source,
                        detail: detail
                    )
                )
            } catch {
                let message = (error as? LocalizedError)?.errorDescription ?? error.localizedDescription
                self.panel.setAuthenticating(requestID: requestID, false)
                self.panel.setError(requestID: requestID, message: message)
                if source == .notification && !entry.request.record.resolvedApprovalMode.includesPanel {
                    self.panel.show(
                        request: entry.request,
                        settings: self.settings
                    ) { [weak self] remember, pin in
                        self?.allow(requestID: requestID, remember: remember, pin: pin, source: .notification)
                    } onDeny: { [weak self] in
                        self?.deny(requestID: requestID, detail: L10n.t("认证失败后拒绝"), source: .notification)
                    }
                }
            }
        }
    }

    func deny(requestID: UUID, detail: String, source: ApprovalSource) {
        guard let entry = pending[requestID] else { return }
        grants.removeValue(forKey: entry.request.clientGrantKey)
        runGrants.remove(entry.request.clientGrantKey)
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
        runGrants.removeAll()
        for id in Array(pending.keys) {
            resolve(
                requestID: id,
                decision: ApprovalDecision(action: .deny, pin: nil, source: .automatic, detail: detail)
            )
        }
    }

    func clearGrants() {
        grants.removeAll()
        runGrants.removeAll()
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
        L10n.t("%@ 请求使用「%@」进行 SSH 签名", request.client.displayName, request.record.name)
    }
}

private extension SignRequest {
    var clientGrantKey: String {
        "\(record.id.uuidString)|\(clientKey)"
    }
}
