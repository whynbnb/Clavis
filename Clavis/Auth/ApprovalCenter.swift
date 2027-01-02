import Foundation
import Observation
import AppKit
import UserNotifications

/// Shared caps for queued approval work. A single SSH connection can pipeline
/// up to 32 requests and a client may open many connections, so without a cap
/// a stream of prompts could bury the screen and the agent.
enum ApprovalCapacity {
    /// Panels/notifications the UI process will keep open at once.
    static let maxPendingPanels = 8
    /// Requests the background agent will work on at once (including the
    /// LocalAuthentication step before a panel is shown).
    static let maxConcurrentRequests = 32
    /// One client must not be able to occupy the whole queue. A single SSH
    /// connection can pipeline many requests, so these are deliberately above
    /// the normal one-at-a-time pattern but below the global caps.
    static let maxPendingPerClient = 4
    static let maxConcurrentPerClient = 8

    static func isOverloaded(_ count: Int, limit: Int) -> Bool {
        count >= limit
    }

    static func isClientOverloaded(_ count: Int, pending: Bool) -> Bool {
        isOverloaded(count, limit: pending ? maxPendingPerClient : maxConcurrentPerClient)
    }
}

/// What the UI wants the background agent to do with a remote approval.
enum RemoteApprovalOutcome: Sendable {
    case allow(requestID: UUID, remember: Bool, pin: Data?)
    case deny(requestID: UUID)
    case cancel(requestID: UUID)
}

@MainActor
@Observable
final class ApprovalCenter {
    static let shared = ApprovalCenter()

    private final class Pending {
        let request: SignRequest
        var timeoutTask: Task<Void, Never>
        /// Set for in-process requests (self-test). Remote requests leave this
        /// nil and are resolved by the background agent.
        let localCompletion: ((ApprovalDecision) -> Void)?

        init(
            request: SignRequest,
            timeoutTask: Task<Void, Never>,
            localCompletion: ((ApprovalDecision) -> Void)?
        ) {
            self.request = request
            self.timeoutTask = timeoutTask
            self.localCompletion = localCompletion
        }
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
    /// Local requests currently being evaluated (including automatic and
    /// authentication stages), mirroring the daemon-side concurrency caps.
    private var inFlight = 0
    private var clientInFlight: [String: Int] = [:]
    /// Clients approved for the lifetime of this Clavis run (allowUntilQuit).
    private var runGrants: Set<String> = []

    private(set) var pendingCount = 0
    private(set) var pendingList: [SignRequest] = []
    var settings = SettingsSnapshot()
    var notificationsAuthorized = false

    /// Set by AppModel when the UI is connected to a background agent.
    /// Returns false if the control message could not be written.
    @ObservationIgnored var remoteOutcomeHandler: ((RemoteApprovalOutcome) -> Bool)?

    private init() {}

    var activeGrantCount: Int {
        grants.values.filter { $0 > Date() }.count + runGrants.count
    }

    // MARK: - In-process requests (self-test / fallback mode)

    func request(_ request: SignRequest) async -> ApprovalDecision {
        let clientKey = request.clientKey
        guard !ApprovalCapacity.isOverloaded(
            inFlight,
            limit: ApprovalCapacity.maxConcurrentRequests
        ) else {
            return ApprovalDecision(
                action: .deny,
                pin: nil,
                source: .automatic,
                detail: L10n.t("待确认的签名请求过多，请稍后重试")
            )
        }
        guard !ApprovalCapacity.isClientOverloaded(
            clientInFlight[clientKey, default: 0],
            pending: false
        ) else {
            return ApprovalDecision(
                action: .deny,
                pin: nil,
                source: .automatic,
                detail: L10n.t("这个客户端待确认的请求过多，请稍后重试")
            )
        }
        inFlight += 1
        clientInFlight[clientKey, default: 0] += 1
        defer {
            inFlight -= 1
            let remaining = (clientInFlight[clientKey] ?? 1) - 1
            if remaining <= 0 {
                clientInFlight.removeValue(forKey: clientKey)
            } else {
                clientInFlight[clientKey] = remaining
            }
        }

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
                    reuse: 0,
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
        // approved earlier; reuse it until the background agent stops or the agent locks.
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

        guard !ApprovalCapacity.isOverloaded(
            pending.count,
            limit: ApprovalCapacity.maxPendingPanels
        ) else {
            return ApprovalDecision(
                action: .deny,
                pin: nil,
                source: .automatic,
                detail: L10n.t("待确认的签名请求过多，请稍后重试")
            )
        }
        guard !ApprovalCapacity.isClientOverloaded(
            pendingCount(for: request.clientKey),
            pending: true
        ) else {
            return ApprovalDecision(
                action: .deny,
                pin: nil,
                source: .automatic,
                detail: L10n.t("这个客户端待确认的请求过多，请稍后重试")
            )
        }

        return await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                if Task.isCancelled {
                    continuation.resume(returning: Self.abandonedDecision)
                    return
                }
                present(request, localCompletion: { continuation.resume(returning: $0) })
            }
        } onCancel: {
            Task { @MainActor [weak self] in
                self?.resolve(requestID: request.id, decision: Self.abandonedDecision)
            }
        }
    }

    /// Used when the SSH client disconnects while its request is waiting.
    private static var abandonedDecision: ApprovalDecision {
        ApprovalDecision(
            action: .deny,
            pin: nil,
            source: .automatic,
            detail: L10n.t("请求方已断开")
        )
    }

    // MARK: - Remote requests (background agent)

    /// Called by the control client when the agent asks the UI to present a
    /// request. The agent performs authentication and signing after the user
    /// approves; the UI only collects the decision.
    func presentRemote(_ request: SignRequest) {
        guard pending[request.id] == nil else {
            // The daemon resends pending requests after a UI reconnect. If a
            // previous allow could not be delivered, re-enable the panel.
            panel.setAuthenticating(requestID: request.id, false)
            MenuBarState.shared.noteActivity()
            if panel.hasPanel(requestID: request.id) {
                panel.focus(requestID: request.id)
            }
            return
        }
        guard !ApprovalCapacity.isOverloaded(
            pending.count,
            limit: ApprovalCapacity.maxPendingPanels
        ) else {
            // Refuse the overflow instead of silently dropping it, so the
            // agent can finish the SSH request and the client is not left
            // waiting for a panel that will never appear.
            ClavisLog.ui.error("Refusing approval request: too many pending panels")
            MenuBarState.shared.noteActivity()
            _ = remoteOutcomeHandler?(.deny(requestID: request.id))
            return
        }
        guard !ApprovalCapacity.isClientOverloaded(
            pendingCount(for: request.clientKey),
            pending: true
        ) else {
            ClavisLog.ui.error("Refusing approval request: client queue is full")
            MenuBarState.shared.noteActivity()
            _ = remoteOutcomeHandler?(.deny(requestID: request.id))
            return
        }
        present(request, localCompletion: nil)
    }

    func remoteResolved(requestID: UUID, detail: String?) {
        guard pending[requestID] != nil else { return }
        resolve(
            requestID: requestID,
            decision: ApprovalDecision(
                action: .deny,
                pin: nil,
                source: .automatic,
                detail: detail ?? L10n.t("请求已结束")
            ),
            notifyDaemon: false
        )
    }

    func remoteAuthenticationFailed(requestID: UUID, message: String) {
        guard let entry = pending[requestID] else { return }
        panel.setAuthenticating(requestID: requestID, false)
        entry.timeoutTask.cancel()
        entry.timeoutTask = makeTimeoutTask(
            requestID: requestID,
            seconds: max(settings.approvalTimeout, 5) + 5
        )
        if panel.hasPanel(requestID: requestID) {
            panel.setError(requestID: requestID, message: message)
        } else {
            presentPanel(for: entry.request, source: .menuBar)
            panel.setError(requestID: requestID, message: message)
        }
    }

    // MARK: - Presentation

    private func present(
        _ request: SignRequest,
        localCompletion: ((ApprovalDecision) -> Void)?
    ) {
        let approvalMode = request.record.resolvedApprovalMode
        let notificationRequested = settings.notificationsEnabled && approvalMode.includesNotification
        let notificationWillPost = notificationRequested
            && notificationsAuthorized
            && (!NSApp.isActive || settings.notifyWhenActive)
        let panelRequested = approvalMode.includesPanel
        let menuBarRequested = approvalMode.includesMenuBar
        let notificationUnavailable = notificationRequested && !notificationsAuthorized
        let noUsablePath = !panelRequested && !menuBarRequested && !notificationWillPost
        let shouldShowPanel = panelRequested || notificationUnavailable || noUsablePath

        let timeoutSeconds = max(settings.approvalTimeout, 5)
            + (localCompletion == nil ? 5 : 0)
        let timeoutTask = makeTimeoutTask(requestID: request.id, seconds: timeoutSeconds)
        pending[request.id] = Pending(
            request: request,
            timeoutTask: timeoutTask,
            localCompletion: localCompletion
        )
        refreshPending()

        if shouldShowPanel {
            presentPanel(for: request, source: localCompletion == nil ? .menuBar : .panel)
        }

        if notificationWillPost {
            NotificationService.shared.postSignRequest(
                request,
                timeout: settings.approvalTimeout,
                settings: settings
            )
        }

        if menuBarRequested {
            MenuBarState.shared.noteActivity()
            if settings.notificationsEnabled && notificationsAuthorized {
                var bodyLines = NotificationService.detailLines(for: request)
                bodyLines.append(L10n.t("点击菜单栏的 Clavis 图标进行确认。"))
                NotificationService.shared.postInfo(
                    title: L10n.t("Clavis 签名请求"),
                    body: bodyLines.joined(separator: "\n"),
                    subtitle: NotificationService.subtitle(for: request),
                    sound: settings.soundEnabled
                )
            } else if settings.soundEnabled {
                NSSound.beep()
            }
        }
    }

    private func presentPanel(for request: SignRequest, source: ApprovalSource) {
        panel.show(request: request, settings: settings) { [weak self] remember, pin in
            self?.allow(requestID: request.id, remember: remember, pin: pin, source: source)
        } onDeny: { [weak self] in
            self?.deny(requestID: request.id, detail: L10n.t("用户在面板中拒绝"), source: source)
        }
    }

    // MARK: - Decisions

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
                presentPanel(for: entry.request, source: .notification)
                panel.focus(requestID: requestID)
            } else {
                allow(requestID: requestID, remember: false, pin: nil, source: .notification)
            }

        case NotificationService.allowSessionAction:
            if entry.request.requiresPIN {
                presentPanel(for: entry.request, source: .notification)
                panel.focus(requestID: requestID)
            } else {
                allow(requestID: requestID, remember: true, pin: nil, source: .notification)
            }

        case NotificationService.denyAction, UNNotificationDismissActionIdentifier:
            deny(requestID: requestID, detail: L10n.t("通过通知拒绝"), source: .notification)

        case UNNotificationDefaultActionIdentifier:
            // Tapping the notification body opens the approval path; it must
            // never be treated as an unknown action that denies the request.
            NSApp.activate(ignoringOtherApps: true)
            if !panel.hasPanel(requestID: requestID) {
                presentPanel(for: entry.request, source: .notification)
            }
            panel.focus(requestID: requestID)
            MenuBarState.shared.noteActivity()

        default:
            deny(requestID: requestID, detail: L10n.t("未知通知操作"), source: .notification)
        }
    }

    func allow(requestID: UUID, remember: Bool, pin: String?, source: ApprovalSource) {
        guard let entry = pending[requestID] else { return }

        var pinData: Data?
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

        // Remote: the background agent owns authentication and signing. It
        // reports success/failure back over the control channel. The control
        // message is encoded synchronously, so the PIN can be wiped on return.
        if entry.localCompletion == nil {
            panel.setAuthenticating(requestID: requestID, true)
            let sent = remoteOutcomeHandler?(
                .allow(requestID: requestID, remember: remember, pin: pinData)
            ) ?? false
            pinData?.wipe()
            if !sent {
                panel.setAuthenticating(requestID: requestID, false)
                panel.setError(
                    requestID: requestID,
                    message: L10n.t("后台 Agent 未连接，无法提交确认。")
                )
            }
            return
        }

        panel.setAuthenticating(requestID: requestID, true)

        // Local: the task starts after this function returns, so the captured
        // box must keep the PIN alive until the decision owns it. AgentService
        // wipes `ApprovalDecision.pin` after signing.
        Task { @MainActor [weak self] in
            guard let self else {
                pinData?.wipe()
                return
            }
            guard self.pending[requestID] != nil else {
                pinData?.wipe()
                return
            }
            do {
                try await self.signer.authorize(
                    record: entry.request.record,
                    clientKey: entry.request.clientKey,
                    reason: self.biometricReason(for: entry.request),
                    reuse: remember ? self.settings.sessionGrantDuration : 0,
                    allowPasswordFallback: self.settings.allowPasswordFallback
                )
                guard self.pending[requestID] != nil, !Task.isCancelled else {
                    pinData?.wipe()
                    return
                }
                let scope = Self.grantScope(
                    policy: entry.request.record.accessPolicy,
                    remember: remember,
                    sessionDuration: self.settings.sessionGrantDuration
                )
                let detail: String
                switch scope {
                case .untilQuit:
                    self.runGrants.insert(entry.request.clientGrantKey)
                    detail = L10n.t("允许直到后台 Agent 停止或锁定")
                case .timed:
                    self.grants[entry.request.clientGrantKey] = Date().addingTimeInterval(
                        self.settings.sessionGrantDuration
                    )
                    detail = L10n.t("允许并在 %@ 秒内复用", String(Int(self.settings.sessionGrantDuration)))
                case .none:
                    detail = L10n.t("允许一次")
                }
                let decision = ApprovalDecision(
                    action: scope == .none ? .allowOnce : .allowSession,
                    pin: pinData,
                    source: source,
                    detail: detail
                )
                // Hand ownership to the decision before resuming the caller.
                pinData = nil
                self.resolve(requestID: requestID, decision: decision)
            } catch {
                pinData?.wipe()
                guard self.pending[requestID] != nil else { return }
                let message = (error as? LocalizedError)?.errorDescription ?? error.localizedDescription
                self.panel.setAuthenticating(requestID: requestID, false)
                self.panel.setError(requestID: requestID, message: message)
                if source == .notification && !entry.request.record.resolvedApprovalMode.includesPanel {
                    self.presentPanel(for: entry.request, source: .notification)
                    self.panel.setError(requestID: requestID, message: message)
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
            decision: ApprovalDecision(action: .deny, pin: nil, source: source, detail: detail),
            notifyDaemon: entry.localCompletion == nil
        )
    }

    func timeout(requestID: UUID) {
        guard pending[requestID] != nil else { return }
        let remote = pending[requestID]?.localCompletion == nil
        resolve(requestID: requestID, decision: .timeout(), notifyDaemon: remote)
    }

    func cancelAll(detail: String) {
        grants.removeAll()
        runGrants.removeAll()
        for id in Array(pending.keys) {
            let remote = pending[id]?.localCompletion == nil
            resolve(
                requestID: id,
                decision: ApprovalDecision(action: .deny, pin: nil, source: .automatic, detail: detail),
                notifyDaemon: remote
            )
        }
    }

    /// Drops remote requests whose daemon channel has gone away without trying
    /// to write a decision back over the dead channel.
    func cancelRemotePending(detail: String) {
        for id in Array(pending.keys) where pending[id]?.localCompletion == nil {
            resolve(
                requestID: id,
                decision: ApprovalDecision(
                    action: .deny,
                    pin: nil,
                    source: .automatic,
                    detail: detail
                ),
                notifyDaemon: false
            )
        }
    }

    func clearGrants() {
        grants.removeAll()
        runGrants.removeAll()
    }

    func updateSettings(_ settings: SettingsSnapshot) {
        self.settings = settings
        if settings.sessionGrantDuration <= 0 {
            grants.removeAll()
        } else {
            let latest = Date().addingTimeInterval(settings.sessionGrantDuration)
            grants = grants.mapValues { min($0, latest) }
        }
    }

    // MARK: - Internals

    private func pendingCount(for clientKey: String) -> Int {
        pending.values.reduce(into: 0) { count, entry in
            if entry.request.clientKey == clientKey {
                count += 1
            }
        }
    }

    private func resolve(
        requestID: UUID,
        decision: ApprovalDecision,
        notifyDaemon: Bool = false
    ) {
        guard let entry = pending.removeValue(forKey: requestID) else { return }
        entry.timeoutTask.cancel()
        refreshPending()
        panel.close(requestID: requestID)
        NotificationService.shared.remove(requestID: requestID)
        if let completion = entry.localCompletion {
            completion(decision)
        } else if notifyDaemon {
            remoteOutcomeHandler?(.cancel(requestID: requestID))
        }
    }

    private func refreshPending() {
        pendingCount = pending.count
        pendingList = pending.values
            .map(\.request)
            .sorted { $0.createdAt < $1.createdAt }
        MenuBarState.shared.updatePending(pending.count)
    }

    private func makeTimeoutTask(requestID: UUID, seconds: TimeInterval) -> Task<Void, Never> {
        Task { @MainActor [weak self] in
            try? await Task.sleep(nanoseconds: UInt64(seconds * 1_000_000_000))
            guard !Task.isCancelled, let self else { return }
            let remote = self.pending[requestID]?.localCompletion == nil
            self.resolve(
                requestID: requestID,
                decision: .timeout(),
                notifyDaemon: remote
            )
        }
    }

    private func validGrant(for request: SignRequest) -> Date? {
        let now = Date()
        grants = grants.filter { $0.value > now }
        guard settings.sessionGrantDuration > 0,
              let expiry = grants[request.clientGrantKey],
              expiry > now else { return nil }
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
