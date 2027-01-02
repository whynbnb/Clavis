import Foundation
import AppKit
import Observation

/// Policy and approval orchestration for the background agent. It owns the
/// session/run grants and the LocalAuthentication step, and asks the UI to
/// present the request over the control channel. Signing never happens in the
/// UI process for SSH traffic.
@MainActor
@Observable
final class DaemonApprovalCenter {
    private struct RemoteDecision: Sendable {
        let allow: Bool
        let remember: Bool
        var pin: Data?
        var detail: String? = nil
    }

    private final class AuthState {
        var cancelled = false
    }

    private final class Pending {
        let request: SignRequest
        let continuation: CheckedContinuation<RemoteDecision, Never>
        let timeoutTask: Task<Void, Never>

        init(
            request: SignRequest,
            continuation: CheckedContinuation<RemoteDecision, Never>,
            timeoutTask: Task<Void, Never>
        ) {
            self.request = request
            self.continuation = continuation
            self.timeoutTask = timeoutTask
        }
    }

    private let signer = SigningService.shared
    private var pending: [UUID: Pending] = [:]
    /// Requests whose approval decision arrived and are currently running
    /// LocalAuthentication / signing. Kept so a late cancel, timeout, or lock
    /// can still stop the request before it signs.
    private var activeAuth: [UUID: AuthState] = [:]
    private var grants: [String: Date] = [:]
    private var runGrants: Set<String> = []
    /// Requests currently being evaluated, including ones still in the
    /// automatic/authentication stages before they reach `pending`.
    private var inFlight = 0
    /// In-flight requests per client, so one process cannot occupy the whole
    /// concurrency budget.
    private var clientInFlight: [String: Int] = [:]

    var settings: SettingsSnapshot
    @ObservationIgnored var send: @MainActor (ControlMessage) -> Void = { _ in }
    @ObservationIgnored var hasUIClient: () -> Bool = { false }

    @ObservationIgnored private var lastWakeAttempt: Date?

    init(settings: SettingsSnapshot) {
        self.settings = settings
    }

    var pendingRequests: [SignRequest] {
        pending.values.map(\.request).sorted { $0.createdAt < $1.createdAt }
    }

    func updateSettings(_ settings: SettingsSnapshot) {
        self.settings = settings
        clampTimedGrants()
    }

    /// Policy relinking: changing a key's access policy or approval mode must
    /// not leave an old automatic grant alive. Cancel any LocalAuthentication
    /// already in progress for a previously granted request as well.
    func clearGrants() {
        grants.removeAll()
        runGrants.removeAll()
        for state in activeAuth.values {
            state.cancelled = true
        }
    }

    private func clampTimedGrants() {
        if settings.sessionGrantDuration <= 0 {
            grants.removeAll()
            return
        }
        let latest = Date().addingTimeInterval(settings.sessionGrantDuration)
        grants = grants.mapValues { min($0, latest) }
    }

    func cancelAll(detail: String) {
        grants.removeAll()
        runGrants.removeAll()
        for state in activeAuth.values {
            state.cancelled = true
        }
        for id in Array(pending.keys) {
            finish(
                requestID: id,
                decision: RemoteDecision(allow: false, remember: false, pin: nil),
                endDetail: detail
            )
        }
    }

    // MARK: - Request flow

    func request(_ request: SignRequest) async -> ApprovalDecision {
        let clientKey = request.clientKey
        guard !ApprovalCapacity.isOverloaded(
            inFlight,
            limit: ApprovalCapacity.maxConcurrentRequests
        ) else {
            ClavisLog.agent.error("Refusing approval request: too many in flight")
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
            ClavisLog.agent.error("Refusing approval request: client concurrency limit")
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
                    detail: L10n.t("开发模式自动批准")
                )
            } catch {
                let message = (error as? LocalizedError)?.errorDescription ?? error.localizedDescription
                return ApprovalDecision(
                    action: .deny,
                    pin: nil,
                    source: .automatic,
                    detail: L10n.t("开发模式认证失败：%@", message)
                )
            }
        }
        #endif

        // "No ask" policy: no UI. YubiKey needs a PIN, so it falls through.
        if request.record.accessPolicy == .allowSilent, !request.requiresPIN {
            if let decision = await automaticDecision(
                for: request,
                detail: L10n.t("策略：不询问"),
                reuse: 0
            ) {
                return decision
            }
        }

        if request.record.accessPolicy == .allowUntilQuit,
           !request.requiresPIN,
           runGrants.contains(request.clientGrantKey) {
            if let decision = await automaticDecision(
                for: request,
                detail: L10n.t("本次运行已允许"),
                reuse: settings.sessionGrantDuration,
                dropGrantOnFailure: true
            ) {
                return decision
            }
        }

        if let expiry = validGrant(for: request), request.record.kind != .yubikeyPIV {
            if let decision = await automaticDecision(
                for: request,
                detail: L10n.t("会话授权有效"),
                reuse: max(expiry.timeIntervalSinceNow, 0),
                dropGrantOnFailure: true
            ) {
                return decision
            }
        }

        guard await ensureUI() else {
            return ApprovalDecision(
                action: .deny,
                pin: nil,
                source: .automatic,
                detail: L10n.t("无法启动 Clavis 界面，签名请求已拒绝")
            )
        }

        var notifyUI = true
        while true {
            var decision = await waitForDecision(request, notifyUI: notifyUI)
            notifyUI = false
            guard decision.allow else {
                send(ControlMessage(kind: .approvalResolved, requestID: request.id, detail: L10n.t("已拒绝")))
                return ApprovalDecision(
                    action: .deny,
                    pin: nil,
                    source: approvalSource(for: request),
                    detail: decision.detail ?? L10n.t("用户拒绝")
                )
            }

            // Hand the only retained PIN reference to the caller; the agent
            // wipes it after signing.
            var pin = decision.pin
            decision.pin = nil
            let authState = activeAuth[request.id] ?? {
                let state = AuthState()
                activeAuth[request.id] = state
                return state
            }()

            if Task.isCancelled || authState.cancelled {
                activeAuth.removeValue(forKey: request.id)
                pin?.wipe()
                send(ControlMessage(
                    kind: .approvalResolved,
                    requestID: request.id,
                    detail: L10n.t("请求已取消")
                ))
                return ApprovalDecision(
                    action: .deny,
                    pin: nil,
                    source: approvalSource(for: request),
                    detail: L10n.t("请求已取消")
                )
            }

            do {
                try await signer.authorize(
                    record: request.record,
                    clientKey: request.clientKey,
                    reason: biometricReason(for: request),
                    reuse: decision.remember ? settings.sessionGrantDuration : 0,
                    allowPasswordFallback: settings.allowPasswordFallback
                )
            } catch {
                activeAuth.removeValue(forKey: request.id)
                pin?.wipe()
                if authState.cancelled || Task.isCancelled {
                    send(ControlMessage(
                        kind: .approvalResolved,
                        requestID: request.id,
                        detail: L10n.t("请求已取消")
                    ))
                    return ApprovalDecision(
                        action: .deny,
                        pin: nil,
                        source: approvalSource(for: request),
                        detail: L10n.t("请求已取消")
                    )
                }
                let message = (error as? LocalizedError)?.errorDescription ?? error.localizedDescription
                send(ControlMessage(kind: .approvalAuthFailed, requestID: request.id, message: message))
                continue
            }

            let cancelled = authState.cancelled || Task.isCancelled
            activeAuth.removeValue(forKey: request.id)
            if cancelled {
                pin?.wipe()
                send(ControlMessage(
                    kind: .approvalResolved,
                    requestID: request.id,
                    detail: L10n.t("请求已取消")
                ))
                return ApprovalDecision(
                    action: .deny,
                    pin: nil,
                    source: approvalSource(for: request),
                    detail: L10n.t("请求已取消")
                )
            }

            let scope = ApprovalCenter.grantScope(
                policy: request.record.accessPolicy,
                remember: decision.remember,
                sessionDuration: settings.sessionGrantDuration
            )
            let detail: String
            switch scope {
            case .untilQuit:
                runGrants.insert(request.clientGrantKey)
                detail = L10n.t("允许直到后台 Agent 停止或锁定")
            case .timed:
                grants[request.clientGrantKey] = Date().addingTimeInterval(settings.sessionGrantDuration)
                detail = L10n.t("允许并在 %@ 秒内复用", String(Int(settings.sessionGrantDuration)))
            case .none:
                detail = L10n.t("允许一次")
            }
            send(ControlMessage(kind: .approvalResolved, requestID: request.id, detail: detail))
            return ApprovalDecision(
                action: scope == .none ? .allowOnce : .allowSession,
                pin: pin,
                source: approvalSource(for: request),
                detail: detail
            )
        }
    }

    /// Called by the control server for messages from the UI.
    func receiveDecision(requestID: UUID, allow: Bool, remember: Bool, pin: Data?) {
        guard let entry = pending[requestID] else {
            // The decision already resumed the request and it is authenticating.
            // A late denial/cancel (window closed, timeout, lock) must still
            // prevent signing.
            if !allow, let state = activeAuth[requestID] {
                state.cancelled = true
            }
            var discarded = pin
            discarded?.wipe()
            return
        }
        entry.timeoutTask.cancel()
        pending.removeValue(forKey: requestID)
        if allow {
            activeAuth[requestID] = AuthState()
        }
        entry.continuation.resume(
            returning: RemoteDecision(allow: allow, remember: remember, pin: pin)
        )
    }

    func cancelRemote(requestID: UUID) {
        guard let entry = pending[requestID] else {
            activeAuth[requestID]?.cancelled = true
            return
        }
        entry.timeoutTask.cancel()
        pending.removeValue(forKey: requestID)
        entry.continuation.resume(
            returning: RemoteDecision(allow: false, remember: false, pin: nil)
        )
        send(ControlMessage(kind: .approvalResolved, requestID: requestID, detail: L10n.t("界面已关闭")))
    }

    // MARK: - Helpers

    private func automaticDecision(
        for request: SignRequest,
        detail: String,
        reuse: TimeInterval,
        dropGrantOnFailure: Bool = false
    ) async -> ApprovalDecision? {
        do {
            try await signer.authorize(
                record: request.record,
                clientKey: request.clientKey,
                reason: biometricReason(for: request),
                reuse: reuse,
                allowPasswordFallback: settings.allowPasswordFallback
            )
            return ApprovalDecision(
                action: .allowOnce,
                pin: nil,
                source: .automatic,
                detail: detail
            )
        } catch {
            if dropGrantOnFailure {
                grants.removeValue(forKey: request.clientGrantKey)
                runGrants.remove(request.clientGrantKey)
                return nil
            }
            let message = (error as? LocalizedError)?.errorDescription ?? error.localizedDescription
            return ApprovalDecision(
                action: .deny,
                pin: nil,
                source: .automatic,
                detail: L10n.t("自动允许失败：%@", message)
            )
        }
    }

    private func waitForDecision(_ request: SignRequest, notifyUI: Bool) async -> RemoteDecision {
        await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                if Task.isCancelled {
                    // The SSH client already went away; resolve immediately so
                    // no panel is presented for an abandoned request.
                    continuation.resume(returning: RemoteDecision(
                        allow: false,
                        remember: false,
                        pin: nil,
                        detail: L10n.t("请求方已断开")
                    ))
                    return
                }
                let timeout = max(settings.approvalTimeout, 5)
                let timeoutTask = Task { @MainActor [weak self] in
                    try? await Task.sleep(nanoseconds: UInt64(timeout * 1_000_000_000))
                    guard !Task.isCancelled, let self, self.pending[request.id] != nil else { return }
                    self.finish(
                        requestID: request.id,
                        decision: RemoteDecision(allow: false, remember: false, pin: nil),
                        endDetail: L10n.t("等待用户确认超时")
                    )
                }
                pending[request.id] = Pending(
                    request: request,
                    continuation: continuation,
                    timeoutTask: timeoutTask
                )
                if notifyUI {
                    send(ControlMessage(kind: .signRequest, request: request))
                }
            }
        } onCancel: {
            Task { @MainActor [weak self] in
                guard let self, self.pending[request.id] != nil else { return }
                self.finish(
                    requestID: request.id,
                    decision: RemoteDecision(
                        allow: false,
                        remember: false,
                        pin: nil,
                        detail: L10n.t("请求方已断开")
                    ),
                    endDetail: L10n.t("请求方已断开")
                )
            }
        }
    }

    private func finish(requestID: UUID, decision: RemoteDecision, endDetail: String) {
        guard let entry = pending.removeValue(forKey: requestID) else { return }
        entry.timeoutTask.cancel()
        send(ControlMessage(kind: .requestEnded, requestID: requestID, detail: endDetail))
        entry.continuation.resume(returning: decision)
    }

    private func validGrant(for request: SignRequest) -> Date? {
        let now = Date()
        grants = grants.filter { $0.value > now }
        guard settings.sessionGrantDuration > 0,
              let expiry = grants[request.clientGrantKey],
              expiry > now else { return nil }
        return expiry
    }

    private func approvalSource(for request: SignRequest) -> ApprovalSource {
        switch request.record.resolvedApprovalMode {
        case .menuBar: return .menuBar
        case .panelAndNotification, .panelOnly: return .panel
        case .notificationOnly: return .notification
        }
    }

    private func biometricReason(for request: SignRequest) -> String {
        L10n.t("%@ 请求使用「%@」进行 SSH 签名", request.client.displayName, request.record.name)
    }

    private func ensureUI() async -> Bool {
        if hasUIClient() { return true }
        wakeUI()
        let deadline = Date().addingTimeInterval(15)
        while Date() < deadline {
            if hasUIClient() { return true }
            do {
                try await Task.sleep(nanoseconds: 120_000_000)
            } catch {
                // Cancellation means the SSH client went away; stop polling
                // instead of spinning on an immediately failing sleep.
                return false
            }
        }
        return hasUIClient()
    }

    /// Launch (or activate) the UI in background mode. The main window is
    /// suppressed, so only the menu bar/notification path appears.
    private func wakeUI() {
        if let last = lastWakeAttempt, Date().timeIntervalSince(last) < 2 { return }
        lastWakeAttempt = Date()
        let appURL = Bundle.main.bundleURL
        guard appURL.pathExtension == "app" else { return }
        // LaunchServices may not forward custom arguments to an app launch,
        // so also record a short-lived flag in the shared preferences.
        let timestamp = Date().timeIntervalSince1970
        UserDefaults.standard.set(timestamp, forKey: "clavis.backgroundLaunchRequestedAt")
        let configuration = NSWorkspace.OpenConfiguration()
        configuration.arguments = ["--background"]
        configuration.addsToRecentItems = false
        configuration.activates = true
        NSWorkspace.shared.openApplication(at: appURL, configuration: configuration) { _, error in
            if let error {
                ClavisLog.agent.error("Failed to wake UI: \(error.localizedDescription, privacy: .public)")
                let defaults = UserDefaults.standard
                if defaults.double(forKey: "clavis.backgroundLaunchRequestedAt") == timestamp {
                    defaults.removeObject(forKey: "clavis.backgroundLaunchRequestedAt")
                }
            }
        }
    }
}

private extension SignRequest {
    var clientGrantKey: String {
        "\(record.id.uuidString)|\(clientKey)"
    }
}
