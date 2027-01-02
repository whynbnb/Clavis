import Foundation

actor AgentService {
    typealias ApprovalProvider = @Sendable (SignRequest) async -> ApprovalDecision
    typealias SignatureSuccessHandler = @MainActor @Sendable (SignRequest) -> Void

    private let keyStore: KeyStore
    private let signer: SigningService
    private let audit: AuditLog
    private let approval: ApprovalProvider
    private let onLocked: @Sendable () async -> Void
    private let onSignatureSuccess: SignatureSuccessHandler
    private var locked = false

    init(
        keyStore: KeyStore,
        signer: SigningService,
        audit: AuditLog,
        approval: @escaping ApprovalProvider,
        onLocked: @escaping @Sendable () async -> Void = {},
        onSignatureSuccess: @escaping SignatureSuccessHandler = { _ in }
    ) {
        self.keyStore = keyStore
        self.signer = signer
        self.audit = audit
        self.approval = approval
        self.onLocked = onLocked
        self.onSignatureSuccess = onSignatureSuccess
    }

    var isLocked: Bool { locked }

    func handle(_ request: AgentRequest, client: ClientIdentity) async -> Data {
        await keyStore.reloadIfChanged()
        switch request {
        case .requestIdentities:
            if locked { return AgentProtocol.identitiesAnswer([]) }
            let records = await keyStore.listedIdentities()
            var identities: [(blob: Data, comment: String)] = []
            for record in records {
                let comment = record.comment.isEmpty ? record.name : record.comment
                identities.append((record.publicKeyBlob, comment))
                if let certificate = record.validCertificate {
                    identities.append((certificate, comment))
                }
            }
            return AgentProtocol.identitiesAnswer(identities)

        case let .sign(signRequest):
            return await handleSign(signRequest, client: client)

        case .lock:
            await lock(detail: L10n.t("通过 agent 协议锁定"))
            return Data([6]) // SSH_AGENT_SUCCESS

        case .unlock:
            // Unlocking must happen in the app after local authentication, never
            // through a socket request from an arbitrary process.
            await audit.append(
                AuditEvent(kind: .signDenied, clientName: client.displayName, clientPID: client.pid, detail: L10n.t("拒绝通过 socket 解锁"))
            )
            return AgentProtocol.failure

        case let .unsupported(type):
            ClavisLog.agent.debug("Unsupported agent message: \(type)")
            return AgentProtocol.failure
        }
    }

    func setLocked(_ value: Bool, detail: String) async {
        if value {
            await lock(detail: detail)
        } else {
            locked = false
            await signer.clearSessions()
            await audit.append(AuditEvent(kind: .agentUnlocked, detail: detail))
        }
    }

    /// Applies the UI's current lock state before a freshly started
    /// in-process server begins accepting connections, so a daemon-to-fallback
    /// handover cannot expose an unlocked agent while the UI shows locked.
    func synchronizeLocked(_ value: Bool) async {
        if value {
            await lock(detail: L10n.t("应用内锁定"))
        } else {
            locked = false
            await signer.clearSessions()
        }
    }

    func unlockWithAuthentication(reason: String) async throws {
        try await signer.authenticateStandalone(reason: reason)
        locked = false
        await signer.clearSessions()
        await audit.append(AuditEvent(kind: .agentUnlocked, detail: L10n.t("应用内认证解锁")))
    }

    private func lock(detail: String) async {
        locked = true
        await signer.clearSessions()
        await onLocked()
        await audit.append(AuditEvent(kind: .agentLocked, detail: detail))
    }

    private func handleSign(_ signRequest: AgentSignRequestData, client: ClientIdentity) async -> Data {
        if locked {
            await audit.append(
                AuditEvent(
                    kind: .signDenied,
                    clientName: client.displayName,
                    clientPID: client.pid,
                    detail: L10n.t("Agent 已锁定")
                )
            )
            return AgentProtocol.failure
        }

        guard let record = await keyStore.record(matchingKeyBlob: signRequest.keyBlob) else {
            await audit.append(
                AuditEvent(
                    kind: .signDenied,
                    clientName: client.displayName,
                    clientPID: client.pid,
                    detail: L10n.t("请求的密钥不在 agent 中")
                )
            )
            return AgentProtocol.failure
        }

        guard record.isListedInAgent, record.isUsable, record.accessPolicy != .deny else {
            await audit.append(
                AuditEvent(
                    kind: .signDenied,
                    keyName: record.name,
                    keyFingerprint: record.fingerprint,
                    clientName: client.displayName,
                    clientPID: client.pid,
                    detail: L10n.t("密钥策略拒绝")
                )
            )
            return AgentProtocol.failure
        }

        guard signRequest.data.count <= SigningService.maxSignDataSize else {
            await audit.append(
                AuditEvent(
                    kind: .signDenied,
                    keyName: record.name,
                    keyFingerprint: record.fingerprint,
                    clientName: client.displayName,
                    clientPID: client.pid,
                    detail: L10n.t("待签名数据过大。")
                )
            )
            return AgentProtocol.failure
        }

        if record.kind.isSoftware,
           KeychainService.softwareKeyNeedsAuthentication(id: record.id) {
            await audit.append(
                AuditEvent(
                    kind: .signDenied,
                    keyName: record.name,
                    keyFingerprint: record.fingerprint,
                    clientName: client.displayName,
                    clientPID: client.pid,
                    detail: L10n.t("需要先在菜单栏完成认证")
                )
            )
            return AgentProtocol.failure
        }

        let requestedViaCertificate = signRequest.keyBlob != record.publicKeyBlob
        let request = SignRequest(
            record: record,
            client: client,
            data: signRequest.data,
            flags: signRequest.flags
        )
        let decision = await approval(request)
        var pin = decision.pin
        defer { pin?.wipe() }

        guard decision.action.isAllowed else {
            let kind: AuditKind = decision.action == .timeout ? .signTimedOut : .signDenied
            await audit.append(
                AuditEvent(
                    kind: kind,
                    keyName: record.name,
                    keyFingerprint: record.fingerprint,
                    clientName: client.displayName,
                    clientPID: client.pid,
                    detail: decision.detail
                )
            )
            return AgentProtocol.failure
        }

        // A request that was approved before a lock/cancel/revocation must not
        // sign after the fact. Always re-read the current record instead of
        // relying on a modification-date heuristic for this security check.
        await keyStore.reloadNow()
        if Task.isCancelled || locked {
            await audit.append(
                AuditEvent(
                    kind: .signDenied,
                    keyName: record.name,
                    keyFingerprint: record.fingerprint,
                    clientName: client.displayName,
                    clientPID: client.pid,
                    detail: L10n.t("Agent 已锁定")
                )
            )
            return AgentProtocol.failure
        }
        guard let current = await keyStore.record(id: record.id),
              current.publicKeyBlob == record.publicKeyBlob,
              !requestedViaCertificate || current.validCertificate == signRequest.keyBlob,
              current.isListedInAgent,
              current.isUsable,
              current.accessPolicy != .deny,
              current.accessPolicy == record.accessPolicy,
              current.resolvedApprovalMode == record.resolvedApprovalMode else {
            await audit.append(
                AuditEvent(
                    kind: .signDenied,
                    keyName: record.name,
                    keyFingerprint: record.fingerprint,
                    clientName: client.displayName,
                    clientPID: client.pid,
                    detail: L10n.t("密钥已不可用或策略已变更")
                )
            )
            return AgentProtocol.failure
        }
        if Task.isCancelled || locked {
            await audit.append(
                AuditEvent(
                    kind: .signDenied,
                    keyName: current.name,
                    keyFingerprint: current.fingerprint,
                    clientName: client.displayName,
                    clientPID: client.pid,
                    detail: L10n.t("Agent 已锁定")
                )
            )
            return AgentProtocol.failure
        }

        do {
            let signature = try await signer.sign(
                record: current,
                data: signRequest.data,
                clientKey: client.stableKey,
                pin: pin,
                flags: signRequest.flags
            )
            try? await keyStore.markUsed(id: current.id)
            await audit.append(
                AuditEvent(
                    kind: .signApproved,
                    keyName: current.name,
                    keyFingerprint: current.fingerprint,
                    clientName: client.displayName,
                    clientPID: client.pid,
                    detail: L10n.t("来源：%@", decision.source.displayName)
                        + (decision.detail.map { " · \($0)" } ?? "")
                )
            )
            // Posted only after the signature actually succeeded, and kept
            // independent from whether an approval notification was shown.
            await onSignatureSuccess(request)
            return AgentProtocol.signResponse(signature)
        } catch {
            let message = (error as? LocalizedError)?.errorDescription ?? error.localizedDescription
            await audit.append(
                AuditEvent(
                    kind: .signFailed,
                    keyName: current.name,
                    keyFingerprint: current.fingerprint,
                    clientName: client.displayName,
                    clientPID: client.pid,
                    detail: message
                )
            )
            return AgentProtocol.failure
        }
    }
}
