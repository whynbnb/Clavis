import Foundation
import CryptoKit
import LocalAuthentication
import Security

enum SigningError: LocalizedError, Equatable {
    case authorizationRequired
    case authorizationFailed(String)
    case authenticationUnavailable(String)
    case unsupportedKey
    case missingPIN
    case pivFailure(String)
    case invalidSignature
    case exportNotAllowed

    var errorDescription: String? {
        switch self {
        case .authorizationRequired: return L10n.t("需要先完成认证。")
        case let .authorizationFailed(reason): return L10n.t("认证失败：%@", reason)
        case let .authenticationUnavailable(reason): return L10n.t("无法进行认证：%@", reason)
        case .unsupportedKey: return L10n.t("不支持的密钥类型。")
        case .missingPIN: return L10n.t("需要 YubiKey PIN。")
        case let .pivFailure(reason): return L10n.t("YubiKey 签名失败：%@", reason)
        case .invalidSignature: return L10n.t("签名结果无效。")
        case .exportNotAllowed: return L10n.t("此密钥创建时未开启导出，无法导出私钥。")
        }
    }
}

actor SigningService {
    static let shared = SigningService()

    nonisolated static let maxSignDataSize = 128 * 1024

    private struct Session {
        let context: LAContext
        var expiresAt: Date
        /// A one-shot approval may reuse the context just long enough for the
        /// immediately following signature; it is removed once that signature
        /// is produced.
        let oneShot: Bool
    }

    private struct ActiveSession {
        let key: String
        let session: Session
    }

    private var sessions: [String: Session] = [:]

    /// How long an authenticated session may be reused after a successful
    /// evaluation. One-shot approvals get only a short window for the imminent
    /// signature; explicit reuse grants must never outlive the configured
    /// duration, otherwise a new approval could skip LocalAuthentication.
    nonisolated static func sessionTTL(for reuse: TimeInterval) -> TimeInterval {
        reuse > 0 ? reuse : 10
    }

    /// Authenticates the user. This is deliberately separate from the approval
    /// decision: the approval UI calls this before resolving "allow", so a
    /// notification action can never grant a signature by itself.
    func authorize(
        record: KeyRecord,
        clientKey: String,
        reason: String,
        reuse: TimeInterval,
        allowPasswordFallback: Bool,
        force: Bool = false
    ) async throws {
        if record.kind == .yubikeyPIV || record.protection == .none {
            return
        }
        pruneSessions()
        let key = sessionKey(record: record, clientKey: clientKey)
        // Only an explicit reuse grant (session / until quit) may skip the
        // authentication prompt. "Allow once" always performs a fresh check.
        if !force, reuse > 0, let existing = sessions[key], existing.expiresAt > Date() {
            return
        }

        let context = sessions[key]?.context ?? LAContext()
        context.localizedCancelTitle = L10n.t("拒绝")
        context.touchIDAuthenticationAllowableReuseDuration = min(
            max(reuse, 0),
            LATouchIDAuthenticationMaximumAllowableReuseDuration
        )
        let policy: LAPolicy
        switch record.protection {
        case .biometryCurrentSet:
            policy = .deviceOwnerAuthenticationWithBiometrics
        case .userPresence:
            policy = allowPasswordFallback ? .deviceOwnerAuthentication : .deviceOwnerAuthenticationWithBiometrics
        case .none:
            return
        }

        var evaluationError: NSError?
        guard context.canEvaluatePolicy(policy, error: &evaluationError) else {
            throw SigningError.authenticationUnavailable(evaluationError?.localizedDescription ?? L10n.t("此 Mac 未配置可用的认证方式"))
        }

        do {
            try await context.evaluatePolicy(policy, localizedReason: reason)
        } catch {
            sessions.removeValue(forKey: key)
            throw mapLAError(error)
        }

        let oneShot = reuse <= 0
        sessions[key] = Session(
            context: context,
            expiresAt: Date().addingTimeInterval(Self.sessionTTL(for: reuse)),
            oneShot: oneShot
        )
    }

    /// Agent request flags. OpenSSH uses these to choose the RSA signature
    /// algorithm; ECDSA and Ed25519 ignore them.
    nonisolated static let rsaSHA2_256Flag: UInt32 = 0x02
    nonisolated static let rsaSHA2_512Flag: UInt32 = 0x04

    func sign(
        record: KeyRecord,
        data: Data,
        clientKey: String,
        pin: Data?,
        flags: UInt32 = 0
    ) async throws -> Data {
        var pin = pin
        defer { pin?.wipe() }
        guard data.count <= Self.maxSignDataSize else { throw SigningError.invalidSignature }
        pruneSessions()
        let active = try activeSession(record: record, clientKey: clientKey)
        defer {
            if let active, active.session.oneShot {
                sessions.removeValue(forKey: active.key)
            }
        }
        let context = active?.session.context

        switch record.kind {
        case .secureEnclaveP256:
            let key = try KeychainService.secureEnclaveKey(id: record.id, context: context)
            guard let publicKey = SecKeyCopyPublicKey(key),
                  let x963 = SecKeyCopyExternalRepresentation(publicKey, nil) as Data?,
                  SSHKeyFormat.ecdsaP256(x963: x963) == record.publicKeyBlob else {
                throw KeychainError.publicKeyMismatch
            }
            let digest = Data(SHA256.hash(data: data))
            var error: Unmanaged<CFError>?
            guard let signature = SecKeyCreateSignature(
                key,
                .ecdsaSignatureDigestX962SHA256,
                digest as CFData,
                &error
            ) as Data? else {
                let message = error?.takeRetainedValue() as Error? ?? SigningError.invalidSignature
                throw message
            }
            return try SSHKeyFormat.ecdsaP256Signature(der: signature)

        case .softwareEd25519:
            var seed = try KeychainService.readSoftwareKey(id: record.id, context: context)
            defer { seed.wipe() }
            let privateKey = try Curve25519.Signing.PrivateKey(rawRepresentation: seed)
            guard SSHKeyFormat.ed25519(publicKey: privateKey.publicKey.rawRepresentation) == record.publicKeyBlob else {
                throw KeychainError.publicKeyMismatch
            }
            let signature = try privateKey.signature(for: data)
            return SSHKeyFormat.ed25519Signature(signature)

        case .softwareP256:
            var seed = try KeychainService.readSoftwareKey(id: record.id, context: context)
            defer { seed.wipe() }
            let privateKey = try P256.Signing.PrivateKey(rawRepresentation: seed)
            guard SSHKeyFormat.ecdsaP256(x963: privateKey.publicKey.x963Representation) == record.publicKeyBlob else {
                throw KeychainError.publicKeyMismatch
            }
            let signature = try privateKey.signature(for: data)
            return try SSHKeyFormat.ecdsaSignature(
                raw: signature.rawRepresentation,
                curve: .p256
            )

        case .softwareP384:
            var seed = try KeychainService.readSoftwareKey(id: record.id, context: context)
            defer { seed.wipe() }
            let privateKey = try P384.Signing.PrivateKey(rawRepresentation: seed)
            guard SSHKeyFormat.ecdsa(curve: .p384, x963: privateKey.publicKey.x963Representation) == record.publicKeyBlob else {
                throw KeychainError.publicKeyMismatch
            }
            let signature = try privateKey.signature(for: data)
            return try SSHKeyFormat.ecdsaSignature(
                raw: signature.rawRepresentation,
                curve: .p384
            )

        case .softwareP521:
            var seed = try KeychainService.readSoftwareKey(id: record.id, context: context)
            defer { seed.wipe() }
            let privateKey = try P521.Signing.PrivateKey(rawRepresentation: seed)
            guard SSHKeyFormat.ecdsa(curve: .p521, x963: privateKey.publicKey.x963Representation) == record.publicKeyBlob else {
                throw KeychainError.publicKeyMismatch
            }
            let signature = try privateKey.signature(for: data)
            return try SSHKeyFormat.ecdsaSignature(
                raw: signature.rawRepresentation,
                curve: .p521
            )

        case .softwareRSA:
            var der = try KeychainService.readSoftwareKey(id: record.id, context: context)
            defer { der.wipe() }
            let key = try KeychainService.rsaPrivateKey(fromPKCS1: der)
            guard KeychainService.rsaPublicKeyBlob(from: key) == record.publicKeyBlob else {
                throw KeychainError.publicKeyMismatch
            }
            let algorithm = Self.rsaSignatureAlgorithm(flags: flags)
            guard SecKeyIsAlgorithmSupported(key, .sign, algorithm.secKeyAlgorithm) else {
                throw SigningError.unsupportedKey
            }
            var error: Unmanaged<CFError>?
            guard let signature = SecKeyCreateSignature(
                key,
                algorithm.secKeyAlgorithm,
                data as CFData,
                &error
            ) as Data? else {
                let message = error?.takeRetainedValue() as Error? ?? SigningError.invalidSignature
                throw message
            }
            return SSHKeyFormat.rsaSignature(signature, algorithm: algorithm.name)

        case .softwareMLDSA44Ed25519:
            var seed = try KeychainService.readSoftwareKey(id: record.id, context: context)
            defer { seed.wipe() }
            guard let publicKey = SSHKeyFormat.mldsa44Ed25519PublicKey(from: record.publicKeyBlob),
                  let derivedPublicKey = try? MLDSA44.publicKey(fromSeed: seed),
                  derivedPublicKey == publicKey else {
                throw KeychainError.publicKeyMismatch
            }
            let rawSignature = try MLDSA44.signature(message: data, seed: seed)
            guard MLDSA44.verify(
                signature: rawSignature,
                message: data,
                publicKey: derivedPublicKey
            ) else {
                throw SigningError.invalidSignature
            }
            return SSHKeyFormat.mldsa44Ed25519Signature(rawSignature)

        case .yubikeyPIV:
            guard let slot = record.pivSlot else { throw SigningError.unsupportedKey }
            guard let pin, !pin.isEmpty else { throw SigningError.missingPIN }
            guard let curve = SSHKeyFormat.algorithm(of: record.publicKeyBlob)?.ecdsaCurve else {
                throw SigningError.unsupportedKey
            }
            let digest: Data = switch curve {
            case .p256: Data(SHA256.hash(data: data))
            case .p384: Data(SHA384.hash(data: data))
            case .p521: Data(SHA512.hash(data: data))
            }
            let signature = try await PIVService.shared.sign(
                slot: slot,
                digest: digest,
                pin: pin,
                expectedPublicKeyBlob: record.publicKeyBlob
            )
            let rawSignature: Data
            if signature.count == curve.coordinateLength * 2 {
                rawSignature = signature
            } else {
                rawSignature = try SSHKeyFormat.ecdsaRawSignature(der: signature, curve: curve)
            }
            guard SSHKeyFormat.verifyECDSASignature(
                publicKeyBlob: record.publicKeyBlob,
                curve: curve,
                rawSignature: rawSignature,
                message: data
            ) else {
                throw SigningError.invalidSignature
            }
            return try SSHKeyFormat.ecdsaSignature(raw: rawSignature, curve: curve)
        }
    }

    func readSeedForBackup(record: KeyRecord, reason: String) async throws -> Data {
        guard record.canExportPrivateKeyNow else { throw SigningError.exportNotAllowed }
        try await authorize(
            record: record,
            clientKey: "backup",
            reason: reason,
            reuse: 0,
            allowPasswordFallback: true,
            force: true
        )
        let active = try activeSession(record: record, clientKey: "backup")
        defer {
            if let active {
                sessions.removeValue(forKey: active.key)
            }
        }
        return try KeychainService.readSoftwareKey(id: record.id, context: active?.session.context)
    }

    func exportOpenSSHPrivateKey(record: KeyRecord, reason: String) async throws -> String {
        var secret = try await readSeedForBackup(record: record, reason: reason)
        defer { secret.wipe() }
        return try OpenSSHKeyExporter.pem(
            kind: record.kind,
            publicKeyBlob: record.publicKeyBlob,
            secret: secret,
            comment: record.comment.isEmpty ? record.name : record.comment
        )
    }

    func clearSessions() {
        sessions.removeAll()
    }

    func authenticateStandalone(reason: String) async throws {
        let context = LAContext()
        context.localizedCancelTitle = L10n.t("取消")
        let policy = LAPolicy.deviceOwnerAuthentication
        var evaluationError: NSError?
        guard context.canEvaluatePolicy(policy, error: &evaluationError) else {
            throw SigningError.authenticationUnavailable(
                evaluationError?.localizedDescription ?? L10n.t("此 Mac 未配置可用的认证方式")
            )
        }
        do {
            try await context.evaluatePolicy(policy, localizedReason: reason)
        } catch {
            throw mapLAError(error)
        }
    }

    nonisolated static func rsaSignatureAlgorithm(
        flags: UInt32
    ) -> (name: String, secKeyAlgorithm: SecKeyAlgorithm) {
        if flags & rsaSHA2_512Flag != 0 {
            return ("rsa-sha2-512", .rsaSignatureMessagePKCS1v15SHA512)
        }
        if flags & rsaSHA2_256Flag != 0 {
            return ("rsa-sha2-256", .rsaSignatureMessagePKCS1v15SHA256)
        }
        // Legacy clients that do not send a SHA-2 flag expect ssh-rsa (SHA-1).
        return ("ssh-rsa", .rsaSignatureMessagePKCS1v15SHA1)
    }

    private func sessionKey(record: KeyRecord, clientKey: String) -> String {
        "\(record.id.uuidString)|\(clientKey)|\(record.protection.rawValue)"
    }

    private func activeSession(record: KeyRecord, clientKey: String) throws -> ActiveSession? {
        if record.protection == .none || record.kind == .yubikeyPIV { return nil }
        let key = sessionKey(record: record, clientKey: clientKey)
        guard let session = sessions[key], session.expiresAt > Date() else {
            throw SigningError.authorizationRequired
        }
        return ActiveSession(key: key, session: session)
    }

    private func pruneSessions(now: Date = Date()) {
        guard !sessions.isEmpty else { return }
        sessions = sessions.filter { $0.value.expiresAt > now }
    }

    private func mapLAError(_ error: Error) -> SigningError {
        guard let laError = error as? LAError else {
            return .authorizationFailed(error.localizedDescription)
        }
        switch laError.code {
        case .userCancel, .appCancel, .systemCancel:
            return .authorizationFailed(L10n.t("用户取消"))
        case .biometryNotAvailable, .biometryNotEnrolled:
            return .authenticationUnavailable(L10n.t("Touch ID 不可用或未录入"))
        case .biometryLockout:
            return .authorizationFailed(L10n.t("Touch ID 已锁定，请使用登录密码解锁"))
        case .userFallback:
            return .authorizationFailed(L10n.t("已选择其他认证方式"))
        case .authenticationFailed:
            return .authorizationFailed(L10n.t("认证失败"))
        default:
            return .authorizationFailed(laError.localizedDescription)
        }
    }
}

extension SSHKeyFormat {
    static func ecdsaP256Point(from keyBlob: Data) -> Data? {
        var reader = SSHReader(keyBlob)
        guard let type = try? reader.readStringUTF8(), type == SSHKeyAlgorithm.ecdsaP256.rawValue,
              let curve = try? reader.readStringUTF8(), curve == "nistp256",
              let point = try? reader.readString() else { return nil }
        return point
    }
}
