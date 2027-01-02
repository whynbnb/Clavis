import Foundation
import CryptoKit
import CommonCrypto

struct BackupKDF: Codable, Sendable {
    var name: String
    var iterations: Int
    var salt: String
}

struct BackupEnvelope: Codable, Sendable {
    var format: String
    var version: Int
    var createdAt: Date
    var kdf: BackupKDF
    var cipher: String
    var payload: String
}

struct BackupKey: Codable, Sendable {
    var id: UUID
    var name: String
    var comment: String
    var kind: KeyKind
    var publicKeyBlob: Data
    var createdAt: Date
    var protection: KeyProtection
    var accessPolicy: KeyAccessPolicy
    var approvalMode: NotificationMode?
    var policyEditable: Bool?
    var allowsExport: Bool?
    var isListedInAgent: Bool
    var pivSlot: String?
    var seed: Data?
    var certificate: Data?
    /// Records whether the source key already needed reenrollment (for
    /// example an exportable key whose Keychain item is missing). Optional so
    /// older backups still decode.
    var needsReenrollment: Bool?

    init(record: KeyRecord, seed: Data?) {
        id = record.id
        name = record.name
        comment = record.comment
        kind = record.kind
        publicKeyBlob = record.publicKeyBlob
        createdAt = record.createdAt
        protection = record.protection
        accessPolicy = record.accessPolicy
        approvalMode = record.approvalMode
        policyEditable = record.policyEditable
        allowsExport = record.allowsExport
        isListedInAgent = record.isListedInAgent
        pivSlot = record.pivSlot
        self.seed = seed
        certificate = record.certificate
        needsReenrollment = record.needsReenrollment
    }

    var resolvedAllowsExport: Bool { allowsExport ?? true }
    var resolvedNeedsReenrollment: Bool { needsReenrollment ?? false }
}

struct BackupPayload: Codable, Sendable {
    var version: Int
    var exportedAt: Date
    var app: String
    var keys: [BackupKey]
}

struct BackupImportSummary: Sendable {
    var imported = 0
    var skipped = 0
    var needsReenrollment = 0
    var failures: [String] = []
}

enum BackupError: LocalizedError {
    case invalidFormat
    case unsupportedVersion(Int)
    case weakPassphrase
    case corruptPayload
    case weakKDF
    case writeFailed(String)

    var errorDescription: String? {
        switch self {
        case .invalidFormat: return L10n.t("这不是有效的 Clavis 备份文件。")
        case let .unsupportedVersion(version): return L10n.t("备份版本 %@ 高于当前版本，请升级 Clavis。", String(version))
        case .weakPassphrase: return L10n.t("备份口令至少需要 10 个字符。")
        case .corruptPayload: return L10n.t("备份内容损坏或口令错误。")
        case .weakKDF: return L10n.t("备份使用了不安全的密钥派生参数，已拒绝。")
        case let .writeFailed(reason): return L10n.t("写入备份失败：%@", reason)
        }
    }
}

enum PBKDF2 {
    static func deriveKey(password: String, salt: Data, iterations: Int, keyLength: Int = 32) throws -> SymmetricKey {
        var derived = [UInt8](repeating: 0, count: keyLength)
        var passwordData = Data(password.utf8)
        defer {
            passwordData.wipe()
            derived.withUnsafeMutableBytes { raw in
                if let base = raw.baseAddress {
                    _ = memset_s(base, raw.count, 0, raw.count)
                }
            }
        }
        let status = passwordData.withUnsafeBytes { passwordBytes in
            salt.withUnsafeBytes { saltBytes in
                CCKeyDerivationPBKDF(
                    CCPBKDFAlgorithm(kCCPBKDF2),
                    passwordBytes.bindMemory(to: Int8.self).baseAddress,
                    passwordBytes.count,
                    saltBytes.bindMemory(to: UInt8.self).baseAddress,
                    saltBytes.count,
                    CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256),
                    UInt32(iterations),
                    &derived,
                    keyLength
                )
            }
        }
        guard status == kCCSuccess else {
            throw BackupError.corruptPayload
        }
        var keyData = Data(derived)
        defer { keyData.wipe() }
        return SymmetricKey(data: keyData)
    }
}

actor BackupService {
    static let iterations = 600_000

    private let keyStore: KeyStore
    private let signer: SigningService
    private let audit: AuditLog

    init(keyStore: KeyStore, signer: SigningService, audit: AuditLog) {
        self.keyStore = keyStore
        self.signer = signer
        self.audit = audit
    }

    func export(passphrase: String) async throws -> Data {
        guard passphrase.count >= 10 else { throw BackupError.weakPassphrase }
        let records = await keyStore.all()
        var exportKeys: [BackupKey] = []
        defer {
            for index in exportKeys.indices {
                exportKeys[index].seed?.wipe()
            }
        }
        for record in records {
            var seed: Data?
            if record.canExportPrivateKeyNow {
                seed = try await signer.readSeedForBackup(
                    record: record,
                    reason: L10n.t("导出加密备份：%@", record.name)
                )
            }
            exportKeys.append(BackupKey(record: record, seed: seed))
            seed?.wipe()
        }

        var payload = BackupPayload(
            version: 2,
            exportedAt: Date(),
            app: "Clavis",
            keys: exportKeys
        )
        defer {
            for index in payload.keys.indices {
                payload.keys[index].seed?.wipe()
                payload.keys[index].seed = nil
            }
        }
        var plaintext = try JSONEncoder.clavis.encode(payload)
        defer { plaintext.wipe() }

        let salt = Data((0..<16).map { _ in UInt8.random(in: 0...255) })
        let key = try PBKDF2.deriveKey(
            password: passphrase,
            salt: salt,
            iterations: Self.iterations
        )
        let sealed = try AES.GCM.seal(plaintext, using: key)
        guard let combined = sealed.combined else { throw BackupError.corruptPayload }

        let envelope = BackupEnvelope(
            format: "clavis-backup",
            version: 2,
            createdAt: Date(),
            kdf: BackupKDF(
                name: "PBKDF2-HMAC-SHA256",
                iterations: Self.iterations,
                salt: salt.base64EncodedString()
            ),
            cipher: "AES-256-GCM",
            payload: combined.base64EncodedString()
        )
        let data = try JSONEncoder.clavis.encode(envelope)
        await audit.append(AuditEvent(kind: .backupExported, detail: L10n.t("%@ 个密钥", String(exportKeys.count))))
        return data
    }

    func importBackup(data: Data, passphrase: String) async throws -> BackupImportSummary {
        let envelope: BackupEnvelope
        do {
            envelope = try JSONDecoder.clavis.decode(BackupEnvelope.self, from: data)
        } catch {
            throw BackupError.invalidFormat
        }
        guard envelope.format == "clavis-backup" else { throw BackupError.invalidFormat }
        guard envelope.version <= 2 else { throw BackupError.unsupportedVersion(envelope.version) }
        guard envelope.cipher == "AES-256-GCM" else { throw BackupError.invalidFormat }
        guard envelope.kdf.name == "PBKDF2-HMAC-SHA256",
              envelope.kdf.iterations >= 300_000,
              envelope.kdf.iterations <= 2_000_000,
              let salt = Data(base64Encoded: envelope.kdf.salt),
              salt.count >= 16,
              let combined = Data(base64Encoded: envelope.payload) else {
            throw BackupError.weakKDF
        }

        let key = try PBKDF2.deriveKey(
            password: passphrase,
            salt: salt,
            iterations: envelope.kdf.iterations
        )
        var plaintext: Data
        do {
            let box = try AES.GCM.SealedBox(combined: combined)
            plaintext = try AES.GCM.open(box, using: key)
        } catch {
            throw BackupError.corruptPayload
        }
        defer { plaintext.wipe() }

        var payload: BackupPayload
        do {
            payload = try JSONDecoder.clavis.decode(BackupPayload.self, from: plaintext)
        } catch {
            throw BackupError.corruptPayload
        }
        defer {
            for index in payload.keys.indices {
                payload.keys[index].seed?.wipe()
            }
        }
        guard payload.version <= 2, payload.app == "Clavis" else { throw BackupError.invalidFormat }

        var summary = BackupImportSummary()
        for var key in payload.keys {
            defer { key.seed?.wipe() }
            do {
                switch try await keyStore.addRestoredKey(key) {
                case .imported(let needsReenrollment):
                    summary.imported += 1
                    if needsReenrollment { summary.needsReenrollment += 1 }
                case .skipped:
                    summary.skipped += 1
                }
            } catch {
                summary.failures.append(L10n.t("%@：%@", key.name, error.localizedDescription))
            }
        }
        await audit.append(
            AuditEvent(
                kind: .backupImported,
                detail: L10n.t("导入 %@，跳过 %@，失败 %@", String(summary.imported), String(summary.skipped), String(summary.failures.count))
            )
        )
        return summary
    }

    func authorizedKeysFile() async -> String {
        let records = await keyStore.all().filter(\.isUsable)
        return records.map(\.authorizedKeysLine).joined(separator: "\n") + "\n"
    }
}
