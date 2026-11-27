import Foundation
import CryptoKit
import LocalAuthentication

struct KeyFile: Codable {
    var version: Int
    var keys: [KeyRecord]
}

actor KeyStore {
    private var records: [KeyRecord]
    private let storageURL: URL
    private var lastLoadedModificationDate: Date?

    init(storageURL: URL = AppPaths.keysFile) {
        self.storageURL = storageURL
        records = Self.loadRecords(from: storageURL)
        lastLoadedModificationDate = Self.modificationDate(of: storageURL)
    }

    // MARK: - Queries

    /// The background agent and the UI process each keep their own copy of
    /// the records. Reload when the other process saved the file.
    func reloadIfChanged() {
        guard let date = Self.modificationDate(of: storageURL),
              date != lastLoadedModificationDate else { return }
        records = Self.loadRecords(from: storageURL)
        lastLoadedModificationDate = date
    }

    /// Explicit reload after the UI reports a mutation.
    func reloadNow() {
        records = Self.loadRecords(from: storageURL)
        lastLoadedModificationDate = Self.modificationDate(of: storageURL)
    }

    func all() -> [KeyRecord] {
        records.sorted { $0.createdAt > $1.createdAt }
    }

    func listedIdentities() -> [KeyRecord] {
        records
            .filter { $0.isListedInAgent && $0.isUsable && $0.accessPolicy != .deny }
            .sorted { $0.createdAt < $1.createdAt }
    }

    func record(id: UUID) -> KeyRecord? {
        records.first { $0.id == id }
    }

    func record(matchingKeyBlob blob: Data) -> KeyRecord? {
        records.first { $0.publicKeyBlob == blob }
    }

    // MARK: - Mutations

    @discardableResult
    func addSecureEnclaveKey(
        name: String,
        comment: String,
        protection: KeyProtection,
        accessPolicy: KeyAccessPolicy = .ask,
        approvalMode: NotificationMode? = nil,
        policyEditable: Bool = false
    ) throws -> KeyRecord {
        reloadIfChanged()
        let id = UUID()
        let x963 = try KeychainService.createSecureEnclaveKey(id: id, protection: protection)
        let blob = SSHKeyFormat.ecdsaP256(x963: x963)
        let record = KeyRecord(
            id: id,
            name: name,
            comment: comment,
            kind: .secureEnclaveP256,
            publicKeyBlob: blob,
            protection: protection,
            accessPolicy: accessPolicy,
            approvalMode: approvalMode,
            policyEditable: policyEditable
        )
        records.append(record)
        save()
        return record
    }

    @discardableResult
    func addSoftwareEd25519Key(
        name: String,
        comment: String,
        protection: KeyProtection,
        accessPolicy: KeyAccessPolicy = .ask,
        approvalMode: NotificationMode? = nil,
        policyEditable: Bool = false
    ) throws -> KeyRecord {
        reloadIfChanged()
        let id = UUID()
        let privateKey = Curve25519.Signing.PrivateKey()
        let seed = privateKey.rawRepresentation
        try KeychainService.storeSoftwareKey(id: id, seed: seed, protection: protection)
        let blob = SSHKeyFormat.ed25519(publicKey: privateKey.publicKey.rawRepresentation)
        let record = KeyRecord(
            id: id,
            name: name,
            comment: comment,
            kind: .softwareEd25519,
            publicKeyBlob: blob,
            protection: protection,
            accessPolicy: accessPolicy,
            approvalMode: approvalMode,
            policyEditable: policyEditable
        )
        records.append(record)
        save()
        return record
    }

    @discardableResult
    func addSoftwareP256Key(
        name: String,
        comment: String,
        protection: KeyProtection,
        accessPolicy: KeyAccessPolicy = .ask,
        approvalMode: NotificationMode? = nil,
        policyEditable: Bool = false
    ) throws -> KeyRecord {
        reloadIfChanged()
        let id = UUID()
        let privateKey = P256.Signing.PrivateKey()
        let seed = privateKey.rawRepresentation
        try KeychainService.storeSoftwareKey(id: id, seed: seed, protection: protection)
        let blob = SSHKeyFormat.ecdsaP256(x963: privateKey.publicKey.x963Representation)
        let record = KeyRecord(
            id: id,
            name: name,
            comment: comment,
            kind: .softwareP256,
            publicKeyBlob: blob,
            protection: protection,
            accessPolicy: accessPolicy,
            approvalMode: approvalMode,
            policyEditable: policyEditable
        )
        records.append(record)
        save()
        return record
    }

    @discardableResult
    func addImportedKey(
        _ imported: ImportedPrivateKey,
        name: String?,
        protection: KeyProtection,
        accessPolicy: KeyAccessPolicy = .ask,
        approvalMode: NotificationMode? = nil,
        policyEditable: Bool = false
    ) throws -> KeyRecord {
        reloadIfChanged()
        if records.contains(where: { $0.publicKeyBlob == imported.publicKeyBlob }) {
            throw KeychainError.invalidImportedKey(L10n.t("这个密钥已经存在。"))
        }
        let id = UUID()
        try KeychainService.storeSoftwareKey(id: id, seed: imported.secret.data, protection: protection)
        let record = KeyRecord(
            id: id,
            name: (name?.isEmpty == false ? name : nil) ?? imported.suggestedName,
            comment: imported.comment,
            kind: imported.kind,
            publicKeyBlob: imported.publicKeyBlob,
            protection: protection,
            accessPolicy: accessPolicy,
            approvalMode: approvalMode,
            policyEditable: policyEditable
        )
        records.append(record)
        save()
        return record
    }

    @discardableResult
    func addPIVKey(
        name: String,
        comment: String,
        slot: String,
        publicKeyBlob: Data,
        accessPolicy: KeyAccessPolicy = .ask,
        approvalMode: NotificationMode? = nil,
        policyEditable: Bool = false
    ) throws -> KeyRecord {
        reloadIfChanged()
        guard SSHKeyFormat.algorithm(of: publicKeyBlob) == .ecdsaP256 else {
            throw KeychainError.invalidImportedKey(L10n.t("YubiKey PIV 公钥不是 P-256。"))
        }
        if records.contains(where: { $0.publicKeyBlob == publicKeyBlob }) {
            throw KeychainError.invalidImportedKey(L10n.t("这个 YubiKey 密钥已经添加。"))
        }
        let record = KeyRecord(
            name: name,
            comment: comment,
            kind: .yubikeyPIV,
            publicKeyBlob: publicKeyBlob,
            protection: .userPresence,
            accessPolicy: accessPolicy,
            approvalMode: approvalMode,
            policyEditable: policyEditable,
            pivSlot: slot
        )
        records.append(record)
        save()
        return record
    }

    /// General metadata updates must not change the access policy. Use
    /// `updatePolicy` for an explicit, user-initiated policy change.
    nonisolated static func sanitizedForUpdate(_ record: KeyRecord, existing: KeyRecord) -> KeyRecord {
        var sanitized = record
        sanitized.accessPolicy = existing.accessPolicy
        sanitized.approvalMode = existing.approvalMode
        sanitized.policyEditable = existing.policyEditable
        return sanitized
    }

    func update(_ record: KeyRecord) {
        reloadIfChanged()
        guard let index = records.firstIndex(where: { $0.id == record.id }) else { return }
        records[index] = Self.sanitizedForUpdate(record, existing: records[index])
        save()
    }

    @discardableResult
    func updatePolicy(id: UUID, policy: KeyAccessPolicy) -> Bool {
        reloadIfChanged()
        guard let index = records.firstIndex(where: { $0.id == id }),
              records[index].isPolicyEditable else { return false }
        records[index].accessPolicy = policy
        save()
        return true
    }

    @discardableResult
    func updateSettings(id: UUID, policy: KeyAccessPolicy, approvalMode: NotificationMode) -> Bool {
        reloadIfChanged()
        guard let index = records.firstIndex(where: { $0.id == id }),
              records[index].isPolicyEditable else { return false }
        records[index].accessPolicy = policy
        records[index].approvalMode = approvalMode
        save()
        return true
    }

    func markUsed(id: UUID) {
        reloadIfChanged()
        guard let index = records.firstIndex(where: { $0.id == id }) else { return }
        records[index].lastUsedAt = Date()
        save()
    }

    func delete(id: UUID) throws {
        reloadIfChanged()
        guard let record = records.first(where: { $0.id == id }) else { return }
        switch record.kind {
        case .secureEnclaveP256:
            try KeychainService.deleteSecureEnclaveKey(id: id)
        case .softwareEd25519, .softwareP256:
            try KeychainService.deleteSoftwareKey(id: id)
        case .yubikeyPIV:
            break
        }
        records.removeAll { $0.id == id }
        save()
    }

    /// Reconciles metadata with the actual Keychain state, e.g. after restoring
    /// a backup on a different Mac. Never returns a key as usable if the
    /// private material is absent.
    func refreshAvailability() {
        reloadIfChanged()
        var changed = false
        for index in records.indices {
            let record = records[index]
            switch record.kind {
            case .secureEnclaveP256:
                let blob = try? KeychainService.secureEnclavePublicKeyBlob(id: record.id)
                let usable = blob.flatMap { $0 } == record.publicKeyBlob
                if record.needsReenrollment == usable {
                    records[index].needsReenrollment = !usable
                    changed = true
                }
            case .softwareEd25519, .softwareP256:
                let present = KeychainService.softwareKeyExists(id: record.id)
                if record.needsReenrollment == present {
                    records[index].needsReenrollment = !present
                    changed = true
                }
            case .yubikeyPIV:
                if record.needsReenrollment {
                    records[index].needsReenrollment = false
                    changed = true
                }
            }
        }
        if changed { save() }
    }

    enum RestoreResult {
        case imported(needsReenrollment: Bool)
        case skipped
    }

    func addRestoredKey(_ key: BackupKey) throws -> RestoreResult {
        reloadIfChanged()
        if records.contains(where: { $0.publicKeyBlob == key.publicKeyBlob }) {
            return .skipped
        }
        var id = key.id
        if records.contains(where: { $0.id == id }) {
            id = UUID()
        }

        var needsReenrollment = false
        switch key.kind {
        case .softwareEd25519, .softwareP256:
            guard let seed = key.seed, seed.count == 32 else {
                throw KeychainError.invalidImportedKey(L10n.t("备份中缺少私钥材料。"))
            }
            switch key.kind {
            case .softwareEd25519:
                let privateKey = try Curve25519.Signing.PrivateKey(rawRepresentation: seed)
                guard SSHKeyFormat.ed25519(publicKey: privateKey.publicKey.rawRepresentation) == key.publicKeyBlob else {
                    throw KeychainError.invalidImportedKey(L10n.t("Ed25519 私钥与公钥不匹配。"))
                }
            case .softwareP256:
                let privateKey = try P256.Signing.PrivateKey(rawRepresentation: seed)
                guard SSHKeyFormat.ecdsaP256(x963: privateKey.publicKey.x963Representation) == key.publicKeyBlob else {
                    throw KeychainError.invalidImportedKey(L10n.t("P-256 私钥与公钥不匹配。"))
                }
            default:
                break
            }
            try KeychainService.storeSoftwareKey(id: id, seed: seed, protection: key.protection)
        case .secureEnclaveP256:
            let present = (try? KeychainService.secureEnclavePublicKeyBlob(id: id)) ?? nil
            needsReenrollment = present != key.publicKeyBlob
        case .yubikeyPIV:
            needsReenrollment = false
        }

        let record = KeyRecord(
            id: id,
            name: key.name,
            comment: key.comment,
            kind: key.kind,
            publicKeyBlob: key.publicKeyBlob,
            createdAt: key.createdAt,
            protection: key.protection,
            accessPolicy: key.accessPolicy,
            approvalMode: key.approvalMode,
            policyEditable: key.policyEditable,
            isListedInAgent: key.isListedInAgent,
            pivSlot: key.pivSlot,
            needsReenrollment: needsReenrollment
        )
        records.append(record)
        save()
        return .imported(needsReenrollment: needsReenrollment)
    }

    func importRecords(_ imported: [KeyRecord]) {
        reloadIfChanged()
        for var record in imported {
            if records.contains(where: { $0.publicKeyBlob == record.publicKeyBlob }) { continue }
            if records.contains(where: { $0.id == record.id }) {
                record.id = UUID()
            }
            records.append(record)
        }
        save()
    }

    // MARK: - Persistence

    private static func modificationDate(of url: URL) -> Date? {
        (try? FileManager.default.attributesOfItem(atPath: url.path))?[.modificationDate] as? Date
    }

    private static func loadRecords(from url: URL) -> [KeyRecord] {
        guard let data = try? Data(contentsOf: url) else { return [] }
        guard let file = try? JSONDecoder.clavis.decode(KeyFile.self, from: data) else {
            ClavisLog.keys.error("keys.json could not be decoded")
            return []
        }
        return file.keys
    }

    private func save() {
        let file = KeyFile(version: 1, keys: records)
        do {
            let data = try JSONEncoder.clavis.encode(file)
            try data.write(to: storageURL, options: [.atomic])
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: storageURL.path)
            lastLoadedModificationDate = Self.modificationDate(of: storageURL)
        } catch {
            ClavisLog.keys.error("Failed to save keys metadata: \(error.localizedDescription, privacy: .public)")
        }
    }
}

extension JSONEncoder {
    static var clavis: JSONEncoder {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        return encoder
    }
}

extension JSONDecoder {
    static var clavis: JSONDecoder {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return decoder
    }
}
