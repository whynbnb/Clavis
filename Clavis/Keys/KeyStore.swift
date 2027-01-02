import Foundation
import CryptoKit
import LocalAuthentication
import Darwin

struct KeyFile: Codable {
    var version: Int
    var keys: [KeyRecord]
}

enum KeyStoreError: LocalizedError {
    /// The file exists but cannot be read or decoded. Writing would destroy
    /// data that a future version (or a manual repair) might recover.
    case storageUnreadable
    case saveFailed(Error)

    var errorDescription: String? {
        switch self {
        case .storageUnreadable:
            return L10n.t("密钥列表文件无法读取，已停止写入以免覆盖原有内容。")
        case .saveFailed(let error):
            return L10n.t("密钥列表保存失败：%@", error.localizedDescription)
        }
    }
}

actor KeyStore {
    private var records: [KeyRecord]
    private let storageURL: URL
    private var lastLoadedModificationDate: Date?

    init(storageURL: URL = AppPaths.keysFile) {
        self.storageURL = storageURL
        records = Self.loadRecords(from: storageURL) ?? []
        lastLoadedModificationDate = Self.modificationDate(of: storageURL)
    }

    // MARK: - Queries

    /// The background agent and the UI process each keep their own copy of
    /// the records. Reload when the other process saved the file.
    func reloadIfChanged() {
        guard let date = Self.modificationDate(of: storageURL),
              date != lastLoadedModificationDate else { return }
        applyLoadedRecords()
        lastLoadedModificationDate = date
    }

    /// Explicit reload after the UI reports a mutation.
    func reloadNow() {
        applyLoadedRecords()
        lastLoadedModificationDate = Self.modificationDate(of: storageURL)
    }

    private func applyLoadedRecords() {
        // A damaged file must not be treated as “no keys”; keep the last good
        // in-memory snapshot so the UI does not silently drop everything.
        guard let loaded = Self.loadRecords(from: storageURL) else { return }
        records = loaded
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
        records.first { $0.publicKeyBlob == blob || $0.validCertificate == blob }
    }

    @discardableResult
    func attachCertificate(pem: String, to id: UUID) throws -> KeyRecord {
        let certificate = try SSHCertificateParser.parse(pem: pem)
        return try mutate {
            guard let index = records.firstIndex(where: { $0.id == id }) else {
                throw KeychainError.invalidImportedKey(L10n.t("这个密钥已经不存在。"))
            }
            guard certificate.publicKeyBlob == records[index].publicKeyBlob else {
                throw KeychainError.invalidImportedKey(L10n.t("证书公钥与该密钥不匹配。"))
            }
            records[index].certificate = certificate.blob
            return (records[index], true)
        }
    }

    @discardableResult
    func removeCertificate(id: UUID) throws -> KeyRecord? {
        try mutate {
            guard let index = records.firstIndex(where: { $0.id == id }) else {
                return (nil, false)
            }
            guard records[index].certificate != nil else {
                return (records[index], false)
            }
            records[index].certificate = nil
            return (records[index], true)
        }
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
        let id = UUID()
        let effectiveProtection: KeyProtection = protection == .none ? .userPresence : protection
        do {
            return try mutate {
                let x963 = try KeychainService.createSecureEnclaveKey(
                    id: id,
                    protection: effectiveProtection
                )
                let blob = SSHKeyFormat.ecdsaP256(x963: x963)
                let record = KeyRecord(
                    id: id,
                    name: name,
                    comment: comment,
                    kind: .secureEnclaveP256,
                    publicKeyBlob: blob,
                    protection: effectiveProtection,
                    accessPolicy: accessPolicy,
                    approvalMode: approvalMode,
                    policyEditable: policyEditable,
                    allowsExport: false
                )
                records.append(record)
                return (record, true)
            }
        } catch {
            try? KeychainService.deleteSecureEnclaveKey(id: id)
            throw error
        }
    }

    @discardableResult
    func addSoftwareEd25519Key(
        name: String,
        comment: String,
        protection: KeyProtection,
        accessPolicy: KeyAccessPolicy = .ask,
        approvalMode: NotificationMode? = nil,
        policyEditable: Bool = false,
        allowsExport: Bool = false
    ) throws -> KeyRecord {
        let id = UUID()
        do {
            return try mutate {
                let privateKey = Curve25519.Signing.PrivateKey()
                var seed = privateKey.rawRepresentation
                defer { seed.wipe() }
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
                    policyEditable: policyEditable,
                    allowsExport: allowsExport
                )
                records.append(record)
                return (record, true)
            }
        } catch {
            try? KeychainService.deleteSoftwareKey(id: id)
            throw error
        }
    }

    @discardableResult
    func addSoftwareP256Key(
        name: String,
        comment: String,
        protection: KeyProtection,
        accessPolicy: KeyAccessPolicy = .ask,
        approvalMode: NotificationMode? = nil,
        policyEditable: Bool = false,
        allowsExport: Bool = false
    ) throws -> KeyRecord {
        try addSoftwareECDSAKey(
            curve: .p256,
            name: name,
            comment: comment,
            protection: protection,
            accessPolicy: accessPolicy,
            approvalMode: approvalMode,
            policyEditable: policyEditable,
            allowsExport: allowsExport
        )
    }

    @discardableResult
    func addSoftwareECDSAKey(
        curve: ECDSACurve,
        name: String,
        comment: String,
        protection: KeyProtection,
        accessPolicy: KeyAccessPolicy = .ask,
        approvalMode: NotificationMode? = nil,
        policyEditable: Bool = false,
        allowsExport: Bool = false
    ) throws -> KeyRecord {
        let id = UUID()
        do {
            return try mutate {
                var seed: Data
                let point: Data
                switch curve {
                case .p256:
                    let privateKey = P256.Signing.PrivateKey()
                    seed = privateKey.rawRepresentation
                    point = privateKey.publicKey.x963Representation
                case .p384:
                    let privateKey = P384.Signing.PrivateKey()
                    seed = privateKey.rawRepresentation
                    point = privateKey.publicKey.x963Representation
                case .p521:
                    let privateKey = P521.Signing.PrivateKey()
                    seed = privateKey.rawRepresentation
                    point = privateKey.publicKey.x963Representation
                }
                defer { seed.wipe() }
                try KeychainService.storeSoftwareKey(id: id, seed: seed, protection: protection)
                let blob = SSHKeyFormat.ecdsa(curve: curve, x963: point)
                let record = KeyRecord(
                    id: id,
                    name: name,
                    comment: comment,
                    kind: curve.keyKind,
                    publicKeyBlob: blob,
                    protection: protection,
                    accessPolicy: accessPolicy,
                    approvalMode: approvalMode,
                    policyEditable: policyEditable,
                    allowsExport: allowsExport
                )
                records.append(record)
                return (record, true)
            }
        } catch {
            try? KeychainService.deleteSoftwareKey(id: id)
            throw error
        }
    }

    @discardableResult
    func addSoftwareRSAKey(
        bits: Int,
        name: String,
        comment: String,
        protection: KeyProtection,
        accessPolicy: KeyAccessPolicy = .ask,
        approvalMode: NotificationMode? = nil,
        policyEditable: Bool = false,
        allowsExport: Bool = false
    ) throws -> KeyRecord {
        let id = UUID()
        do {
            return try mutate {
                var der = try KeychainService.generateRSAKey(bits: bits)
                defer { der.wipe() }
                guard let blob = SSHKeyFormat.rsaPublicKeyBlob(pkcs1: der) else {
                    throw KeychainError.invalidSeed
                }
                try KeychainService.storeSoftwareKey(id: id, seed: der, protection: protection)
                let record = KeyRecord(
                    id: id,
                    name: name,
                    comment: comment,
                    kind: .softwareRSA,
                    publicKeyBlob: blob,
                    protection: protection,
                    accessPolicy: accessPolicy,
                    approvalMode: approvalMode,
                    policyEditable: policyEditable,
                    allowsExport: allowsExport
                )
                records.append(record)
                return (record, true)
            }
        } catch {
            try? KeychainService.deleteSoftwareKey(id: id)
            throw error
        }
    }

    @discardableResult
    func addSoftwareMLDSA44Ed25519Key(
        name: String,
        comment: String,
        protection: KeyProtection,
        accessPolicy: KeyAccessPolicy = .ask,
        approvalMode: NotificationMode? = nil,
        policyEditable: Bool = false,
        allowsExport: Bool = false
    ) throws -> KeyRecord {
        let id = UUID()
        do {
            return try mutate {
                var seed = try MLDSA44.generateSeed()
                defer { seed.wipe() }
                let publicKey = try MLDSA44.publicKey(fromSeed: seed)
                try KeychainService.storeSoftwareKey(id: id, seed: seed, protection: protection)
                let blob = SSHKeyFormat.mldsa44Ed25519(publicKey: publicKey)
                let record = KeyRecord(
                    id: id,
                    name: name,
                    comment: comment,
                    kind: .softwareMLDSA44Ed25519,
                    publicKeyBlob: blob,
                    protection: protection,
                    accessPolicy: accessPolicy,
                    approvalMode: approvalMode,
                    policyEditable: policyEditable,
                    allowsExport: allowsExport
                )
                records.append(record)
                return (record, true)
            }
        } catch {
            try? KeychainService.deleteSoftwareKey(id: id)
            throw error
        }
    }

    @discardableResult
    func addImportedKey(
        _ imported: ImportedPrivateKey,
        name: String?,
        protection: KeyProtection,
        accessPolicy: KeyAccessPolicy = .ask,
        approvalMode: NotificationMode? = nil,
        policyEditable: Bool = false,
        allowsExport: Bool = false
    ) throws -> KeyRecord {
        let id = UUID()
        var rollbackID: UUID?
        var importedSeed = imported.secret.data
        defer { importedSeed.wipe() }
        do {
            return try mutate {
                if let index = records.firstIndex(where: { $0.publicKeyBlob == imported.publicKeyBlob }) {
                    let existing = records[index]
                    // A metadata-only record (for example restored from a
                    // backup without export permission) can be completed by
                    // importing the matching private key.
                    guard existing.needsReenrollment,
                          existing.kind.isSoftware,
                          existing.kind == imported.kind else {
                        throw KeychainError.invalidImportedKey(L10n.t("这个密钥已经存在。"))
                    }
                    try KeychainService.storeSoftwareKey(
                        id: existing.id,
                        seed: importedSeed,
                        protection: protection
                    )
                    rollbackID = existing.id
                    records[index].protection = protection
                    records[index].needsReenrollment = false
                    return (records[index], true)
                }
                try KeychainService.storeSoftwareKey(id: id, seed: importedSeed, protection: protection)
                rollbackID = id
                let record = KeyRecord(
                    id: id,
                    name: (name?.isEmpty == false ? name : nil) ?? imported.suggestedName,
                    comment: imported.comment,
                    kind: imported.kind,
                    publicKeyBlob: imported.publicKeyBlob,
                    protection: protection,
                    accessPolicy: accessPolicy,
                    approvalMode: approvalMode,
                    policyEditable: policyEditable,
                    allowsExport: allowsExport
                )
                records.append(record)
                return (record, true)
            }
        } catch {
            if let rollbackID {
                try? KeychainService.deleteSoftwareKey(id: rollbackID)
            }
            throw error
        }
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
        try mutate {
            guard let algorithm = SSHKeyFormat.algorithm(of: publicKeyBlob),
                  algorithm.ecdsaCurve != nil else {
                throw KeychainError.invalidImportedKey(
                    L10n.t("YubiKey PIV 公钥不是受支持的 ECDSA 密钥。")
                )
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
                allowsExport: false,
                pivSlot: slot
            )
            records.append(record)
            return (record, true)
        }
    }

    /// General metadata updates must not change the access policy. Use
    /// `updatePolicy` for an explicit, user-initiated policy change.
    nonisolated static func sanitizedForUpdate(_ record: KeyRecord, existing: KeyRecord) -> KeyRecord {
        var sanitized = record
        sanitized.name = SSHKeyFormat.sanitizedComment(record.name)
        sanitized.comment = SSHKeyFormat.sanitizedComment(record.comment)
        sanitized.id = existing.id
        sanitized.kind = existing.kind
        sanitized.publicKeyBlob = existing.publicKeyBlob
        sanitized.createdAt = existing.createdAt
        sanitized.protection = existing.protection
        sanitized.accessPolicy = existing.accessPolicy
        sanitized.approvalMode = existing.approvalMode
        sanitized.policyEditable = existing.policyEditable
        sanitized.allowsExport = existing.allowsExport
        sanitized.pivSlot = existing.pivSlot
        sanitized.needsReenrollment = existing.needsReenrollment
        sanitized.lastUsedAt = existing.lastUsedAt
        sanitized.certificate = existing.certificate
        return sanitized
    }

    func update(_ record: KeyRecord) throws {
        try mutate {
            guard let index = records.firstIndex(where: { $0.id == record.id }) else {
                return ((), false)
            }
            records[index] = Self.sanitizedForUpdate(record, existing: records[index])
            return ((), true)
        }
    }

    @discardableResult
    func updatePolicy(id: UUID, policy: KeyAccessPolicy) throws -> Bool {
        try mutate {
            guard let index = records.firstIndex(where: { $0.id == id }),
                  records[index].isPolicyEditable else { return (false, false) }
            records[index].accessPolicy = policy
            return (true, true)
        }
    }

    @discardableResult
    func updateSettings(id: UUID, policy: KeyAccessPolicy, approvalMode: NotificationMode) throws -> Bool {
        try mutate {
            guard let index = records.firstIndex(where: { $0.id == id }),
                  records[index].isPolicyEditable else { return (false, false) }
            records[index].accessPolicy = policy
            records[index].approvalMode = approvalMode
            return (true, true)
        }
    }

    func markUsed(id: UUID) throws {
        try mutate {
            guard let index = records.firstIndex(where: { $0.id == id }) else {
                return ((), false)
            }
            records[index].lastUsedAt = Date()
            return ((), true)
        }
    }

    func delete(id: UUID) throws {
        try mutate {
            guard let record = records.first(where: { $0.id == id }) else {
                return ((), false)
            }
            switch record.kind {
            case .secureEnclaveP256:
                try KeychainService.deleteSecureEnclaveKey(id: id)
            case .softwareEd25519, .softwareP256, .softwareP384, .softwareP521, .softwareRSA, .softwareMLDSA44Ed25519:
                try KeychainService.deleteSoftwareKey(id: id)
            case .yubikeyPIV:
                break
            }
            records.removeAll { $0.id == id }
            return ((), true)
        }
    }

    /// Reconciles metadata with the actual Keychain state, e.g. after restoring
    /// a backup on a different Mac. Never returns a key as usable if the
    /// private material is absent.
    func refreshAvailability() throws {
        try mutate {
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
                case .softwareEd25519, .softwareP256, .softwareP384, .softwareP521, .softwareRSA, .softwareMLDSA44Ed25519:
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
            return ((), changed)
        }
    }

    enum RestoreResult {
        case imported(needsReenrollment: Bool)
        case skipped
    }

    private static func validateSoftwareSeed(
        kind: KeyKind,
        seed: Data,
        publicKeyBlob: Data
    ) throws {
        switch kind {
        case .softwareEd25519:
            guard seed.count == 32,
                  let privateKey = try? Curve25519.Signing.PrivateKey(rawRepresentation: seed),
                  SSHKeyFormat.ed25519(publicKey: privateKey.publicKey.rawRepresentation) == publicKeyBlob else {
                throw KeychainError.invalidImportedKey(L10n.t("Ed25519 私钥与公钥不匹配。"))
            }
        case .softwareP256:
            guard seed.count == 32,
                  let privateKey = try? P256.Signing.PrivateKey(rawRepresentation: seed),
                  SSHKeyFormat.ecdsaP256(x963: privateKey.publicKey.x963Representation) == publicKeyBlob else {
                throw KeychainError.invalidImportedKey(L10n.t("P-256 私钥与公钥不匹配。"))
            }
        case .softwareP384:
            guard seed.count == 48,
                  let privateKey = try? P384.Signing.PrivateKey(rawRepresentation: seed),
                  SSHKeyFormat.ecdsa(curve: .p384, x963: privateKey.publicKey.x963Representation) == publicKeyBlob else {
                throw KeychainError.invalidImportedKey(L10n.t("P-384 私钥与公钥不匹配。"))
            }
        case .softwareP521:
            guard seed.count == 66,
                  let privateKey = try? P521.Signing.PrivateKey(rawRepresentation: seed),
                  SSHKeyFormat.ecdsa(curve: .p521, x963: privateKey.publicKey.x963Representation) == publicKeyBlob else {
                throw KeychainError.invalidImportedKey(L10n.t("P-521 私钥与公钥不匹配。"))
            }
        case .softwareRSA:
            guard let privateKey = try? KeychainService.rsaPrivateKey(fromPKCS1: seed),
                  KeychainService.rsaPublicKeyBlob(from: privateKey) == publicKeyBlob else {
                throw KeychainError.invalidImportedKey(L10n.t("RSA 私钥与公钥不匹配。"))
            }
        case .softwareMLDSA44Ed25519:
            guard seed.count == MLDSA44.combinedSeedLength,
                  let publicKey = try? MLDSA44.publicKey(fromSeed: seed),
                  SSHKeyFormat.mldsa44Ed25519(publicKey: publicKey) == publicKeyBlob else {
                throw KeychainError.invalidImportedKey(L10n.t("ML-DSA-44 私钥与公钥不匹配。"))
            }
        default:
            break
        }
    }

    func addRestoredKey(_ key: BackupKey) throws -> RestoreResult {
        var rollbackID: UUID?
        do {
            return try mutate {
                if key.kind == .softwareRSA {
                    guard let bits = SSHKeyFormat.rsaModulusBits(key.publicKeyBlob),
                          bits >= 2048, bits <= 4096 else {
                        throw KeychainError.invalidImportedKey(
                            L10n.t("RSA 密钥长度必须在 2048–4096 位之间。")
                        )
                    }
                }
                if let existingIndex = records.firstIndex(where: { $0.publicKeyBlob == key.publicKeyBlob }) {
                    let existing = records[existingIndex]
                    if existing.needsReenrollment,
                       existing.kind.isSoftware,
                       existing.kind == key.kind,
                       let seed = key.seed, !seed.isEmpty {
                        try Self.validateSoftwareSeed(
                            kind: key.kind,
                            seed: seed,
                            publicKeyBlob: key.publicKeyBlob
                        )
                        let protection = existing.protection == .none ? key.protection : existing.protection
                        try KeychainService.storeSoftwareKey(
                            id: existing.id,
                            seed: seed,
                            protection: protection
                        )
                        rollbackID = existing.id
                        records[existingIndex].protection = protection
                        records[existingIndex].needsReenrollment = false
                        return (.imported(needsReenrollment: false), true)
                    }
                    return (.skipped, false)
                }
                var id = key.id
                if records.contains(where: { $0.id == id }) {
                    id = UUID()
                }

                var needsReenrollment = false
                switch key.kind {
                case .softwareEd25519, .softwareP256, .softwareP384, .softwareP521, .softwareRSA, .softwareMLDSA44Ed25519:
                    if let seed = key.seed, !seed.isEmpty {
                        try Self.validateSoftwareSeed(
                            kind: key.kind,
                            seed: seed,
                            publicKeyBlob: key.publicKeyBlob
                        )
                        try KeychainService.storeSoftwareKey(id: id, seed: seed, protection: key.protection)
                        rollbackID = id
                    } else if key.resolvedNeedsReenrollment || !key.resolvedAllowsExport {
                        // The source key had no private material (missing
                        // Keychain item or export disabled), so restore its
                        // public metadata as needing reenrollment rather than
                        // failing the whole entry.
                        needsReenrollment = true
                    } else {
                        throw KeychainError.invalidImportedKey(L10n.t("备份中缺少私钥材料。"))
                    }
                case .secureEnclaveP256:
                    let present = (try? KeychainService.secureEnclavePublicKeyBlob(id: id)) ?? nil
                    needsReenrollment = present != key.publicKeyBlob
                case .yubikeyPIV:
                    needsReenrollment = false
                }

                if let certificate = key.certificate {
                    guard let info = try? SSHCertificateParser.parse(blob: certificate),
                          info.publicKeyBlob == key.publicKeyBlob else {
                        throw KeychainError.invalidImportedKey(L10n.t("备份中的证书公钥与密钥不匹配。"))
                    }
                }
                let restoredProtection: KeyProtection =
                    key.kind == .secureEnclaveP256 && key.protection == .none
                        ? .userPresence
                        : key.protection
                let record = KeyRecord(
                    id: id,
                    name: key.name,
                    comment: key.comment,
                    kind: key.kind,
                    publicKeyBlob: key.publicKeyBlob,
                    createdAt: key.createdAt,
                    protection: restoredProtection,
                    accessPolicy: key.accessPolicy,
                    approvalMode: key.approvalMode,
                    policyEditable: key.policyEditable,
                    allowsExport: key.allowsExport,
                    isListedInAgent: key.isListedInAgent,
                    pivSlot: key.pivSlot,
                    needsReenrollment: needsReenrollment,
                    certificate: key.certificate
                )
                records.append(record)
                return (.imported(needsReenrollment: needsReenrollment), true)
            }
        } catch {
            if let rollbackID {
                try? KeychainService.deleteSoftwareKey(id: rollbackID)
            }
            throw error
        }
    }

    func importRecords(_ imported: [KeyRecord]) throws {
        try mutate {
            var changed = false
            for var record in imported {
                if records.contains(where: { $0.publicKeyBlob == record.publicKeyBlob }) { continue }
                if records.contains(where: { $0.id == record.id }) {
                    record.id = UUID()
                }
                records.append(record)
                changed = true
            }
            return ((), changed)
        }
    }

    // MARK: - Persistence

    /// Read-modify-write guarded by a cross-process `flock`. The UI and the
    /// daemon both store a `KeyStore`; without the lock one process could
    /// overwrite the other's freshly added keys with a stale snapshot.
    private func mutate<T>(_ body: () throws -> (T, Bool)) throws -> T {
        try withStorageLock {
            try reloadFromDiskForMutation()
            let (value, changed) = try body()
            if changed {
                try save()
            }
            return value
        }
    }

    private func reloadFromDiskForMutation() throws {
        guard FileManager.default.fileExists(atPath: storageURL.path) else {
            records = []
            return
        }
        guard let loaded = Self.loadRecords(from: storageURL) else {
            throw KeyStoreError.storageUnreadable
        }
        records = loaded
    }

    private func withStorageLock<T>(_ body: () throws -> T) rethrows -> T {
        let lockURL = storageURL
            .deletingLastPathComponent()
            .appendingPathComponent(storageURL.lastPathComponent + ".lock")
        try? FileManager.default.createDirectory(
            at: lockURL.deletingLastPathComponent(),
            withIntermediateDirectories: true
        )

        let fd = open(lockURL.path, O_CREAT | O_RDWR, 0o600)
        guard fd >= 0 else {
            ClavisLog.keys.error("Could not open keys.json lock file; continuing unlocked")
            return try body()
        }
        defer {
            flock(fd, LOCK_UN)
            close(fd)
        }
        while flock(fd, LOCK_EX) != 0 {
            if errno != EINTR { break }
        }
        return try body()
    }

    private static func modificationDate(of url: URL) -> Date? {
        (try? FileManager.default.attributesOfItem(atPath: url.path))?[.modificationDate] as? Date
    }

    /// Returns `nil` when the file exists but cannot be read or decoded.
    /// Callers must not treat that as an empty store and overwrite it.
    private static func loadRecords(from url: URL) -> [KeyRecord]? {
        guard FileManager.default.fileExists(atPath: url.path) else { return [] }
        guard let data = try? Data(contentsOf: url) else {
            ClavisLog.keys.error("keys.json could not be read")
            return nil
        }
        guard let file = try? JSONDecoder.clavis.decode(KeyFile.self, from: data) else {
            ClavisLog.keys.error("keys.json could not be decoded")
            return nil
        }
        guard file.version <= 1 else {
            // Do not load and later rewrite a newer file with fields this build
            // does not understand; mutations will fail closed instead.
            ClavisLog.keys.error("keys.json version \(file.version) is newer than supported")
            return nil
        }
        return file.keys
    }

    private func save() throws {
        let file = KeyFile(version: 1, keys: records)
        do {
            let data = try JSONEncoder.clavis.encode(file)
            try data.write(to: storageURL, options: [.atomic])
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: storageURL.path)
            lastLoadedModificationDate = Self.modificationDate(of: storageURL)
        } catch {
            ClavisLog.keys.error("Failed to save keys metadata: \(error.localizedDescription, privacy: .public)")
            throw KeyStoreError.saveFailed(error)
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
