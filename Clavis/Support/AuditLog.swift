import Foundation
import OSLog
import Darwin

enum AuditKind: String, Codable, Sendable {
    case signApproved
    case signDenied
    case signTimedOut
    case signFailed
    case agentStarted
    case agentStopped
    case agentLocked
    case agentUnlocked
    case keyAdded
    case keyRemoved
    case keyImported
    case keyRotated
    case certificateImported
    case certificateRemoved
    case keyPolicyChanged
    case backupExported
    case backupImported
    case notificationAction
    case screenLocked
}

struct AuditEvent: Identifiable, Codable, Hashable, Sendable {
    var id: UUID
    var date: Date
    var kind: AuditKind
    var keyName: String?
    var keyFingerprint: String?
    var clientName: String?
    var clientPID: Int32?
    var detail: String?

    init(
        id: UUID = UUID(),
        date: Date = Date(),
        kind: AuditKind,
        keyName: String? = nil,
        keyFingerprint: String? = nil,
        clientName: String? = nil,
        clientPID: Int32? = nil,
        detail: String? = nil
    ) {
        self.id = id
        self.date = date
        self.kind = kind
        self.keyName = keyName
        self.keyFingerprint = keyFingerprint
        self.clientName = clientName
        self.clientPID = clientPID
        self.detail = detail
    }

    var title: String {
        switch kind {
        case .signApproved: L10n.t("签名已允许")
        case .signDenied: L10n.t("签名已拒绝")
        case .signTimedOut: L10n.t("签名请求超时")
        case .signFailed: L10n.t("签名失败")
        case .agentStarted: L10n.t("Agent 已启动")
        case .agentStopped: L10n.t("Agent 已停止")
        case .agentLocked: L10n.t("Agent 已锁定")
        case .agentUnlocked: L10n.t("Agent 已解锁")
        case .keyAdded: L10n.t("已添加密钥")
        case .keyRemoved: L10n.t("已删除密钥")
        case .keyImported: L10n.t("已导入密钥")
        case .keyRotated: L10n.t("已生成替代密钥")
        case .certificateImported: L10n.t("证书已导入")
        case .certificateRemoved: L10n.t("证书已移除")
        case .keyPolicyChanged: L10n.t("访问策略已更改")
        case .backupExported: L10n.t("已导出备份")
        case .backupImported: L10n.t("已导入备份")
        case .notificationAction: L10n.t("通知操作")
        case .screenLocked: L10n.t("屏幕已锁定")
        }
    }

    var systemImage: String {
        switch kind {
        case .signApproved: "checkmark.shield"
        case .signDenied, .signTimedOut, .signFailed: "xmark.shield"
        case .agentStarted, .agentUnlocked: "bolt.shield"
        case .agentStopped, .agentLocked, .screenLocked: "lock.shield"
        case .keyAdded, .keyImported: "key.fill"
        case .keyRotated: "arrow.triangle.2.circlepath"
        case .certificateImported, .certificateRemoved: "checkmark.seal"
        case .keyRemoved: "trash"
        case .keyPolicyChanged: "slider.horizontal.3"
        case .backupExported, .backupImported: "archivebox"
        case .notificationAction: "bell"
        }
    }
}

actor AuditLog {
    private var events: [AuditEvent] = []
    private var lastLoadedModificationDate: Date?
    private let maximumInMemory = 2_000
    private let maximumFileSize = 2 * 1024 * 1024
    private let storageURL: URL

    /// `storageURL` is injectable so tests can use a temporary audit log and
    /// avoid writing synthetic events into the user's activity history.
    init(storageURL: URL = AppPaths.auditFile) {
        self.storageURL = storageURL
        events = Self.loadRecent(from: storageURL)
        lastLoadedModificationDate = Self.modificationDate(at: storageURL)
    }

    func append(_ event: AuditEvent) {
        events.append(event)
        if events.count > maximumInMemory {
            events.removeFirst(events.count - maximumInMemory)
        }
        appendToDisk(event)
        lastLoadedModificationDate = Self.modificationDate(at: storageURL)
    }

    func snapshot() -> [AuditEvent] {
        reloadIfChanged()
        return events.sorted { $0.date > $1.date }
    }

    func clear() {
        events.removeAll()
        Self.withFileLock(at: storageURL) {
            try? FileManager.default.removeItem(at: storageURL)
        }
        lastLoadedModificationDate = nil
    }

    /// Both the UI and the background agent append to the same file. Refresh
    /// when the other process wrote something or cleared the shared log.
    private func reloadIfChanged() {
        guard let date = Self.modificationDate(at: storageURL) else {
            if lastLoadedModificationDate != nil {
                events.removeAll()
                lastLoadedModificationDate = nil
            }
            return
        }
        guard date != lastLoadedModificationDate else { return }
        events = Self.loadRecent(from: storageURL)
        lastLoadedModificationDate = date
    }

    private static func modificationDate(at url: URL) -> Date? {
        (try? FileManager.default.attributesOfItem(atPath: url.path))?[.modificationDate] as? Date
    }

    private func appendToDisk(_ event: AuditEvent) {
        // Rotating or appending while the other process appends must not
        // replace a file an O_APPEND write is still targeting.
        Self.withFileLock(at: storageURL) {
            let url = storageURL
            if !FileManager.default.fileExists(atPath: url.path) {
                FileManager.default.createFile(atPath: url.path, contents: nil, attributes: [.posixPermissions: 0o600])
            }
            if let size = try? FileManager.default.attributesOfItem(atPath: url.path)[.size] as? NSNumber,
               size.intValue > maximumFileSize {
                rotateLocked()
            }
            guard let data = try? JSONEncoder.clavis.encode(event),
                  var line = String(data: data, encoding: .utf8) else { return }
            line = line.replacingOccurrences(of: "\n", with: " ")
            guard let lineData = (line + "\n").data(using: .utf8) else { return }
            // O_APPEND keeps lines from the UI and the background agent from
            // overwriting each other.
            let fd = open(url.path, O_WRONLY | O_APPEND | O_CREAT, 0o600)
            guard fd >= 0 else { return }
            lineData.withUnsafeBytes { raw in
                guard let base = raw.baseAddress else { return }
                var written = 0
                while written < raw.count {
                    let result = write(fd, base.advanced(by: written), raw.count - written)
                    if result > 0 {
                        written += result
                    } else if result < 0 && errno == EINTR {
                        continue
                    } else {
                        break
                    }
                }
            }
            close(fd)
        }
    }

    private func rotateLocked() {
        // Read the shared file again: the other process may have appended
        // events this instance has not seen yet.
        let recent = Array(Self.loadRecent(from: storageURL).suffix(1_000))
        let lines = recent.compactMap { event -> String? in
            guard let data = try? JSONEncoder.clavis.encode(event),
                  var line = String(data: data, encoding: .utf8) else { return nil }
            line = line.replacingOccurrences(of: "\n", with: " ")
            return line
        }
        try? (lines.joined(separator: "\n") + "\n").write(to: storageURL, atomically: true, encoding: .utf8)
        try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: storageURL.path)
        if !recent.isEmpty {
            events = recent
        }
        lastLoadedModificationDate = Self.modificationDate(at: storageURL)
    }

    /// Cross-process `flock` for the audit file. The UI and the background
    /// agent both append; without it a rotation in one process can drop the
    /// other process's events.
    private static func withFileLock<T>(at url: URL, _ body: () throws -> T) rethrows -> T {
        try? FileManager.default.createDirectory(
            at: url.deletingLastPathComponent(),
            withIntermediateDirectories: true
        )
        let lockURL = url.deletingLastPathComponent()
            .appendingPathComponent(url.lastPathComponent + ".lock")
        let fd = open(lockURL.path, O_CREAT | O_RDWR, 0o600)
        guard fd >= 0 else { return try body() }
        defer {
            flock(fd, LOCK_UN)
            close(fd)
        }
        while flock(fd, LOCK_EX) != 0 {
            if errno != EINTR { break }
        }
        return try body()
    }

    private static func loadRecent(from url: URL) -> [AuditEvent] {
        guard let data = try? Data(contentsOf: url),
              let text = String(data: data, encoding: .utf8) else { return [] }
        let decoder = JSONDecoder.clavis
        return text
            .split(separator: "\n")
            .suffix(2_000)
            .compactMap { line in try? decoder.decode(AuditEvent.self, from: Data(line.utf8)) }
    }
}
