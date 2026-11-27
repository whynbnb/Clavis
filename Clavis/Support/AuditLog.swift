import Foundation
import OSLog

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
        case .keyRemoved: "trash"
        case .keyPolicyChanged: "slider.horizontal.3"
        case .backupExported, .backupImported: "archivebox"
        case .notificationAction: "bell"
        }
    }
}

actor AuditLog {
    private var events: [AuditEvent] = []
    private let maximumInMemory = 2_000
    private let maximumFileSize = 2 * 1024 * 1024

    init() {
        events = Self.loadRecent()
    }

    func append(_ event: AuditEvent) {
        events.append(event)
        if events.count > maximumInMemory {
            events.removeFirst(events.count - maximumInMemory)
        }
        appendToDisk(event)
    }

    func snapshot() -> [AuditEvent] {
        events.sorted { $0.date > $1.date }
    }

    func clear() {
        events.removeAll()
        try? FileManager.default.removeItem(at: AppPaths.auditFile)
    }

    private func appendToDisk(_ event: AuditEvent) {
        guard let data = try? JSONEncoder.clavis.encode(event),
              var line = String(data: data, encoding: .utf8) else { return }
        line = line.replacingOccurrences(of: "\n", with: " ")
        guard let lineData = (line + "\n").data(using: .utf8) else { return }

        let url = AppPaths.auditFile
        if !FileManager.default.fileExists(atPath: url.path) {
            FileManager.default.createFile(atPath: url.path, contents: nil, attributes: [.posixPermissions: 0o600])
        }
        if let size = try? FileManager.default.attributesOfItem(atPath: url.path)[.size] as? NSNumber,
           size.intValue > maximumFileSize {
            rotate()
        }
        do {
            let handle = try FileHandle(forWritingTo: url)
            try handle.seekToEnd()
            try handle.write(contentsOf: lineData)
            try handle.close()
        } catch {
            ClavisLog.ui.error("Audit append failed: \(error.localizedDescription, privacy: .public)")
        }
    }

    private func rotate() {
        let recent = Array(events.suffix(1_000))
        let lines = recent.compactMap { event -> String? in
            guard let data = try? JSONEncoder.clavis.encode(event),
                  var line = String(data: data, encoding: .utf8) else { return nil }
            line = line.replacingOccurrences(of: "\n", with: " ")
            return line
        }
        try? (lines.joined(separator: "\n") + "\n").write(to: AppPaths.auditFile, atomically: true, encoding: .utf8)
        try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: AppPaths.auditFile.path)
    }

    private static func loadRecent() -> [AuditEvent] {
        guard let data = try? Data(contentsOf: AppPaths.auditFile),
              let text = String(data: data, encoding: .utf8) else { return [] }
        let decoder = JSONDecoder.clavis
        return text
            .split(separator: "\n")
            .suffix(2_000)
            .compactMap { line in try? decoder.decode(AuditEvent.self, from: Data(line.utf8)) }
    }
}
