import Foundation
import CryptoKit

struct SignRequest: Identifiable, Sendable, Hashable, Codable {
    let id: UUID
    let record: KeyRecord
    let client: ClientIdentity
    let dataSize: Int
    let dataHash: String
    let flags: UInt32
    let createdAt: Date

    init(record: KeyRecord, client: ClientIdentity, data: Data, flags: UInt32) {
        id = UUID()
        self.record = record
        self.client = client
        dataSize = data.count
        let digest = SHA256.hash(data: data)
        dataHash = Data(digest).base64EncodedString()
        self.flags = flags
        createdAt = Date()
    }

    var requiresPIN: Bool { record.kind == .yubikeyPIV }
    var clientKey: String { client.stableKey }
    var shortHash: String { String(dataHash.prefix(12)) + "…" }
}

enum ApprovalSource: String, Sendable {
    case panel
    case notification
    case menuBar
    case sessionGrant
    case automatic

    var displayName: String {
        switch self {
        case .panel: L10n.t("面板")
        case .notification: L10n.t("通知来源")
        case .menuBar: L10n.t("菜单栏")
        case .sessionGrant: L10n.t("会话授权")
        case .automatic: L10n.t("自动")
        }
    }
}

enum ApprovalAction: Sendable, Equatable {
    case allowOnce
    case allowSession
    case deny
    case timeout
    case error

    var isAllowed: Bool {
        self == .allowOnce || self == .allowSession
    }
}

struct ApprovalDecision: Sendable {
    let action: ApprovalAction
    let pin: Data?
    let source: ApprovalSource
    let detail: String?

    static func deny(_ detail: String, source: ApprovalSource = .panel) -> ApprovalDecision {
        ApprovalDecision(action: .deny, pin: nil, source: source, detail: detail)
    }

    static func timeout() -> ApprovalDecision {
        ApprovalDecision(action: .timeout, pin: nil, source: .panel, detail: L10n.t("等待用户确认超时"))
    }
}
