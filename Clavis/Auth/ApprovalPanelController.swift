import SwiftUI
import AppKit
import Combine

@MainActor
final class ApprovalPanelModel: ObservableObject {
    let request: SignRequest
    let timeout: TimeInterval
    let sessionGrantDuration: TimeInterval

    @Published var pin = ""
    @Published var remember = false
    @Published var isAuthenticating = false
    @Published var errorMessage: String?

    var onAllow: ((Bool, String?) -> Void)?
    var onDeny: (() -> Void)?

    init(request: SignRequest, timeout: TimeInterval, sessionGrantDuration: TimeInterval) {
        self.request = request
        self.timeout = timeout
        self.sessionGrantDuration = sessionGrantDuration
    }

    var deadline: Date {
        request.createdAt.addingTimeInterval(timeout)
    }

    var policy: KeyAccessPolicy { request.record.accessPolicy }

    var durationLabel: String {
        let seconds = Int(sessionGrantDuration)
        if seconds >= 60, seconds % 60 == 0 {
            return L10n.minutes(seconds / 60)
        }
        return L10n.seconds(seconds)
    }

    /// What the prominent button does for the key's policy.
    var primaryRemembers: Bool {
        guard !request.requiresPIN else { return false }
        switch policy {
        case .allowSession: return sessionGrantDuration > 0
        case .allowUntilQuit: return true
        case .ask, .allowSilent, .deny: return false
        }
    }

    var primaryTitle: String {
        guard !request.requiresPIN else { return L10n.t("允许一次") }
        switch policy {
        case .allowSession:
            return sessionGrantDuration > 0
                ? L10n.t("允许并复用（%@）", durationLabel)
                : L10n.t("允许一次")
        case .allowUntilQuit:
            return L10n.t("允许（本次运行）")
        default:
            return L10n.t("允许一次")
        }
    }

    var showsOnceButton: Bool {
        guard !request.requiresPIN else { return false }
        switch policy {
        case .allowSession: return sessionGrantDuration > 0
        case .allowUntilQuit: return true
        default: return false
        }
    }

    var showsTimedButton: Bool {
        guard !request.requiresPIN else { return false }
        return policy == .ask && sessionGrantDuration > 0
    }

    var policyHint: String? {
        if request.requiresPIN {
            return L10n.t("YubiKey 每次签名都需要 PIN；会话复用和不询问策略不会跳过此步骤。")
        }
        switch policy {
        case .allowSession:
            return sessionGrantDuration > 0
                ? L10n.t("本次允许后，同一客户端在 %@内不再询问。", durationLabel)
                : L10n.t("「会话复用」当前在设置中关闭；本次只会允许这一次。")
        case .allowUntilQuit:
            return L10n.t("本次允许后，该客户端在后台 Agent 停止或锁定前不再询问。")
        case .allowSilent:
            return L10n.t("当前策略为不询问；此面板只会因 YubiKey PIN 出现。")
        case .ask, .deny:
            return nil
        }
    }

    func submit(remember: Bool) {
        guard !isAuthenticating else { return }
        errorMessage = nil
        let submittedPin = request.requiresPIN ? pin : nil
        if request.requiresPIN {
            pin = ""
        }
        onAllow?(remember, submittedPin)
    }

    func deny() {
        onDeny?()
    }
}

@MainActor
final class ApprovalPanelController: NSObject, NSWindowDelegate {
    private struct Entry {
        let window: NSWindow
        let model: ApprovalPanelModel
    }

    private var entries: [UUID: Entry] = [:]

    func show(
        request: SignRequest,
        settings: SettingsSnapshot,
        onAllow: @escaping (Bool, String?) -> Void,
        onDeny: @escaping () -> Void
    ) {
        if let existing = entries[request.id] {
            existing.model.onAllow = onAllow
            existing.model.onDeny = onDeny
            focus(requestID: request.id)
            return
        }

        let model = ApprovalPanelModel(
            request: request,
            timeout: settings.approvalTimeout,
            sessionGrantDuration: settings.sessionGrantDuration
        )
        model.onAllow = onAllow
        model.onDeny = onDeny

        let hosting = NSHostingView(
            rootView: ApprovalView(model: model)
                .environment(\.locale, L10n.locale)
        )
        hosting.frame = NSRect(x: 0, y: 0, width: 500, height: 460)

        let window = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 500, height: 460),
            styleMask: [.titled, .closable, .fullSizeContentView],
            backing: .buffered,
            defer: false
        )
        window.title = request.requiresPIN
            ? L10n.t("Clavis 硬件密钥请求")
            : L10n.t("Clavis 签名请求")
        window.titlebarAppearsTransparent = true
        window.titleVisibility = .hidden
        window.isMovableByWindowBackground = true
        window.isReleasedWhenClosed = false
        window.contentView = hosting
        window.minSize = NSSize(width: 460, height: 400)
        window.delegate = self
        window.level = .modalPanel
        window.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
        window.center()

        entries[request.id] = Entry(window: window, model: model)
        NSApp.activate(ignoringOtherApps: true)
        window.makeKeyAndOrderFront(nil)
    }

    func focus(requestID: UUID) {
        guard let entry = entries[requestID] else { return }
        NSApp.activate(ignoringOtherApps: true)
        entry.window.makeKeyAndOrderFront(nil)
    }

    func hasPanel(requestID: UUID) -> Bool {
        entries[requestID] != nil
    }

    func close(requestID: UUID) {
        guard let entry = entries.removeValue(forKey: requestID) else { return }
        entry.model.pin = ""
        entry.window.delegate = nil
        entry.window.close()
    }

    func setAuthenticating(requestID: UUID, _ value: Bool) {
        entries[requestID]?.model.isAuthenticating = value
    }

    func setError(requestID: UUID, message: String?) {
        entries[requestID]?.model.errorMessage = message
    }

    func windowWillClose(_ notification: Notification) {
        guard let window = notification.object as? NSWindow,
              let id = entries.first(where: { $0.value.window === window })?.key,
              let entry = entries.removeValue(forKey: id) else { return }
        entry.model.onDeny?()
    }
}
