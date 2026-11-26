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

    func submit(remember: Bool) {
        guard !isAuthenticating else { return }
        errorMessage = nil
        onAllow?(remember, request.requiresPIN ? pin : nil)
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

        let hosting = NSHostingView(rootView: ApprovalView(model: model))
        hosting.frame = NSRect(x: 0, y: 0, width: 500, height: 460)

        let window = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 500, height: 460),
            styleMask: [.titled, .closable, .fullSizeContentView],
            backing: .buffered,
            defer: false
        )
        window.title = request.requiresPIN ? "Clavis 硬件密钥请求" : "Clavis 签名请求"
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

    func close(requestID: UUID) {
        guard let entry = entries.removeValue(forKey: requestID) else { return }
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
