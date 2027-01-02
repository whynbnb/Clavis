import AppKit
import Observation
import SwiftUI

/// Hosts the menu bar item with AppKit so left and right clicks can do
/// different things: left opens the status panel, right opens a short menu.
/// Visibility still follows `MenuBarState`, which implements the menu bar
/// modes (always / on demand / quit after use).
@MainActor
final class MenuBarController: NSObject, NSPopoverDelegate {
    static let shared = MenuBarController()

    private let statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
    private var popover: NSPopover?
    private var isInstalled = false

    private var model: AppModel { AppModel.shared }

    private override init() {
        super.init()
    }

    func install() {
        guard !isInstalled else { return }
        isInstalled = true

        statusItem.button?.target = self
        statusItem.button?.action = #selector(handleClick(_:))
        statusItem.button?.sendAction(on: [.leftMouseUp, .rightMouseUp])
        statusItem.button?.toolTip = "Clavis"

        observeState()

        #if DEBUG
        if ProcessInfo.processInfo.environment["CLAVIS_DEV_SHOW_MENUBAR_PANEL"] == "1"
            || ProcessInfo.processInfo.environment["CLAVIS_DEV_SHOW_MENUBAR_MENU"] == "1" {
            Task { @MainActor in
                try? await Task.sleep(for: .milliseconds(900))
                guard let button = statusItem.button else { return }
                if ProcessInfo.processInfo.environment["CLAVIS_DEV_SHOW_MENUBAR_PANEL"] == "1" {
                    togglePopover(button)
                } else {
                    showMenu()
                }
            }
        }
        #endif
    }

    // MARK: - State

    /// Re-arms itself after every observed change. `@Observable` only reports
    /// the first mutation per arm, so the loop keeps the item current.
    private func observeState() {
        withObservationTracking {
            apply(isVisible: MenuBarState.shared.isVisible,
                  pending: MenuBarState.shared.pendingCount,
                  agentRunning: model.agentRunning,
                  agentUnavailable: model.agentUnavailable,
                  agentError: model.hasAgentIssue,
                  locked: model.locked,
                  authenticationRequired: model.authenticationRequired)
        } onChange: { [weak self] in
            Task { @MainActor in self?.observeState() }
        }
    }

    nonisolated static func statusSymbolName(
        agentRunning: Bool,
        locked: Bool,
        authenticationRequired: Bool,
        unavailable: Bool = false,
        agentError: Bool = false
    ) -> String {
        if unavailable || !agentRunning { return "circle.slash" }
        if agentError { return "exclamationmark.triangle.fill" }
        if authenticationRequired { return "key.slash.fill" }
        if locked { return "exclamationmark.lock.fill" }
        return "key.horizontal.fill"
    }

    nonisolated static func statusDescription(
        locked: Bool,
        authenticationRequired: Bool,
        unavailable: Bool = false,
        agentError: Bool = false
    ) -> String {
        if unavailable {
            return L10n.t("Clavis：Agent 不可用")
        }
        if agentError {
            return L10n.t("Clavis：Agent 异常")
        }
        if authenticationRequired {
            return L10n.t("Clavis：未认证，需要授权钥匙串访问")
        }
        if locked {
            return L10n.t("Clavis：Agent 已锁定，需要解锁")
        }
        return "Clavis"
    }

    private func apply(
        isVisible: Bool,
        pending: Int,
        agentRunning: Bool,
        agentUnavailable: Bool,
        agentError: Bool,
        locked: Bool,
        authenticationRequired: Bool
    ) {
        statusItem.isVisible = isVisible
        statusItem.button?.toolTip = Self.statusDescription(
            locked: locked,
            authenticationRequired: authenticationRequired,
            unavailable: agentUnavailable,
            agentError: agentError
        )
        guard isVisible else {
            closePopover()
            return
        }
        statusItem.button?.image = statusImage(
            agentRunning: agentRunning,
            agentUnavailable: agentUnavailable,
            agentError: agentError,
            locked: locked,
            authenticationRequired: authenticationRequired,
            pending: pending
        )
    }

    private func statusImage(
        agentRunning: Bool,
        agentUnavailable: Bool,
        agentError: Bool,
        locked: Bool,
        authenticationRequired: Bool,
        pending: Int
    ) -> NSImage {
        let symbolName = Self.statusSymbolName(
            agentRunning: agentRunning,
            locked: locked,
            authenticationRequired: authenticationRequired,
            unavailable: agentUnavailable,
            agentError: agentError
        )
        let description = Self.statusDescription(
            locked: locked,
            authenticationRequired: authenticationRequired,
            unavailable: agentUnavailable,
            agentError: agentError
        )
        let fallbackName = agentUnavailable
            ? "circle.slash"
            : (agentError
                ? "exclamationmark.triangle"
                : (authenticationRequired ? "key.slash" : "key.horizontal.fill"))
        let symbol = NSImage(systemSymbolName: symbolName, accessibilityDescription: description)
            ?? NSImage(systemSymbolName: fallbackName, accessibilityDescription: description)
            ?? NSImage(size: NSSize(width: 18, height: 18))
        symbol.isTemplate = true

        guard pending > 0 else { return symbol }

        let text = "\(pending)" as NSString
        let attributes: [NSAttributedString.Key: Any] = [
            .font: NSFont.systemFont(ofSize: 10, weight: .bold),
            .foregroundColor: NSColor.labelColor,
        ]
        let textSize = text.size(withAttributes: attributes)
        let height = max(symbol.size.height, textSize.height)
        let width = symbol.size.width + 3 + textSize.width

        let image = NSImage(size: NSSize(width: width, height: height), flipped: false) { rect in
            symbol.draw(in: NSRect(
                x: 0,
                y: (rect.height - symbol.size.height) / 2,
                width: symbol.size.width,
                height: symbol.size.height
            ))
            text.draw(
                at: NSPoint(
                    x: symbol.size.width + 3,
                    y: (rect.height - textSize.height) / 2
                ),
                withAttributes: attributes
            )
            return true
        }
        image.isTemplate = true
        return image
    }

    // MARK: - Click handling

    @objc private func handleClick(_ sender: NSStatusBarButton) {
        let rightClick = NSApp.currentEvent?.type == .rightMouseUp
            || NSApp.currentEvent?.modifierFlags.contains(.control) == true
        if rightClick {
            closePopover()
            showMenu()
        } else {
            togglePopover(sender)
        }
    }

    private func togglePopover(_ sender: NSStatusBarButton) {
        if let popover, popover.isShown {
            popover.performClose(nil)
            return
        }

        let root = MenuBarView()
            .environment(model)
            .environment(\.locale, model.settings.effectiveLanguage.locale)
        let hosting = NSHostingController(rootView: root)
        hosting.sizingOptions = [.preferredContentSize]

        let popover = NSPopover()
        popover.behavior = .transient
        popover.animates = false
        popover.delegate = self
        popover.appearance = model.settings.appTheme.appearance
        popover.contentViewController = hosting
        hosting.view.layoutSubtreeIfNeeded()
        let fitting = hosting.view.fittingSize
        popover.contentSize = NSSize(width: 340, height: max(fitting.height, 120))
        NSApp.activate()
        popover.show(relativeTo: sender.bounds, of: sender, preferredEdge: .minY)
        popover.contentViewController?.view.window?.makeKey()
        self.popover = popover
    }

    private func closePopover() {
        popover?.performClose(nil)
        popover = nil
        MenuBarState.shared.setMenuOpen(false)
    }

    func popoverDidClose(_ notification: Notification) {
        guard (notification.object as? NSPopover) === popover else { return }
        popover = nil
        MenuBarState.shared.setMenuOpen(false)
    }

    // MARK: - Right-click menu

    private func showMenu() {
        model.refreshKeychainAuthenticationNow()
        let menu = NSMenu()
        menu.appearance = model.settings.appTheme.appearance

        if model.hasAgentIssue {
            menu.addItem(menuItem(
                L10n.t("重试启动 Agent"),
                action: #selector(retryAgent)
            ))
            menu.addItem(.separator())
        }
        if model.authenticationRequired {
            menu.addItem(menuItem(
                L10n.t("认证钥匙串访问…"),
                action: #selector(authenticateKeychain)
            ))
            menu.addItem(.separator())
        }
        menu.addItem(stateItem(
            model.locked ? L10n.t("Agent 已锁定") : L10n.t("Agent 已解锁"),
            on: !model.locked,
            action: #selector(toggleUnlocked),
            enabled: model.agentRunning && !model.isBusy
        ))
        menu.addItem(stateItem(
            L10n.t("启用"),
            on: model.settings.agentEnabled,
            action: #selector(toggleEnabled)
        ))
        menu.addItem(stateItem(
            L10n.t("开机自启"),
            on: model.launchAtLogin,
            action: #selector(toggleLaunchAtLogin),
            enabled: !model.launchAtLoginPending
        ))
        menu.addItem(.separator())
        menu.addItem(menuItem(L10n.t("设置"), action: #selector(openPreferencesAction)))
        menu.addItem(menuItem(aboutTitle, action: #selector(openAbout)))
        menu.addItem(.separator())
        menu.addItem(menuItem(
            L10n.t("重启"),
            action: #selector(restartApp),
            toolTip: L10n.t("重启界面和后台 Agent")
        ))
        menu.addItem(menuItem(
            L10n.t("退出应用"),
            action: #selector(quitApp),
            toolTip: L10n.t("只退出界面；后台 Agent 继续运行")
        ))
        menu.addItem(menuItem(
            L10n.t("完全退出"),
            action: #selector(quitEverything),
            toolTip: L10n.t("退出界面并停止后台 Agent")
        ))

        // Attaching the menu and clicking is the reliable way to open it at
        // the item's own position without leaking menu state afterwards.
        statusItem.menu = menu
        statusItem.button?.performClick(nil)
        statusItem.menu = nil
    }

    private func menuItem(_ title: String, action: Selector, toolTip: String? = nil) -> NSMenuItem {
        let item = NSMenuItem(title: title, action: action, keyEquivalent: "")
        item.target = self
        item.toolTip = toolTip
        return item
    }

    private func stateItem(_ title: String,
                           on: Bool,
                           action: Selector,
                           enabled: Bool = true) -> NSMenuItem {
        let item = menuItem(title, action: action)
        item.state = on ? .on : .off
        item.isEnabled = enabled
        return item
    }

    private var aboutTitle: String {
        let short = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "1.0"
        let build = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "1"
        return "\(L10n.t("关于")) \(short) (\(build))"
    }

    // MARK: - Actions

    /// Kept off the name `openSettings`: AppKit recognises that selector and
    /// adds a gear symbol to the menu item automatically.
    @objc private func openPreferencesAction() {
        NSApp.setActivationPolicy(.regular)
        if let open = AppWindowBridge.shared.openSettings {
            open()
        } else {
            NSApp.sendAction(Selector(("showSettingsWindow:")), to: nil, from: nil)
        }
        NSApp.activate(ignoringOtherApps: true)
    }

    @objc private func openAbout() {
        NSApp.setActivationPolicy(.regular)
        AppWindowBridge.shared.openAbout?()
        NSApp.activate(ignoringOtherApps: true)
    }

    @objc private func authenticateKeychain() {
        Task { await model.authenticateKeychain() }
    }

    @objc private func toggleUnlocked() {
        Task {
            if model.locked { await model.unlock() } else { await model.lock() }
        }
    }

    @objc private func retryAgent() {
        model.retryAgent()
    }

    @objc private func toggleEnabled() {
        model.setAgentEnabled(!model.settings.agentEnabled)
    }

    @objc private func toggleLaunchAtLogin() {
        model.setLaunchAtLogin(!model.launchAtLogin)
    }

    @objc private func restartApp() {
        // Restart the external agent together with the UI. An in-app agent is
        // recreated by the replacement process, so there is nothing external
        // to restart.
        if model.daemonConnected {
            _ = model.control.send(ControlMessage(kind: .restartAgent))
        } else if model.usingDaemon, DaemonLauncher.isRunning() {
            // The channel is reconnecting; stop the daemon and let the new UI
            // bootstrap it again.
            DaemonLauncher.requestShutdown()
        }
        // Release the in-process socket and single-instance lock so the
        // replacement process can take over before this one exits.
        model.prepareForRestart()
        SingleInstanceGuard.release()

        let configuration = NSWorkspace.OpenConfiguration()
        configuration.createsNewApplicationInstance = true
        NSWorkspace.shared.openApplication(
            at: Bundle.main.bundleURL,
            configuration: configuration
        ) { _, error in
            Task { @MainActor in
                if error == nil {
                    NSApp.terminate(nil)
                } else {
                    _ = SingleInstanceGuard.claim()
                    self.model.restoreAfterFailedRestart()
                }
            }
        }
    }

    @objc private func quitApp() {
        model.quitApplication()
    }

    @objc private func quitEverything() {
        model.quitEverything()
    }
}
