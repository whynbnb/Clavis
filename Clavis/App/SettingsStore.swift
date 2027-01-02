import Foundation
import Observation

enum NotificationMode: String, Codable, CaseIterable, Sendable {
    case panelAndNotification
    case panelOnly
    case notificationOnly
    case menuBar

    var displayName: String {
        switch self {
        case .panelAndNotification: L10n.t("窗口 + 通知")
        case .panelOnly: L10n.t("仅窗口")
        case .notificationOnly: L10n.t("仅通知")
        case .menuBar: L10n.t("菜单栏")
        }
    }

    var detail: String {
        switch self {
        case .panelAndNotification:
            return L10n.t("签名前同时显示确认窗口和询问通知；任一路径都可以批准，但都要完成本机认证。")
        case .panelOnly:
            return L10n.t("签名前只显示确认窗口，不发送询问通知。")
        case .notificationOnly:
            return L10n.t("签名前只发送带操作按钮的询问通知；通知不可用时会回退到确认窗口。")
        case .menuBar:
            return L10n.t("签名前在菜单栏图标中确认；会显示菜单栏图标并发送询问提示通知，不在窗口或通知上批准。")
        }
    }

    var includesNotification: Bool {
        self == .panelAndNotification || self == .notificationOnly
    }

    var includesPanel: Bool {
        self == .panelAndNotification || self == .panelOnly
    }

    var includesMenuBar: Bool {
        self == .menuBar
    }
}

/// How the menu bar icon behaves. Modes 2 and 3 only show the icon while the
/// app has something to say, then hide it (and optionally quit the UI process).
/// The background agent is a separate process and is not affected.
enum MenuBarMode: String, Codable, CaseIterable, Sendable, Identifiable {
    case always
    case onDemand
    case quitAfterUse

    var id: String { rawValue }

    var displayName: String {
        switch self {
        case .always: L10n.t("常驻菜单栏")
        case .onDemand: L10n.t("隐藏，使用时才显示")
        case .quitAfterUse: L10n.t("用完自动退出")
        }
    }

    var detail: String {
        switch self {
        case .always:
            return L10n.t("菜单栏图标始终可见。")
        case .onDemand:
            return L10n.t("有签名请求或操作时显示菜单栏图标，一段时间后自动隐藏。")
        case .quitAfterUse:
            return L10n.t("有签名请求或操作时显示菜单栏图标，一段时间后关闭界面；后台 Agent 继续运行。")
        }
    }

    var autoHides: Bool { self != .always }
}

/// Where the SSH agent process lives. This is an explicit user choice: the
/// in-app agent exists only while Clavis runs, while the background agent is a
/// launchd-managed process that survives quitting the UI.
enum AgentRuntimeMode: String, Codable, CaseIterable, Sendable, Identifiable {
    case inApp
    case background

    var id: String { rawValue }

    var displayName: String {
        switch self {
        case .inApp: L10n.t("软件内运行")
        case .background: L10n.t("软件外运行")
        }
    }

    var detail: String {
        switch self {
        case .inApp:
            return L10n.t("Agent 只在 Clavis 运行时工作。退出 Clavis 会停止签名；此模式不支持「关闭软件后继续运行」，也没有「用完自动退出」。")
        case .background:
            return L10n.t("Agent 由系统后台进程运行。关闭窗口或退出 Clavis 后仍可签名；打开 Clavis 时会主动启动后台 Agent。")
        }
    }
}

struct SettingsSnapshot: Sendable, Equatable, Codable {
    var approvalTimeout: TimeInterval = 60
    var sessionGrantDuration: TimeInterval = 300
    var allowPasswordFallback: Bool = true
    var notificationsEnabled: Bool = true
    var notifyWhenActive: Bool = false
    var soundEnabled: Bool = true
    var lockOnScreenLock: Bool = true
    var lockOnSleep: Bool = true
    var menuBarMode: MenuBarMode = .always
    var menuBarDisplayDuration: TimeInterval = 15
    /// Optional so snapshots from older builds decode; missing means on,
    /// matching the default for new installs.
    var notifyOnSignSuccess: Bool? = nil

    var resolvedNotifyOnSignSuccess: Bool { notifyOnSignSuccess ?? true }
}

@MainActor
@Observable
final class SettingsStore {
    @ObservationIgnored private let defaults: UserDefaults
    /// Called for changes that the background agent or approval center must
    /// see immediately, even when no main window is open.
    @ObservationIgnored var onChange: (() -> Void)?

    var agentEnabled: Bool { didSet { defaults.set(agentEnabled, forKey: Keys.agentEnabled); notifyChange() } }
    var agentRuntimeMode: AgentRuntimeMode {
        didSet {
            defaults.set(agentRuntimeMode.rawValue, forKey: Keys.agentRuntimeMode)
            notifyChange()
        }
    }
    var appLanguage: AppLanguage {
        didSet {
            defaults.set(appLanguage.rawValue, forKey: Keys.appLanguage)
            // Notification action titles are snapshot when the category is
            // registered, so refresh them for the new language.
            NotificationService.shared.registerCategories()
        }
    }
    var appTheme: AppTheme {
        didSet {
            defaults.set(appTheme.rawValue, forKey: Keys.appTheme)
            AppTheme.apply(appTheme)
        }
    }
    var notificationsEnabled: Bool { didSet { defaults.set(notificationsEnabled, forKey: Keys.notificationsEnabled); notifyChange() } }
    var notifyWhenActive: Bool { didSet { defaults.set(notifyWhenActive, forKey: Keys.notifyWhenActive); notifyChange() } }
    var notifyOnSignSuccess: Bool = true { didSet { defaults.set(notifyOnSignSuccess, forKey: Keys.notifyOnSignSuccess); notifyChange() } }
    var soundEnabled: Bool { didSet { defaults.set(soundEnabled, forKey: Keys.soundEnabled); notifyChange() } }
    var approvalTimeout: Double { didSet { defaults.set(approvalTimeout, forKey: Keys.approvalTimeout); notifyChange() } }
    var sessionGrantDuration: Double { didSet { defaults.set(sessionGrantDuration, forKey: Keys.sessionGrantDuration); notifyChange() } }
    var allowPasswordFallback: Bool { didSet { defaults.set(allowPasswordFallback, forKey: Keys.allowPasswordFallback); notifyChange() } }
    var lockOnScreenLock: Bool {
        didSet {
            defaults.set(lockOnScreenLock, forKey: Keys.lockOnScreenLock)
            notifyChange()
        }
    }
    var lockOnSleep: Bool {
        didSet {
            defaults.set(lockOnSleep, forKey: Keys.lockOnSleep)
            notifyChange()
        }
    }
    var menuBarMode: MenuBarMode {
        didSet {
            defaults.set(menuBarMode.rawValue, forKey: Keys.menuBarMode)
            applyMenuBarConfiguration()
            notifyChange()
        }
    }
    var menuBarDisplayDuration: Double {
        didSet {
            let clamped = min(max(menuBarDisplayDuration, 5), 300)
            if clamped != menuBarDisplayDuration {
                // Assigning inside didSet does not re-enter the observer.
                menuBarDisplayDuration = clamped
            }
            defaults.set(menuBarDisplayDuration, forKey: Keys.menuBarDisplayDuration)
            applyMenuBarConfiguration()
            notifyChange()
        }
    }
    var showMenuBarWhenLocked: Bool {
        didSet {
            defaults.set(showMenuBarWhenLocked, forKey: Keys.showMenuBarWhenLocked)
            applyMenuBarConfiguration()
        }
    }

    private func applyMenuBarConfiguration() {
        MenuBarState.shared.configure(
            mode: menuBarMode,
            duration: menuBarDisplayDuration,
            keepsVisibleWhenLocked: showMenuBarWhenLocked
        )
    }

    private enum Keys {
        static let agentEnabled = "clavis.agentEnabled"
        static let agentRuntimeMode = "clavis.agentRuntimeMode"
        static let appLanguage = AppLanguage.defaultsKey
        static let appTheme = AppTheme.defaultsKey
        static let notificationsEnabled = "clavis.notificationsEnabled"
        static let notifyWhenActive = "clavis.notifyWhenActive"
        static let notifyOnSignSuccess = "clavis.notifyOnSignSuccess"
        static let soundEnabled = "clavis.soundEnabled"
        static let approvalTimeout = "clavis.approvalTimeout"
        static let sessionGrantDuration = "clavis.sessionGrantDuration"
        static let allowPasswordFallback = "clavis.allowPasswordFallback"
        static let lockOnScreenLock = "clavis.lockOnScreenLock"
        static let lockOnSleep = "clavis.lockOnSleep"
        static let menuBarMode = "clavis.menuBarMode"
        static let menuBarDisplayDuration = "clavis.menuBarDisplayDuration"
        static let showMenuBarWhenLocked = "clavis.showMenuBarWhenLocked"
    }

    init(defaults: UserDefaults = .standard) {
        self.defaults = defaults
        agentEnabled = defaults.object(forKey: Keys.agentEnabled) as? Bool ?? true
        let runtimeMode = AgentRuntimeMode(
            rawValue: defaults.string(forKey: Keys.agentRuntimeMode) ?? ""
        ) ?? .background
        agentRuntimeMode = runtimeMode
        appLanguage = AppLanguage(rawValue: defaults.string(forKey: Keys.appLanguage) ?? "") ?? .system
        appTheme = AppTheme(rawValue: defaults.string(forKey: Keys.appTheme) ?? "") ?? .system
        notificationsEnabled = defaults.object(forKey: Keys.notificationsEnabled) as? Bool ?? true
        notifyWhenActive = defaults.object(forKey: Keys.notifyWhenActive) as? Bool ?? false
        notifyOnSignSuccess = defaults.object(forKey: Keys.notifyOnSignSuccess) as? Bool ?? true
        soundEnabled = defaults.object(forKey: Keys.soundEnabled) as? Bool ?? true
        approvalTimeout = defaults.object(forKey: Keys.approvalTimeout) as? Double ?? 60
        sessionGrantDuration = defaults.object(forKey: Keys.sessionGrantDuration) as? Double ?? 300
        allowPasswordFallback = defaults.object(forKey: Keys.allowPasswordFallback) as? Bool ?? true
        lockOnScreenLock = defaults.object(forKey: Keys.lockOnScreenLock) as? Bool ?? true
        lockOnSleep = defaults.object(forKey: Keys.lockOnSleep) as? Bool ?? true
        let savedMenuBarMode = MenuBarMode(rawValue: defaults.string(forKey: Keys.menuBarMode) ?? "") ?? .always
        menuBarMode = (runtimeMode == .inApp && savedMenuBarMode == .quitAfterUse)
            ? .onDemand
            : savedMenuBarMode
        menuBarDisplayDuration = min(
            max(defaults.object(forKey: Keys.menuBarDisplayDuration) as? Double ?? 15, 5),
            300
        )
        showMenuBarWhenLocked = defaults.object(forKey: Keys.showMenuBarWhenLocked) as? Bool ?? true
    }

    private func notifyChange() {
        onChange?()
    }

    var effectiveLanguage: AppLanguage {
        AppLanguage.debugOverride ?? appLanguage
    }

    var snapshot: SettingsSnapshot {
        SettingsSnapshot(
            approvalTimeout: approvalTimeout,
            sessionGrantDuration: sessionGrantDuration,
            allowPasswordFallback: allowPasswordFallback,
            notificationsEnabled: notificationsEnabled,
            notifyWhenActive: notifyWhenActive,
            soundEnabled: soundEnabled,
            lockOnScreenLock: lockOnScreenLock,
            lockOnSleep: lockOnSleep,
            menuBarMode: menuBarMode,
            menuBarDisplayDuration: menuBarDisplayDuration,
            notifyOnSignSuccess: notifyOnSignSuccess
        )
    }
}
