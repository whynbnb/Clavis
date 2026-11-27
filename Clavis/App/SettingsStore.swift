import Foundation
import Observation

enum NotificationMode: String, Codable, CaseIterable, Sendable {
    case panelAndNotification
    case panelOnly
    case notificationOnly

    var displayName: String {
        switch self {
        case .panelAndNotification: L10n.t("窗口 + 通知")
        case .panelOnly: L10n.t("仅窗口")
        case .notificationOnly: L10n.t("仅通知")
        }
    }

    var includesNotification: Bool {
        self != .panelOnly
    }

    var includesPanel: Bool {
        self != .notificationOnly
    }
}

struct SettingsSnapshot: Sendable, Equatable {
    var approvalTimeout: TimeInterval = 60
    var sessionGrantDuration: TimeInterval = 300
    var allowPasswordFallback: Bool = true
    var notificationsEnabled: Bool = true
    var notifyWhenActive: Bool = false
    var soundEnabled: Bool = true
    var notificationMode: NotificationMode = .panelAndNotification
}

@MainActor
@Observable
final class SettingsStore {
    @ObservationIgnored private let defaults: UserDefaults

    var agentEnabled: Bool { didSet { defaults.set(agentEnabled, forKey: Keys.agentEnabled) } }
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
    var notificationsEnabled: Bool { didSet { defaults.set(notificationsEnabled, forKey: Keys.notificationsEnabled) } }
    var notificationMode: NotificationMode { didSet { defaults.set(notificationMode.rawValue, forKey: Keys.notificationMode) } }
    var notifyWhenActive: Bool { didSet { defaults.set(notifyWhenActive, forKey: Keys.notifyWhenActive) } }
    var soundEnabled: Bool { didSet { defaults.set(soundEnabled, forKey: Keys.soundEnabled) } }
    var approvalTimeout: Double { didSet { defaults.set(approvalTimeout, forKey: Keys.approvalTimeout) } }
    var sessionGrantDuration: Double { didSet { defaults.set(sessionGrantDuration, forKey: Keys.sessionGrantDuration) } }
    var allowPasswordFallback: Bool { didSet { defaults.set(allowPasswordFallback, forKey: Keys.allowPasswordFallback) } }
    var lockOnScreenLock: Bool { didSet { defaults.set(lockOnScreenLock, forKey: Keys.lockOnScreenLock) } }
    var lockOnSleep: Bool { didSet { defaults.set(lockOnSleep, forKey: Keys.lockOnSleep) } }

    private enum Keys {
        static let agentEnabled = "clavis.agentEnabled"
        static let appLanguage = AppLanguage.defaultsKey
        static let appTheme = AppTheme.defaultsKey
        static let notificationsEnabled = "clavis.notificationsEnabled"
        static let notificationMode = "clavis.notificationMode"
        static let notifyWhenActive = "clavis.notifyWhenActive"
        static let soundEnabled = "clavis.soundEnabled"
        static let approvalTimeout = "clavis.approvalTimeout"
        static let sessionGrantDuration = "clavis.sessionGrantDuration"
        static let allowPasswordFallback = "clavis.allowPasswordFallback"
        static let lockOnScreenLock = "clavis.lockOnScreenLock"
        static let lockOnSleep = "clavis.lockOnSleep"
    }

    init(defaults: UserDefaults = .standard) {
        self.defaults = defaults
        agentEnabled = defaults.object(forKey: Keys.agentEnabled) as? Bool ?? true
        appLanguage = AppLanguage(rawValue: defaults.string(forKey: Keys.appLanguage) ?? "") ?? .system
        appTheme = AppTheme(rawValue: defaults.string(forKey: Keys.appTheme) ?? "") ?? .system
        notificationsEnabled = defaults.object(forKey: Keys.notificationsEnabled) as? Bool ?? true
        notificationMode = NotificationMode(rawValue: defaults.string(forKey: Keys.notificationMode) ?? "")
            ?? .panelAndNotification
        notifyWhenActive = defaults.object(forKey: Keys.notifyWhenActive) as? Bool ?? false
        soundEnabled = defaults.object(forKey: Keys.soundEnabled) as? Bool ?? true
        approvalTimeout = defaults.object(forKey: Keys.approvalTimeout) as? Double ?? 60
        sessionGrantDuration = defaults.object(forKey: Keys.sessionGrantDuration) as? Double ?? 300
        allowPasswordFallback = defaults.object(forKey: Keys.allowPasswordFallback) as? Bool ?? true
        lockOnScreenLock = defaults.object(forKey: Keys.lockOnScreenLock) as? Bool ?? true
        lockOnSleep = defaults.object(forKey: Keys.lockOnSleep) as? Bool ?? true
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
            notificationMode: notificationMode
        )
    }
}
