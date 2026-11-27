import AppKit
import Foundation

/// Languages the app can display. `.system` follows the first preferred
/// language reported by macOS.
enum AppLanguage: String, CaseIterable, Codable, Sendable, Identifiable {
    case system
    case chinese
    case english

    var id: String { rawValue }

    /// Loaded from the settings store's UserDefaults key so non-View code can
    /// resolve strings without threading a dependency through every service.
    static let defaultsKey = "clavis.appLanguage"

    /// Debug-only override used for screenshots and language QA.
    static var debugOverride: AppLanguage? {
        #if DEBUG
        guard let raw = ProcessInfo.processInfo.environment["CLAVIS_DEV_LANGUAGE"],
              let language = AppLanguage(rawValue: raw) else { return nil }
        return language
        #else
        return nil
        #endif
    }

    var resolved: ResolvedLanguage {
        switch self {
        case .chinese: return .chinese
        case .english: return .english
        case .system:
            let preferred = Locale.preferredLanguages.first?.lowercased() ?? "en"
            return preferred.hasPrefix("zh") ? .chinese : .english
        }
    }

    var locale: Locale {
        Locale(identifier: resolved == .chinese ? "zh_CN" : "en_US")
    }

    var displayName: String {
        switch self {
        case .system: return L10n.t("跟随系统")
        case .chinese: return "简体中文"
        case .english: return "English"
        }
    }
}

enum ResolvedLanguage: String, Sendable {
    case chinese
    case english

    var bundleCode: String {
        switch self {
        case .chinese: "zh-Hans"
        case .english: "en"
        }
    }
}

/// String lookup that follows the in-app language instead of the system
/// language. SwiftUI views additionally receive the matching locale through
/// the environment, so literal `Text("…")` keys localize automatically.
enum L10n {
    static var language: AppLanguage {
        AppLanguage.debugOverride
            ?? AppLanguage(rawValue: UserDefaults.standard.string(forKey: AppLanguage.defaultsKey) ?? "")
            ?? .system
    }

    static var resolved: ResolvedLanguage { language.resolved }

    static var locale: Locale { language.locale }

    /// Returns the localized value for a Chinese source key. Missing keys fall
    /// back to the source string, so untranslated text is still readable.
    static func t(_ key: String) -> String {
        guard resolved == .english else { return key }
        return englishBundle.localizedString(forKey: key, value: key, table: nil)
    }

    /// Localizes a format string and substitutes `%@` placeholders.
    static func t(_ key: String, _ arguments: String...) -> String {
        let template = t(key)
        guard !arguments.isEmpty else { return template }
        return String(format: template, arguments: arguments)
    }

    /// Counted nouns with English plural forms.
    static func keys(_ count: Int) -> String {
        guard resolved == .english else { return "\(count) 个密钥" }
        return count == 1 ? "1 key" : "\(count) keys"
    }

    static func pending(_ count: Int) -> String {
        guard resolved == .english else { return "\(count) 待确认" }
        return count == 1 ? "1 pending" : "\(count) pending"
    }

    static func requests(_ count: Int) -> String {
        guard resolved == .english else { return "有 \(count) 个签名请求等待确认。" }
        return count == 1
            ? "1 signature request waiting for approval."
            : "\(count) signature requests waiting for approval."
    }

    static func seconds(_ count: Int) -> String {
        guard resolved == .english else { return "\(count) 秒" }
        return count == 1 ? "1 second" : "\(count) seconds"
    }

    static func minutes(_ count: Int) -> String {
        guard resolved == .english else { return "\(count) 分钟" }
        return count == 1 ? "1 min" : "\(count) min"
    }

    static func bytes(_ count: Int) -> String {
        guard resolved == .english else { return "\(count) 字节" }
        return count == 1 ? "1 byte" : "\(count) bytes"
    }

    /// Language-aware helpers for dates that are rendered as plain strings.
    static func date(_ date: Date) -> String {
        date.formatted(
            Date.FormatStyle(date: .abbreviated, time: .shortened)
                .locale(locale)
        )
    }

    static func shortRelative(_ date: Date) -> String {
        let formatter = RelativeDateTimeFormatter()
        formatter.locale = locale
        formatter.unitsStyle = .short
        return formatter.localizedString(for: date, relativeTo: Date())
    }

    private static let englishBundle: Bundle = {
        guard let path = Bundle.main.path(forResource: ResolvedLanguage.english.bundleCode, ofType: "lproj"),
              let bundle = Bundle(path: path) else {
            return .main
        }
        return bundle
    }()
}

/// App-wide appearance. Setting `NSApp.appearance` covers the main window,
/// sheets, the menu bar extra, and approval panels.
enum AppTheme: String, CaseIterable, Codable, Sendable, Identifiable {
    case system
    case light
    case dark

    static let defaultsKey = "clavis.appTheme"

    var id: String { rawValue }

    var displayName: String {
        switch self {
        case .system: return L10n.t("跟随系统")
        case .light: return L10n.t("浅色")
        case .dark: return L10n.t("深色")
        }
    }

    var appearance: NSAppearance? {
        switch self {
        case .system: return nil
        case .light: return NSAppearance(named: .aqua)
        case .dark: return NSAppearance(named: .darkAqua)
        }
    }

    @MainActor
    static func apply(_ theme: AppTheme) {
        NSApp?.appearance = theme.appearance
    }
}
