import XCTest
@testable import Clavis

final class LocalizationTests: XCTestCase {
    func testLanguageResolution() {
        XCTAssertEqual(AppLanguage.chinese.resolved, .chinese)
        XCTAssertEqual(AppLanguage.english.resolved, .english)
        XCTAssertTrue(AppLanguage.english.locale.identifier.hasPrefix("en"))
        XCTAssertTrue(AppLanguage.chinese.locale.identifier.hasPrefix("zh"))
    }

    func testThemeAppearances() {
        XCTAssertNil(AppTheme.system.appearance)
        XCTAssertEqual(AppTheme.light.appearance?.name, .aqua)
        XCTAssertEqual(AppTheme.dark.appearance?.name, .darkAqua)
    }

    func testEnglishStringsAreBundled() throws {
        guard let path = Bundle.main.path(forResource: "en", ofType: "lproj"),
              let bundle = Bundle(path: path) else {
            throw XCTSkip("English localization is not present in the test host")
        }
        XCTAssertEqual(bundle.localizedString(forKey: "概览", value: nil, table: nil), "Overview")
        XCTAssertEqual(bundle.localizedString(forKey: "设置", value: nil, table: nil), "Settings")
        XCTAssertEqual(bundle.localizedString(forKey: "本次运行已允许", value: nil, table: nil), "Already allowed for this run")
    }

    func testFormatStringPlaceholdersArePreserved() throws {
        guard let path = Bundle.main.path(forResource: "en", ofType: "lproj"),
              let bundle = Bundle(path: path) else {
            throw XCTSkip("English localization is not present in the test host")
        }
        XCTAssertEqual(bundle.localizedString(forKey: "%@ 个密钥", value: nil, table: nil), "%@ keys")
        XCTAssertEqual(bundle.localizedString(forKey: "允许并在 %@ 秒内复用", value: nil, table: nil), "Allowed and reused for %@ seconds")
    }
}
