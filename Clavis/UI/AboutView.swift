import AppKit
import SwiftUI

/// The About window opened from the app menu. It carries the description,
/// version, repository, and MIT license information that the standard About
/// panel cannot present cleanly.
struct AboutView: View {
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.locale) private var locale

    private let repositoryURL = URL(string: "https://github.com/whynbnb/Clavis")!
    private let licenseURL = URL(string: "https://github.com/whynbnb/Clavis/blob/main/LICENSE")!

    private var shortVersion: String {
        Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "1.0"
    }

    private var buildVersion: String {
        Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "1"
    }

    private var versionText: String {
        L10n.t("版本 %@ (%@)", shortVersion, buildVersion)
    }

    private var isDark: Bool { colorScheme == .dark }

    private var accent: Color {
        isDark
            ? Color(red: 0.42, green: 0.91, blue: 0.82)
            : Color(red: 0.03, green: 0.55, blue: 0.50)
    }

    private var headerTop: Color {
        isDark
            ? Color(red: 0.045, green: 0.16, blue: 0.17)
            : Color(red: 0.94, green: 0.995, blue: 0.98)
    }

    private var headerBottom: Color {
        isDark
            ? Color(red: 0.025, green: 0.24, blue: 0.24)
            : Color(red: 0.81, green: 0.95, blue: 0.91)
    }

    private var primaryText: Color {
        isDark ? .white : Color(red: 0.05, green: 0.22, blue: 0.21)
    }

    private var secondaryText: Color {
        isDark ? .white.opacity(0.68) : Color(red: 0.20, green: 0.38, blue: 0.35)
    }

    private var appIcon: NSImage {
        NSApplication.shared.applicationIconImage
            ?? NSImage(named: NSImage.applicationIconName)
            ?? NSImage()
    }

    var body: some View {
        let _ = locale
        VStack(spacing: 0) {
            header

            VStack(alignment: .leading, spacing: 18) {
                Text(L10n.t("Clavis 把 SSH 私钥保存在 Secure Enclave、Keychain 或 YubiKey PIV 中，并在每次签名前请求本地确认。没有网络请求、没有遥测、没有云同步。"))
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .lineSpacing(2)
                    .fixedSize(horizontal: false, vertical: true)
                    .frame(maxWidth: .infinity)

                HStack(spacing: 8) {
                    featureChip("本地优先", icon: "lock.shield")
                    featureChip("本地确认", icon: "checkmark.seal")
                    featureChip("MIT 开源", icon: "chevron.left.forwardslash.chevron.right")
                }
                .frame(maxWidth: .infinity)

                Divider()

                VStack(spacing: 12) {
                    infoRow("仓库") {
                        externalLink("github.com/whynbnb/Clavis", destination: repositoryURL)
                    }
                    infoRow("许可证") {
                        externalLink("MIT License", destination: licenseURL)
                    }
                }

                Text("© 2026 Clavis · MIT License")
                    .font(.caption2)
                    .foregroundStyle(.tertiary)
                    .frame(maxWidth: .infinity, alignment: .center)
                    .padding(.top, 2)
            }
            .padding(26)
        }
        .frame(width: 420)
        .background(.background)
    }

    private var header: some View {
        ZStack {
            LinearGradient(colors: [headerTop, headerBottom],
                           startPoint: .topLeading,
                           endPoint: .bottomTrailing)

            Circle()
                .fill(Color.white.opacity(isDark ? 0.06 : 0.42))
                .frame(width: 220, height: 220)
                .blur(radius: 38)
                .offset(x: -130, y: -82)

            Circle()
                .fill(accent.opacity(isDark ? 0.14 : 0.10))
                .frame(width: 180, height: 180)
                .blur(radius: 34)
                .offset(x: 145, y: 92)

            VStack(spacing: 9) {
                Image(nsImage: appIcon)
                    .resizable()
                    .interpolation(.high)
                    .frame(width: 108, height: 108)
                    .shadow(color: .black.opacity(isDark ? 0.34 : 0.16),
                            radius: 14, y: 7)

                Text("Clavis")
                    .font(.system(size: 30, weight: .bold))
                    .foregroundStyle(primaryText)

                Text(L10n.t("本地优先的 macOS SSH Agent"))
                    .font(.subheadline.weight(.medium))
                    .foregroundStyle(secondaryText)

                Text(versionText)
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(secondaryText)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 4)
                    .background(Color.white.opacity(isDark ? 0.10 : 0.55), in: Capsule())
            }
            .padding(.top, 24)
            .padding(.bottom, 22)
        }
    }

    private func featureChip(_ title: String, icon: String) -> some View {
        Label(L10n.t(title), systemImage: icon)
            .font(.caption2.weight(.medium))
            .foregroundStyle(accent)
            .padding(.horizontal, 9)
            .padding(.vertical, 5)
            .background(accent.opacity(isDark ? 0.14 : 0.10), in: Capsule())
    }

    private func externalLink(_ title: String, destination: URL) -> some View {
        Link(destination: destination) {
            HStack(spacing: 4) {
                Text(title)
                Image(systemName: "arrow.up.right")
                    .font(.caption2.weight(.semibold))
            }
            .foregroundStyle(accent)
        }
        .buttonStyle(.plain)
    }

    private func infoRow<Content: View>(_ title: String,
                                        @ViewBuilder content: () -> Content) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            Text(L10n.t(title))
                .font(.caption)
                .foregroundStyle(.secondary)
                .frame(width: 58, alignment: .leading)

            content()
                .font(.callout)
                .tint(accent)

            Spacer(minLength: 0)
        }
    }
}

/// Replaces the standard About item so the richer About window opens instead.
struct AboutCommands: Commands {
    @Environment(\.openWindow) private var openWindow

    var body: some Commands {
        CommandGroup(replacing: .appInfo) {
            Button(L10n.t("关于 Clavis")) {
                openWindow(id: "about")
            }
        }
    }
}
