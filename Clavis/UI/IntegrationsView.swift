import SwiftUI

struct IntegrationsView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.locale) private var locale

    var body: some View {
        let _ = locale
        ScrollViewReader { proxy in
            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    header
                        .id(Self.topAnchor)
                    terminalCard
                        .id(IntegrationSection.terminal)
                    guiCard
                        .id(IntegrationSection.guiApps)
                    sshConfigCard
                        .id(IntegrationSection.sshConfig)
                    appsCard
                        .id(IntegrationSection.apps)
                    verifyCard
                        .id(IntegrationSection.verify)
                }
                .padding(22)
                .frame(maxWidth: 920, alignment: .leading)
            }
            .background(Color(nsColor: .windowBackgroundColor))
            .onAppear {
                DispatchQueue.main.async {
                    proxy.scrollTo(scrollTarget(for: model.integrationSection), anchor: .top)
                }
            }
            .onChange(of: model.integrationSection) { _, section in
                withAnimation(.easeInOut(duration: 0.2)) {
                    proxy.scrollTo(scrollTarget(for: section), anchor: .top)
                }
            }
        }
        .background(WindowTitleSetter(title: L10n.t("第三方集成")))
        .frame(minWidth: 700, minHeight: 620)
    }

    private static let topAnchor = "integrations.top"

    /// The generic "Third-Party Integrations" entry should show the intro and
    /// socket path, not skip straight to the terminal card.
    private func scrollTarget(for section: IntegrationSection) -> AnyHashable {
        section == .terminal ? Self.topAnchor : section
    }

    private var header: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(L10n.t("第三方集成"))
                .font(.system(size: 26, weight: .bold, design: .rounded))
            Text(L10n.t("把 Clavis 接入终端、GUI 应用和 ~/.ssh/config。"))
                .font(.subheadline)
                .foregroundStyle(.secondary)

            HStack(alignment: .center, spacing: 8) {
                Image(systemName: "point.3.connected.trianglepath.dotted")
                    .foregroundStyle(.secondary)
                Text(model.socketPath)
                    .font(.system(.caption, design: .monospaced))
                    .foregroundStyle(.secondary)
                    .textSelection(.enabled)
                    .lineLimit(2)
                    .truncationMode(.middle)
                Spacer(minLength: 8)
                CopyButton(text: model.socketPath, label: "复制 Socket 路径")
            }
            .padding(10)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(.quaternary.opacity(0.25), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
        }
    }

    private var terminalCard: some View {
        let snippet = model.sshExportLine
        return Card {
            VStack(alignment: .leading, spacing: 12) {
                HStack {
                    Label(L10n.t("终端（zsh / bash）"), systemImage: "terminal")
                        .font(.headline)
                    Spacer()
                    CopyButton(text: snippet, label: "复制 export")
                }
                Text(L10n.t("把下面一行加入 ~/.zshrc 或 ~/.bashrc，然后新开终端。Clavis 的 socket 位于 App Sandbox 容器内，权限为 0600。"))
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                snippetBlock(snippet)
            }
        }
    }

    private var guiCard: some View {
        let snippet = IntegrationSnippets.launchctl(socketPath: model.socketPath)
        return Card {
            VStack(alignment: .leading, spacing: 12) {
                HStack {
                    Label(L10n.t("GUI 应用"), systemImage: "macwindow")
                        .font(.headline)
                    Spacer()
                    CopyButton(text: snippet, label: "复制命令")
                }
                Text(L10n.t("VS Code、Fork、Tower 等应用不会读取 shell 配置，需要把环境变量写入 launchd 会话。"))
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                snippetBlock(snippet)
                Label(
                    L10n.t("运行后请完全退出并重新打开目标应用。重启 Mac 后需要重新执行，或使用 LaunchAgent 持久化。"),
                    systemImage: "info.circle"
                )
                .font(.caption2)
                .foregroundStyle(.tertiary)
            }
        }
    }

    private var sshConfigCard: some View {
        let snippet = IntegrationSnippets.sshConfig(socketPath: model.socketPath)
        return Card {
            VStack(alignment: .leading, spacing: 12) {
                HStack {
                    Label(L10n.t("SSH 配置（~/.ssh/config）"), systemImage: "network")
                        .font(.headline)
                    Spacer()
                    CopyButton(text: snippet, label: "复制 SSH 配置")
                }
                Text(L10n.t("IdentityAgent 优先于 SSH_AUTH_SOCK。如果已有指向 Secretive、1Password 等 agent 的配置，请替换原来的 IdentityAgent，或按 Host 分别设置。"))
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                snippetBlock(snippet)
                Text(L10n.t("只想对某个站点生效？把 Host * 换成 Host github.com。路径包含空格，引号不能省略；修改后对新开的 ssh 会话生效。"))
                    .font(.caption2)
                    .foregroundStyle(.tertiary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    private var appsCard: some View {
        Card {
            VStack(alignment: .leading, spacing: 12) {
                Label(L10n.t("常见应用"), systemImage: "square.grid.2x2")
                    .font(.headline)
                appRow("VS Code", "重启后生效；Remote-SSH 会读取 ~/.ssh/config。", icon: "chevron.left.forwardslash.chevron.right")
                Divider()
                appRow("JetBrains IDEs", "使用 SSH 配置或 launchctl 环境变量。", icon: "hammer")
                Divider()
                appRow("Fork / Tower / SourceTree", "运行 launchctl 命令后完全重启应用。", icon: "arrow.triangle.branch")
                Divider()
                appRow("1Password / Secretive", "在 ~/.ssh/config 中移除它们的 IdentityAgent，让 Clavis 接管。", icon: "key.horizontal")
            }
        }
    }

    private var verifyCard: some View {
        Card {
            VStack(alignment: .leading, spacing: 12) {
                Label(L10n.t("验证"), systemImage: "checkmark.seal")
                    .font(.headline)
                verifyRow("查看 Clavis 当前提供的密钥：", snippet: IntegrationSnippets.listKeys)
                Divider()
                verifyRow("测试 GitHub SSH：", snippet: IntegrationSnippets.testGitHub)
                Text(L10n.t("GitHub 需要先在账户中添加对应的公钥。"))
                    .font(.caption2)
                    .foregroundStyle(.tertiary)
            }
        }
    }

    private func appRow(_ title: String, _ detail: String, icon: String) -> some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: icon)
                .frame(width: 20)
                .foregroundStyle(Color.accentColor)
            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                    .font(.subheadline.weight(.medium))
                Text(L10n.t(detail))
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 0)
        }
    }

    private func verifyRow(_ title: String, snippet: String) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text(L10n.t(title))
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Spacer()
                CopyButton(text: snippet, label: "复制")
            }
            snippetBlock(snippet)
        }
    }

    private func snippetBlock(_ text: String) -> some View {
        Text(text)
            .font(.system(.caption, design: .monospaced))
            .textSelection(.enabled)
            .padding(12)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(.quaternary.opacity(0.35), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
            .fixedSize(horizontal: false, vertical: true)
    }
}
