import SwiftUI
import AppKit

struct Card<Content: View>: View {
    var padding: CGFloat = 18
    @ViewBuilder var content: Content

    var body: some View {
        content
            .padding(padding)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(.background.opacity(0.55), in: RoundedRectangle(cornerRadius: 16, style: .continuous))
            .overlay {
                RoundedRectangle(cornerRadius: 16, style: .continuous)
                    .strokeBorder(.separator.opacity(0.5), lineWidth: 1)
            }
    }
}

struct KeyKindBadge: View {
    @Environment(\.locale) private var locale
    let kind: KeyKind

    var body: some View {
        let _ = locale
        Label(kind.displayName, systemImage: icon)
            .font(.caption2.weight(.medium))
            .padding(.horizontal, 8)
            .padding(.vertical, 3)
            .foregroundStyle(color)
            .background(color.opacity(0.12), in: Capsule())
    }

    private var icon: String {
        switch kind {
        case .secureEnclaveP256: "cpu"
        case .softwareEd25519, .softwareP256, .softwareP384, .softwareP521, .softwareRSA:
            "key.horizontal"
        case .softwareMLDSA44Ed25519:
            "atom"
        case .yubikeyPIV: "creditcard"
        }
    }

    private var color: Color {
        switch kind {
        case .secureEnclaveP256: .teal
        case .softwareEd25519, .softwareP256, .softwareP384, .softwareP521, .softwareRSA:
            .blue
        case .softwareMLDSA44Ed25519:
            .indigo
        case .yubikeyPIV: .purple
        }
    }
}

struct CopyButton: View {
    @Environment(AppModel.self) private var model
    @Environment(\.locale) private var locale
    let text: String
    var label: String = "复制"

    var body: some View {
        let _ = locale
        Button {
            model.copyToPasteboard(text)
        } label: {
            Label(L10n.t(label), systemImage: "doc.on.doc")
        }
        .buttonStyle(.borderless)
        .font(.caption)
    }
}

/// Two-state switch whose labels name the off and on positions. Shared by the
/// menu bar panel and the overview hero so both surfaces report the same
/// agent state and behave identically.
struct AgentStateToggle: View {
    let offLabel: String
    let onLabel: String
    @Binding var isOn: Bool
    var controlSize: ControlSize = .small

    var body: some View {
        HStack(spacing: 6) {
            Text(offLabel)
                .font(controlSize == .regular ? .callout : .caption)
                .foregroundStyle(isOn ? .secondary : .primary)
            Toggle("", isOn: $isOn)
                .labelsHidden()
                .toggleStyle(.switch)
                .controlSize(controlSize)
                // Startup changes several agent states in quick succession.
                // Animating every flip makes the switch look like it is
                // twitching; these are status toggles, so snap to the value.
                .animation(nil, value: isOn)
            Text(onLabel)
                .font(controlSize == .regular ? .callout : .caption)
                .foregroundStyle(isOn ? .primary : .secondary)
        }
        .fixedSize()
    }
}

/// Lock/unlock switch backed by the agent's real lock state.
struct AgentLockToggle: View {
    @Environment(AppModel.self) private var model
    var controlSize: ControlSize = .small

    var body: some View {
        AgentStateToggle(
            offLabel: L10n.t("锁定"),
            onLabel: L10n.t("解锁"),
            isOn: Binding(
                get: { !model.locked },
                set: { unlocked in
                    Task {
                        if unlocked { await model.unlock() } else { await model.lock() }
                    }
                }
            ),
            controlSize: controlSize
        )
        .disabled(!model.agentRunning || model.isBusy)
    }
}

/// Stop/enable switch for the SSH agent runtime. It reflects the persisted
/// intent rather than the instantaneous process state: at launch the switch is
/// already in its saved position, so it does not animate from off to on while
/// the agent starts. The status line reports the actual running/stopped state.
struct AgentRunningToggle: View {
    @Environment(AppModel.self) private var model
    var controlSize: ControlSize = .small

    var body: some View {
        AgentStateToggle(
            offLabel: L10n.t("停用"),
            onLabel: L10n.t("启用"),
            isOn: Binding(
                get: { model.settings.agentEnabled },
                set: { model.setAgentEnabled($0) }
            ),
            controlSize: controlSize
        )
    }
}

struct FingerprintText: View {
    let fingerprint: String

    var body: some View {
        Text(fingerprint)
            .font(.system(.caption, design: .monospaced))
            .foregroundStyle(.secondary)
            .textSelection(.enabled)
            .lineLimit(1)
            .truncationMode(.middle)
            .help(fingerprint)
    }
}

struct SecurityCheckRow: View {
    let title: String
    let detail: String
    var ok: Bool = true

    var body: some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: ok ? "checkmark.shield.fill" : "exclamationmark.shield.fill")
                .foregroundStyle(ok ? .green : .orange)
                .frame(width: 18)
            VStack(alignment: .leading, spacing: 2) {
                Text(title).font(.subheadline.weight(.medium))
                Text(detail).font(.caption).foregroundStyle(.secondary)
            }
            Spacer()
        }
    }
}

struct EmptyHint: View {
    let icon: String
    let title: String
    let message: String

    var body: some View {
        VStack(spacing: 10) {
            Image(systemName: icon)
                .font(.system(size: 30))
                .foregroundStyle(.tertiary)
            Text(title).font(.headline)
            Text(message)
                .font(.caption)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .frame(maxWidth: 320)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .padding(40)
    }
}

extension Date {
    var shortRelative: String { L10n.shortRelative(self) }
}

/// Applies a localized title to the hosting NSWindow. SwiftUI `Window` scene
/// titles are resolved once, so this keeps the title in sync with the in-app
/// language.
struct WindowTitleSetter: NSViewRepresentable {
    let title: String

    func makeNSView(context: Context) -> NSView {
        TitleView(title: title)
    }

    func updateNSView(_ nsView: NSView, context: Context) {
        (nsView as? TitleView)?.title = title
    }

    private final class TitleView: NSView {
        var title: String {
            didSet { applyTitle() }
        }

        init(title: String) {
            self.title = title
            super.init(frame: .zero)
        }

        @available(*, unavailable)
        required init?(coder: NSCoder) {
            fatalError("init(coder:) has not been implemented")
        }

        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            applyTitle()
        }

        private func applyTitle() {
            guard let window, window.title != title else { return }
            window.title = title
        }
    }
}

/// Registers the hosting NSWindow with `AppWindowBridge`. AppKit callbacks use
/// it to reveal the actual main window rather than the first normal window,
/// which may be Settings or Integrations.
struct MainWindowReader: NSViewRepresentable {
    func makeNSView(context: Context) -> NSView {
        ReaderView()
    }

    func updateNSView(_ nsView: NSView, context: Context) {
        (nsView as? ReaderView)?.register()
    }

    private final class ReaderView: NSView {
        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            register()
        }

        func register() {
            guard let window else { return }
            AppWindowBridge.shared.mainWindow = window
        }
    }
}
