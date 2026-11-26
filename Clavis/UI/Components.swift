import SwiftUI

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
    let kind: KeyKind

    var body: some View {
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
        case .softwareEd25519: "key.horizontal"
        case .softwareP256: "key.horizontal"
        case .yubikeyPIV: "creditcard"
        }
    }

    private var color: Color {
        switch kind {
        case .secureEnclaveP256: .teal
        case .softwareEd25519, .softwareP256: .blue
        case .yubikeyPIV: .purple
        }
    }
}

struct CopyButton: View {
    @Environment(AppModel.self) private var model
    let text: String
    var label: String = "复制"

    var body: some View {
        Button {
            model.copyToPasteboard(text)
        } label: {
            Label(label, systemImage: "doc.on.doc")
        }
        .buttonStyle(.borderless)
        .font(.caption)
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
    var shortRelative: String {
        let formatter = RelativeDateTimeFormatter()
        formatter.locale = Locale(identifier: "zh_CN")
        formatter.unitsStyle = .short
        return formatter.localizedString(for: self, relativeTo: Date())
    }
}
