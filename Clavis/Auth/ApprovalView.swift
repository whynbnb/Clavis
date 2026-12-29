import SwiftUI

struct ApprovalView: View {
    @ObservedObject var model: ApprovalPanelModel
    @Environment(\.locale) private var locale

    private var request: SignRequest { model.request }

    var body: some View {
        let _ = locale
        VStack(alignment: .leading, spacing: 0) {
            header
            Divider()
            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    requestCard
                    if request.requiresPIN {
                        pinCard
                    }
                    if let error = model.errorMessage {
                        errorBanner(error)
                    }
                    if let hint = model.policyHint {
                        policyHint(hint)
                    }
                    warning
                }
                .padding(20)
            }
            Divider()
            footer
        }
        .frame(width: 500, height: 460)
        .background(.regularMaterial)
    }

    private var header: some View {
        HStack(spacing: 14) {
            ZStack {
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .fill(Color.accentColor.opacity(0.16))
                    .frame(width: 46, height: 46)
                Image(systemName: request.requiresPIN ? "key.viewfinder" : "signature")
                    .font(.system(size: 22, weight: .semibold))
                    .foregroundStyle(Color.accentColor)
            }
            VStack(alignment: .leading, spacing: 2) {
                Text(request.requiresPIN ? L10n.t("硬件密钥签名请求") : L10n.t("SSH 签名请求"))
                    .font(.title3.weight(.semibold))
                Text(request.client.processIdentityLabel)
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
            Spacer()
            TimelineView(.periodic(from: .now, by: 1)) { context in
                let remaining = max(0, Int(model.deadline.timeIntervalSince(context.date).rounded(.up)))
                Label("\(remaining)s", systemImage: "timer")
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(remaining <= 10 ? .orange : .secondary)
                    .padding(.horizontal, 9)
                    .padding(.vertical, 5)
                    .background(.quaternary.opacity(0.6), in: Capsule())
            }
        }
        .padding(20)
    }

    private var requestCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            row(L10n.t("密钥"), value: request.record.name, secondary: request.record.secondaryLabel)
            row(L10n.t("算法"), value: request.record.algorithm.displayName, secondary: request.record.fingerprint)
            row(
                L10n.t("客户端"),
                value: request.client.displayName,
                secondary: "PID \(request.client.pid)"
            )
            row(
                L10n.t("可执行文件"),
                value: request.client.executablePath,
                secondary: nil,
                lineLimit: 3
            )
            row(
                L10n.t("进程来源"),
                value: request.client.originChainLabel,
                secondary: nil,
                lineLimit: 3
            )
            row(
                L10n.t("代码签名"),
                value: request.client.signingDetail ?? L10n.t("无签名信息"),
                secondary: nil
            )
            row(
                L10n.t("待签名数据"),
                value: L10n.bytes(request.dataSize),
                secondary: "SHA-256 \(request.shortHash)"
            )
        }
        .padding(16)
        .background(.background.opacity(0.55), in: RoundedRectangle(cornerRadius: 14, style: .continuous))
    }

    private func row(
        _ title: String,
        value: String,
        secondary: String?,
        lineLimit: Int = 2
    ) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(title)
                .font(.caption.weight(.medium))
                .foregroundStyle(.secondary)
            Text(value)
                .font(.body.weight(.medium))
                .textSelection(.enabled)
                .lineLimit(lineLimit)
                .truncationMode(.middle)
            if let secondary, !secondary.isEmpty {
                Text(secondary)
                    .font(.caption.monospaced())
                    .foregroundStyle(.tertiary)
                    .textSelection(.enabled)
                    .lineLimit(1)
                    .truncationMode(.middle)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private var pinCard: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("YubiKey PIN")
                .font(.subheadline.weight(.semibold))
            SecureField("输入 PIV PIN", text: $model.pin)
                .textFieldStyle(.roundedBorder)
                .onSubmit { model.submit(remember: false) }
            Label("签名时请在 YubiKey 上触碰确认（取决于卡片触摸策略）。PIN 不会保存。", systemImage: "hand.tap")
                .font(.caption)
                .foregroundStyle(.secondary)
        }
        .padding(16)
        .background(.background.opacity(0.55), in: RoundedRectangle(cornerRadius: 14, style: .continuous))
    }

    private func policyHint(_ text: String) -> some View {
        HStack(alignment: .top, spacing: 8) {
            Image(systemName: "info.circle")
                .foregroundStyle(.secondary)
            Text(text)
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    private var warning: some View {
        HStack(alignment: .top, spacing: 8) {
            Image(systemName: "exclamationmark.shield")
                .foregroundStyle(.orange)
            Text(L10n.t("允许意味着 %@ 可以使用此密钥完成一次身份认证。请确认该客户端是你正在使用的程序。",
                        request.client.processIdentityLabel))
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    private func errorBanner(_ message: String) -> some View {
        HStack(alignment: .top, spacing: 8) {
            Image(systemName: "xmark.octagon.fill").foregroundStyle(.red)
            Text(message)
                .font(.caption)
                .foregroundStyle(.red)
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(12)
        .background(.red.opacity(0.08), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
    }

    private var footer: some View {
        HStack(spacing: 10) {
            Button("拒绝") { model.deny() }
                .keyboardShortcut(.cancelAction)
                .disabled(model.isAuthenticating)

            Spacer()

            if model.showsTimedButton {
                Button(L10n.t("允许 %@", model.durationLabel)) {
                    model.submit(remember: true)
                }
                .disabled(model.isAuthenticating)
            }

            if model.showsOnceButton {
                Button("仅允许一次") {
                    model.submit(remember: false)
                }
                .disabled(model.isAuthenticating)
            }

            Button {
                model.submit(remember: model.primaryRemembers)
            } label: {
                if model.isAuthenticating {
                    ProgressView().controlSize(.small)
                } else {
                    Text(model.primaryTitle)
                }
            }
            .buttonStyle(.borderedProminent)
            .disabled(model.isAuthenticating)
        }
        .padding(20)
    }
}
