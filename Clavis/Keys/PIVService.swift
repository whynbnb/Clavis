import Foundation
@preconcurrency import CryptoTokenKit

struct PIVSlotInfo: Identifiable, Sendable, Hashable {
    let slot: String
    let publicKeyBlob: Data
    let label: String

    /// Two different cards can expose the same PIV slot; include the public
    /// key so SwiftUI lists and removal operate on the actual key entry.
    var id: String { "\(slot)-\(fingerprint)" }
    var fingerprint: String { SSHKeyFormat.fingerprint(publicKeyBlob) }
    var algorithm: SSHKeyAlgorithm? { SSHKeyFormat.algorithm(of: publicKeyBlob) }
}

enum PIVError: LocalizedError {
    case noCard
    case selectFailed(String)
    case noKeyInSlot(String)
    case invalidPublicKey
    case pinRequired
    case pinRetriesLeft(Int)
    case pinLocked
    case apduFailed(UInt16)
    case invalidResponse(String)
    case noSignature

    var errorDescription: String? {
        switch self {
        case .noCard: return L10n.t("没有检测到 YubiKey 或兼容的 PIV 智能卡。")
        case let .selectFailed(reason): return L10n.t("无法打开 PIV 应用：%@", reason)
        case let .noKeyInSlot(slot): return L10n.t("PIV 槽位 %@ 没有密钥。", slot)
        case .invalidPublicKey: return L10n.t("PIV 公钥格式无效。")
        case .pinRequired: return L10n.t("YubiKey 需要 PIN。")
        case let .pinRetriesLeft(count): return L10n.t("PIN 错误，剩余 %@ 次。", String(count))
        case .pinLocked: return L10n.t("PIN 已锁定，请使用 YubiKey Manager 解锁。")
        case let .apduFailed(sw): return String(format: L10n.t("智能卡返回错误 0x%04X"), sw)
        case let .invalidResponse(reason): return L10n.t("智能卡响应无效：%@", reason)
        case .noSignature: return L10n.t("智能卡没有返回签名。")
        }
    }
}

/// Minimal PIV implementation over CryptoTokenKit. No private key material ever
/// enters the app: the card performs ECDSA over the supplied SHA-256/384/512
/// digest, depending on the key's curve.
actor PIVService {
    static let shared = PIVService()

    private let pivAID = Data([0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00, 0x01])
    private let slotNames = ["9A", "9C", "9D", "9E"]

    /// Converts the uncompressed EC point returned by GET DATA into an
    /// `ecdsa-sha2-*` public key blob. YubiKey PIV slots can hold P-256,
    /// P-384, or P-521 keys.
    nonisolated static func publicKeyBlob(fromPoint point: Data) throws -> Data {
        guard point.first == 0x04 else { throw PIVError.invalidPublicKey }
        let curve: ECDSACurve
        switch point.count {
        case 65: curve = .p256
        case 97: curve = .p384
        case 133: curve = .p521
        default: throw PIVError.invalidPublicKey
        }
        return SSHKeyFormat.ecdsa(curve: curve, x963: point)
    }

    func scan() async throws -> [PIVSlotInfo] {
        guard let manager = TKSmartCardSlotManager.default else { throw PIVError.noCard }
        var results: [PIVSlotInfo] = []
        for name in manager.slotNames {
            guard let slot = await manager.getSlot(withName: name),
                  let card = slot.makeSmartCard() else { continue }
            do {
                try await card.beginSession()
                defer { card.endSession() }
                _ = try await selectPIV(on: card)
                for pivotSlot in slotNames {
                    guard let blob = try? await publicKeyBlob(on: card, slot: pivotSlot) else { continue }
                    results.append(PIVSlotInfo(slot: pivotSlot, publicKeyBlob: blob, label: label(for: pivotSlot)))
                }
            } catch {
                continue
            }
        }
        return results
    }

    func sign(
        slot: String,
        digest: Data,
        pin: Data,
        expectedPublicKeyBlob: Data
    ) async throws -> Data {
        var pin = pin
        defer { pin.wipe() }
        guard digest.count == 32 || digest.count == 48 || digest.count == 64 else {
            throw PIVError.invalidResponse("digest length")
        }
        guard let slotByte = UInt8(slot, radix: 16) else { throw PIVError.noKeyInSlot(slot) }
        guard let manager = TKSmartCardSlotManager.default else { throw PIVError.noCard }

        for name in manager.slotNames {
            guard let cardSlot = await manager.getSlot(withName: name),
                  let card = cardSlot.makeSmartCard() else { continue }
            do {
                try await card.beginSession()
                defer { card.endSession() }
                do {
                    _ = try await selectPIV(on: card)
                } catch {
                    continue
                }
                // Pick the card that actually holds the requested key before
                // sending the PIN or signature APDU. With multiple YubiKeys
                // the same PIV slot can exist on each card.
                guard let cardKeyBlob = try? await publicKeyBlob(on: card, slot: slot),
                      cardKeyBlob == expectedPublicKeyBlob else { continue }
                do {
                    try await verifyPIN(pin, on: card)

                    let inner = TLV.encode(tag: 0x82, value: digest)
                    let template = TLV.encode(tag: 0x7C, value: inner)
                    var apdu = Data([0x00, 0x87, 0x11, slotByte, UInt8(template.count)])
                    apdu.append(template)
                    apdu.append(0x00)
                    let response = try await transmit(apdu, on: card)
                    let nodes = TLV.parse(response)
                    guard let signature = nodes.find(tag: 0x82)?.value else {
                        throw PIVError.noSignature
                    }
                    if signature.count >= 64 { return signature }
                    throw PIVError.invalidResponse("signature length \(signature.count)")
                } catch let error as PIVError {
                    throw error
                } catch {
                    throw PIVError.invalidResponse(error.localizedDescription)
                }
            } catch let error as PIVError {
                throw error
            } catch {
                continue
            }
        }
        throw PIVError.noKeyInSlot(slot)
    }

    // MARK: - APDUs

    private func selectPIV(on card: TKSmartCard) async throws -> Data {
        var apdu = Data([0x00, 0xA4, 0x04, 0x00, UInt8(pivAID.count)])
        apdu.append(pivAID)
        apdu.append(0x00)
        do {
            return try await transmit(apdu, on: card)
        } catch {
            throw PIVError.selectFailed(error.localizedDescription)
        }
    }

    private func publicKeyBlob(on card: TKSmartCard, slot: String) async throws -> Data {
        guard let slotByte = UInt8(slot, radix: 16) else { throw PIVError.noKeyInSlot(slot) }
        let apdu = Data([0x00, 0xCB, 0x3F, 0xFF, 0x05, 0x5C, 0x03, 0x9A, slotByte, 0x00])
        let response = try await transmit(apdu, on: card)
        let nodes = TLV.parse(response)
        guard let point = nodes.find(tag: 0x86)?.value else {
            throw PIVError.invalidPublicKey
        }
        return try Self.publicKeyBlob(fromPoint: point)
    }

    private func verifyPIN(_ pin: Data, on card: TKSmartCard) async throws {
        guard !pin.isEmpty else { throw PIVError.pinRequired }
        var bytes = Array(pin.prefix(8))
        if bytes.count < 8 {
            bytes.append(contentsOf: [UInt8](repeating: 0xFF, count: 8 - bytes.count))
        }
        defer {
            bytes.withUnsafeMutableBytes { raw in
                if let base = raw.baseAddress {
                    _ = memset_s(base, raw.count, 0, raw.count)
                }
            }
        }
        var apdu = Data([0x00, 0x20, 0x00, 0x80, 0x08])
        apdu.append(contentsOf: bytes)
        defer { apdu.wipe() }
        _ = try await transmit(apdu, on: card)
    }

    private func transmit(_ apdu: Data, on card: TKSmartCard) async throws -> Data {
        let response = try await card.transmit(apdu)
        guard response.count >= 2 else {
            throw PIVError.invalidResponse("short APDU reply")
        }
        let sw = (UInt16(response[response.count - 2]) << 8) | UInt16(response[response.count - 1])
        let body = response.prefix(response.count - 2)
        switch sw {
        case 0x9000:
            return Data(body)
        case 0x63C0...0x63CF:
            let retries = Int(sw & 0x000F)
            throw retries == 0 ? PIVError.pinLocked : PIVError.pinRetriesLeft(retries)
        case 0x6982, 0x6983:
            throw PIVError.pinRequired
        case 0x6A88:
            throw PIVError.noKeyInSlot("?")
        default:
            throw PIVError.apduFailed(sw)
        }
    }

    private func label(for slot: String) -> String {
        switch slot {
        case "9A": "PIV 9A · Authentication"
        case "9C": "PIV 9C · Digital Signature"
        case "9D": "PIV 9D · Key Management"
        case "9E": "PIV 9E · Card Authentication"
        default: "PIV \(slot)"
        }
    }
}

// MARK: - Tiny BER-TLV codec

enum TLV {
    static func encode(tag: UInt8, value: Data) -> Data {
        var data = Data([tag])
        if value.count < 0x80 {
            data.append(UInt8(value.count))
        } else {
            let length = UInt16(value.count).bigEndian
            withUnsafeBytes(of: length) { raw in
                data.append(0x82)
                data.append(contentsOf: raw)
            }
        }
        data.append(value)
        return data
    }

    private static let maximumDepth = 16

    static func parse(_ data: Data) -> [Node] {
        parse(data, depth: 0)
    }

    private static func parse(_ data: Data, depth: Int) -> [Node] {
        guard depth < maximumDepth else { return [] }
        var nodes: [Node] = []
        var index = data.startIndex
        while index < data.endIndex {
            guard let node = parseNode(data, index: &index, depth: depth) else { break }
            nodes.append(node)
        }
        return nodes
    }

    private static func parseNode(_ data: Data, index: inout Data.Index, depth: Int) -> Node? {
        guard depth < maximumDepth, index < data.endIndex else { return nil }
        let first = data[index]
        index += 1
        var tag = UInt32(first)
        if first & 0x1F == 0x1F {
            guard index < data.endIndex else { return nil }
            tag = (tag << 8) | UInt32(data[index])
            index += 1
        }
        guard index < data.endIndex else { return nil }
        let lengthByte = data[index]
        index += 1
        var length = Int(lengthByte)
        if lengthByte & 0x80 != 0 {
            let byteCount = Int(lengthByte & 0x7F)
            guard byteCount > 0, byteCount <= 3, index + byteCount <= data.endIndex else { return nil }
            length = 0
            for _ in 0..<byteCount {
                length = (length << 8) | Int(data[index])
                index += 1
            }
        }
        guard length >= 0, index + length <= data.endIndex else { return nil }
        let value = data.subdata(in: index..<index + length)
        index += length

        var children: [Node] = []
        if tag == 0x7C || tag == 0x7F49 || tag == 0x7F61 {
            children = parse(value, depth: depth + 1)
        }
        return Node(tag: tag, value: value, children: children)
    }

    struct Node {
        let tag: UInt32
        let value: Data
        let children: [Node]

        func find(tag: UInt32) -> Node? {
            if self.tag == tag { return self }
            for child in children {
                if let match = child.find(tag: tag) { return match }
            }
            return nil
        }
    }
}

extension Array where Element == TLV.Node {
    func find(tag: UInt32) -> TLV.Node? {
        for node in self {
            if let match = node.find(tag: tag) { return match }
        }
        return nil
    }
}
