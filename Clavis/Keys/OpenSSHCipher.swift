import Foundation
import CommonCrypto
import CryptoKit

enum OpenSSHKeyDecryptError: Error {
    case invalidParameters
    case invalidData
    case unsupportedCipher
}

/// Cipher parameters for an encrypted `openssh-key-v1` container. Covers every
/// cipher listed by `ssh -Q cipher` in OpenSSH: AES-CBC/CTR, AES-GCM,
/// ChaCha20-Poly1305, and legacy 3DES-CBC.
struct OpenSSHCipherSpec {
    enum Mode {
        case ctr
        case cbc
        case tripleDES
        case gcm
        case chacha20Poly1305
    }

    let keyLength: Int
    let ivLength: Int
    let authLength: Int
    let blockSize: Int
    let mode: Mode

    init?(_ name: String) {
        switch name {
        case "3des-cbc":
            self.init(keyLength: 24, ivLength: 8, authLength: 0, blockSize: 8, mode: .tripleDES)
        case "aes128-ctr":
            self.init(keyLength: 16, ivLength: 16, authLength: 0, blockSize: 16, mode: .ctr)
        case "aes192-ctr":
            self.init(keyLength: 24, ivLength: 16, authLength: 0, blockSize: 16, mode: .ctr)
        case "aes256-ctr":
            self.init(keyLength: 32, ivLength: 16, authLength: 0, blockSize: 16, mode: .ctr)
        case "aes128-cbc":
            self.init(keyLength: 16, ivLength: 16, authLength: 0, blockSize: 16, mode: .cbc)
        case "aes192-cbc":
            self.init(keyLength: 24, ivLength: 16, authLength: 0, blockSize: 16, mode: .cbc)
        case "aes256-cbc":
            self.init(keyLength: 32, ivLength: 16, authLength: 0, blockSize: 16, mode: .cbc)
        case "aes128-gcm@openssh.com":
            self.init(keyLength: 16, ivLength: 12, authLength: 16, blockSize: 16, mode: .gcm)
        case "aes256-gcm@openssh.com":
            self.init(keyLength: 32, ivLength: 12, authLength: 16, blockSize: 16, mode: .gcm)
        case "chacha20-poly1305@openssh.com":
            self.init(keyLength: 64, ivLength: 0, authLength: 16, blockSize: 8, mode: .chacha20Poly1305)
        default:
            return nil
        }
    }

    private init(keyLength: Int, ivLength: Int, authLength: Int, blockSize: Int, mode: Mode) {
        self.keyLength = keyLength
        self.ivLength = ivLength
        self.authLength = authLength
        self.blockSize = blockSize
        self.mode = mode
    }

    func decrypt(ciphertext: Data, key: Data, iv: Data, authTag: Data = Data()) throws -> Data {
        guard key.count == keyLength, iv.count == ivLength, authTag.count == authLength else {
            throw OpenSSHKeyDecryptError.invalidParameters
        }
        switch mode {
        case .ctr:
            guard let plaintext = OpenSSHAES.ctr(key: key, iv: iv, ciphertext: ciphertext) else {
                throw OpenSSHKeyDecryptError.invalidData
            }
            return plaintext
        case .cbc:
            guard let plaintext = OpenSSHAES.cbcDecrypt(key: key, iv: iv, ciphertext: ciphertext) else {
                throw OpenSSHKeyDecryptError.invalidData
            }
            return plaintext
        case .tripleDES:
            guard let plaintext = OpenSSHTripleDES.cbcDecrypt(key: key, iv: iv, ciphertext: ciphertext) else {
                throw OpenSSHKeyDecryptError.invalidData
            }
            return plaintext
        case .gcm:
            do {
                let nonce = try AES.GCM.Nonce(data: iv)
                let box = try AES.GCM.SealedBox(nonce: nonce, ciphertext: ciphertext, tag: authTag)
                return try AES.GCM.open(box, using: SymmetricKey(data: key))
            } catch {
                throw OpenSSHKeyDecryptError.invalidData
            }
        case .chacha20Poly1305:
            return try OpenSSHChaChaPoly.decrypt(ciphertext: ciphertext, key: key, tag: authTag)
        }
    }
}

/// AES primitives for OpenSSH's CTR/CBC modes. Only single-block encryption is
/// used, so the counter and CBC chaining are handled here instead of relying on
/// CommonCrypto mode options.
private enum OpenSSHAES {
    static func cryptBlock(encrypt: Bool, key: Data, block: Data) -> Data? {
        guard block.count == 16 else { return nil }
        var output = [UInt8](repeating: 0, count: 16)
        var moved = 0
        let status = key.withUnsafeBytes { keyBytes in
            block.withUnsafeBytes { blockBytes in
                output.withUnsafeMutableBytes { outputBytes in
                    CCCrypt(
                        CCOperation(encrypt ? kCCEncrypt : kCCDecrypt),
                        CCAlgorithm(kCCAlgorithmAES),
                        CCOptions(kCCOptionECBMode),
                        keyBytes.baseAddress,
                        key.count,
                        nil,
                        blockBytes.baseAddress,
                        16,
                        outputBytes.baseAddress,
                        16,
                        &moved
                    )
                }
            }
        }
        guard status == kCCSuccess, moved == 16 else { return nil }
        return Data(output)
    }

    static func ctr(key: Data, iv: Data, ciphertext: Data) -> Data? {
        guard iv.count == 16 else { return nil }
        var counter = [UInt8](iv)
        let bytes = [UInt8](ciphertext)
        var output = [UInt8]()
        output.reserveCapacity(bytes.count)
        var offset = 0

        while offset < bytes.count {
            guard let stream = cryptBlock(encrypt: true, key: key, block: Data(counter)) else {
                return nil
            }
            let streamBytes = [UInt8](stream)
            let count = min(16, bytes.count - offset)
            for i in 0..<count {
                output.append(bytes[offset + i] ^ streamBytes[i])
            }
            offset += count

            var index = counter.count - 1
            var carry = true
            while index >= 0 && carry {
                if counter[index] == 0xff {
                    counter[index] = 0
                    index -= 1
                } else {
                    counter[index] += 1
                    carry = false
                }
            }
            guard !carry else { return nil }
        }
        return Data(output)
    }

    static func cbcDecrypt(key: Data, iv: Data, ciphertext: Data) -> Data? {
        guard iv.count == 16, ciphertext.count % 16 == 0 else { return nil }
        let bytes = [UInt8](ciphertext)
        var previous = [UInt8](iv)
        var output = [UInt8]()
        output.reserveCapacity(bytes.count)
        var offset = 0

        while offset < bytes.count {
            let block = Data(bytes[offset..<offset + 16])
            guard let plain = cryptBlock(encrypt: false, key: key, block: block) else {
                return nil
            }
            let plainBytes = [UInt8](plain)
            for i in 0..<16 {
                output.append(plainBytes[i] ^ previous[i])
            }
            previous = Array(bytes[offset..<offset + 16])
            offset += 16
        }
        return Data(output)
    }
}

/// Legacy 3DES-CBC support for importing old OpenSSH key files. Keys exported
/// by Clavis always use the OpenSSH default AES-CTR cipher.
private enum OpenSSHTripleDES {
    static func cbcDecrypt(key: Data, iv: Data, ciphertext: Data) -> Data? {
        guard key.count == 24, iv.count == 8, ciphertext.count % 8 == 0 else { return nil }
        let bytes = [UInt8](ciphertext)
        var previous = [UInt8](iv)
        var output = [UInt8]()
        output.reserveCapacity(bytes.count)
        var offset = 0

        while offset < bytes.count {
            let block = Data(bytes[offset..<offset + 8])
            var plain = [UInt8](repeating: 0, count: 8)
            var moved = 0
            let status = key.withUnsafeBytes { keyBytes in
                block.withUnsafeBytes { blockBytes in
                    plain.withUnsafeMutableBytes { plainBytes in
                        CCCrypt(
                            CCOperation(kCCDecrypt),
                            CCAlgorithm(kCCAlgorithm3DES),
                            CCOptions(kCCOptionECBMode),
                            keyBytes.baseAddress,
                            key.count,
                            nil,
                            blockBytes.baseAddress,
                            8,
                            plainBytes.baseAddress,
                            8,
                            &moved
                        )
                    }
                }
            }
            guard status == kCCSuccess, moved == 8 else { return nil }
            for i in 0..<8 {
                output.append(plain[i] ^ previous[i])
            }
            previous = Array(bytes[offset..<offset + 8])
            offset += 8
        }
        return Data(output)
    }
}

/// OpenSSH's `chacha20-poly1305@openssh.com` private key construction. It uses
/// the first 32 bytes of the 64-byte derived key for ChaCha20 and Poly1305 over
/// only the ciphertext (no AEAD length block), which differs from RFC 8439 and
/// therefore cannot use CryptoKit's ChaChaPoly directly.
private enum OpenSSHChaChaPoly {
    private static let poly1305TagLength = 16

    static func decrypt(ciphertext: Data, key: Data, tag: Data) throws -> Data {
        guard key.count == 64, tag.count == poly1305TagLength else {
            throw OpenSSHKeyDecryptError.invalidParameters
        }
        var mainKey = Array(key.prefix(32))
        defer { mainKey.wipeBytes() }

        var polyKey = OpenSSHChaCha20.keystream(key: mainKey, counter: 0)
        var polyKeyBytes = Array(polyKey.prefix(32))
        polyKey.wipeBytes()
        defer { polyKeyBytes.wipeBytes() }
        let expectedTag = OpenSSHPoly1305.tag(key: Data(polyKeyBytes), message: ciphertext)

        var difference: UInt8 = 0
        for i in 0..<poly1305TagLength {
            difference |= expectedTag[expectedTag.startIndex + i] ^ tag[tag.startIndex + i]
        }
        guard difference == 0 else { throw OpenSSHKeyDecryptError.invalidData }

        let bytes = [UInt8](ciphertext)
        var output = [UInt8]()
        output.reserveCapacity(bytes.count)
        var counter: UInt32 = 1
        var offset = 0
        while offset < bytes.count {
            var stream = OpenSSHChaCha20.keystream(key: mainKey, counter: counter)
            let count = min(64, bytes.count - offset)
            for i in 0..<count {
                output.append(bytes[offset + i] ^ stream[i])
            }
            stream.wipeBytes()
            offset += count
            counter &+= 1
        }
        return Data(output)
    }
}

private enum OpenSSHChaCha20 {
    private static func rotl(_ value: UInt32, _ amount: UInt32) -> UInt32 {
        (value << amount) | (value >> (32 - amount))
    }

    private static func quarter(_ state: inout [UInt32], _ a: Int, _ b: Int, _ c: Int, _ d: Int) {
        state[a] = state[a] &+ state[b]
        state[d] ^= state[a]
        state[d] = rotl(state[d], 16)
        state[c] = state[c] &+ state[d]
        state[b] ^= state[c]
        state[b] = rotl(state[b], 12)
        state[a] = state[a] &+ state[b]
        state[d] ^= state[a]
        state[d] = rotl(state[d], 8)
        state[c] = state[c] &+ state[d]
        state[b] ^= state[c]
        state[b] = rotl(state[b], 7)
    }

    private static func load32LE(_ bytes: [UInt8], _ offset: Int) -> UInt32 {
        UInt32(bytes[offset])
            | (UInt32(bytes[offset + 1]) << 8)
            | (UInt32(bytes[offset + 2]) << 16)
            | (UInt32(bytes[offset + 3]) << 24)
    }

    /// ChaCha20 block with the 64-bit counter/nonce layout used by OpenSSH's
    /// implementation. The private key path always uses a zero nonce and
    /// counters 0 (Poly1305 key) and 1+ (payload).
    private static func block(key: [UInt8], counter: UInt32) -> [UInt32] {
        var state = [UInt32](repeating: 0, count: 16)
        state[0] = 0x61707865
        state[1] = 0x3320646e
        state[2] = 0x79622d32
        state[3] = 0x6b206574
        for i in 0..<8 {
            state[4 + i] = load32LE(key, i * 4)
        }
        state[12] = counter
        // state[13] is the high 32 bits of the 64-bit counter; state[14..15]
        // are the 64-bit nonce. Both are zero for private key encryption.
        var working = state
        for _ in 0..<10 {
            quarter(&working, 0, 4, 8, 12)
            quarter(&working, 1, 5, 9, 13)
            quarter(&working, 2, 6, 10, 14)
            quarter(&working, 3, 7, 11, 15)
            quarter(&working, 0, 5, 10, 15)
            quarter(&working, 1, 6, 11, 12)
            quarter(&working, 2, 7, 8, 13)
            quarter(&working, 3, 4, 9, 14)
        }
        for i in 0..<16 {
            working[i] = working[i] &+ state[i]
        }
        return working
    }

    static func keystream(key: [UInt8], counter: UInt32) -> [UInt8] {
        let words = block(key: key, counter: counter)
        var output = [UInt8]()
        output.reserveCapacity(64)
        for word in words {
            output.append(UInt8(truncatingIfNeeded: word))
            output.append(UInt8(truncatingIfNeeded: word >> 8))
            output.append(UInt8(truncatingIfNeeded: word >> 16))
            output.append(UInt8(truncatingIfNeeded: word >> 24))
        }
        return output
    }
}

/// Raw Poly1305 used by OpenSSH's ChaCha20-Poly1305 construction. CryptoKit
/// only exposes the RFC 8439 AEAD variant, whose tag includes length padding
/// and does not match OpenSSH's private key format.
private enum OpenSSHPoly1305 {
    private static let mask26: UInt32 = 0x3ffffff

    private static func load32LE(_ bytes: [UInt8], _ offset: Int) -> UInt32 {
        UInt32(bytes[offset])
            | (UInt32(bytes[offset + 1]) << 8)
            | (UInt32(bytes[offset + 2]) << 16)
            | (UInt32(bytes[offset + 3]) << 24)
    }

    private static func store32LE(_ bytes: inout [UInt8], _ offset: Int, _ value: UInt32) {
        bytes[offset] = UInt8(truncatingIfNeeded: value)
        bytes[offset + 1] = UInt8(truncatingIfNeeded: value >> 8)
        bytes[offset + 2] = UInt8(truncatingIfNeeded: value >> 16)
        bytes[offset + 3] = UInt8(truncatingIfNeeded: value >> 24)
    }

    static func tag(key: Data, message: Data) -> Data {
        guard key.count >= 32 else { return Data() }
        var keyBytes = Array(key.prefix(32))
        defer { keyBytes.wipeBytes() }
        let messageBytes = Array(message)

        let r0 = load32LE(keyBytes, 0) & mask26
        let r1 = (load32LE(keyBytes, 3) >> 2) & 0x3ffff03
        let r2 = (load32LE(keyBytes, 6) >> 4) & 0x3ffc0ff
        let r3 = (load32LE(keyBytes, 9) >> 6) & 0x3f03fff
        let r4 = (load32LE(keyBytes, 12) >> 8) & 0x00fffff
        let s1 = r1 &* 5
        let s2 = r2 &* 5
        let s3 = r3 &* 5
        let s4 = r4 &* 5

        var h0: UInt32 = 0
        var h1: UInt32 = 0
        var h2: UInt32 = 0
        var h3: UInt32 = 0
        var h4: UInt32 = 0

        var offset = 0
        while offset < messageBytes.count {
            let end = min(offset + 16, messageBytes.count)
            var block = Array(messageBytes[offset..<end])
            let isFullBlock = block.count == 16
            if !isFullBlock {
                block.append(1)
                while block.count < 16 { block.append(0) }
            }

            h0 = h0 &+ (load32LE(block, 0) & mask26)
            h1 = h1 &+ ((load32LE(block, 3) >> 2) & mask26)
            h2 = h2 &+ ((load32LE(block, 6) >> 4) & mask26)
            h3 = h3 &+ ((load32LE(block, 9) >> 6) & mask26)
            h4 = h4 &+ ((load32LE(block, 12) >> 8) | (isFullBlock ? (1 << 24) : 0))

            var d0 = UInt64(h0) * UInt64(r0)
                + UInt64(h1) * UInt64(s4)
                + UInt64(h2) * UInt64(s3)
                + UInt64(h3) * UInt64(s2)
                + UInt64(h4) * UInt64(s1)
            var d1 = UInt64(h0) * UInt64(r1)
                + UInt64(h1) * UInt64(r0)
                + UInt64(h2) * UInt64(s4)
                + UInt64(h3) * UInt64(s3)
                + UInt64(h4) * UInt64(s2)
            var d2 = UInt64(h0) * UInt64(r2)
                + UInt64(h1) * UInt64(r1)
                + UInt64(h2) * UInt64(r0)
                + UInt64(h3) * UInt64(s4)
                + UInt64(h4) * UInt64(s3)
            var d3 = UInt64(h0) * UInt64(r3)
                + UInt64(h1) * UInt64(r2)
                + UInt64(h2) * UInt64(r1)
                + UInt64(h3) * UInt64(r0)
                + UInt64(h4) * UInt64(s4)
            var d4 = UInt64(h0) * UInt64(r4)
                + UInt64(h1) * UInt64(r3)
                + UInt64(h2) * UInt64(r2)
                + UInt64(h3) * UInt64(r1)
                + UInt64(h4) * UInt64(r0)

            var carry = d0 >> 26
            h0 = UInt32(d0 & UInt64(mask26))
            d1 += carry
            carry = d1 >> 26
            h1 = UInt32(d1 & UInt64(mask26))
            d2 += carry
            carry = d2 >> 26
            h2 = UInt32(d2 & UInt64(mask26))
            d3 += carry
            carry = d3 >> 26
            h3 = UInt32(d3 & UInt64(mask26))
            d4 += carry
            carry = d4 >> 26
            h4 = UInt32(d4 & UInt64(mask26))
            h0 = h0 &+ UInt32(carry * 5)
            carry = UInt64(h0 >> 26)
            h0 &= mask26
            h1 = h1 &+ UInt32(carry)

            offset = end
        }

        // Final carry propagation.
        var carry = h1 >> 26
        h1 &= mask26
        h2 = h2 &+ carry
        carry = h2 >> 26
        h2 &= mask26
        h3 = h3 &+ carry
        carry = h3 >> 26
        h3 &= mask26
        h4 = h4 &+ carry
        carry = h4 >> 26
        h4 &= mask26
        h0 = h0 &+ carry * 5
        carry = h0 >> 26
        h0 &= mask26
        h1 = h1 &+ carry

        var g0 = h0 &+ 5
        var gcarry = g0 >> 26
        g0 &= mask26
        var g1 = h1 &+ gcarry
        gcarry = g1 >> 26
        g1 &= mask26
        var g2 = h2 &+ gcarry
        gcarry = g2 >> 26
        g2 &= mask26
        var g3 = h3 &+ gcarry
        gcarry = g3 >> 26
        g3 &= mask26
        var g4 = h4 &+ gcarry
        g4 = g4 &- (1 << 26)

        var mask = (g4 >> 31) &- 1
        g0 &= mask
        g1 &= mask
        g2 &= mask
        g3 &= mask
        g4 &= mask
        mask = ~mask
        h0 = (h0 & mask) | g0
        h1 = (h1 & mask) | g1
        h2 = (h2 & mask) | g2
        h3 = (h3 & mask) | g3
        h4 = (h4 & mask) | g4

        var f0 = h0 | (h1 << 26)
        var f1 = (h1 >> 6) | (h2 << 20)
        var f2 = (h2 >> 12) | (h3 << 14)
        var f3 = (h3 >> 18) | (h4 << 8)

        let pad0 = load32LE(keyBytes, 16)
        let pad1 = load32LE(keyBytes, 20)
        let pad2 = load32LE(keyBytes, 24)
        let pad3 = load32LE(keyBytes, 28)

        var sum = UInt64(f0) + UInt64(pad0)
        f0 = UInt32(truncatingIfNeeded: sum)
        sum = UInt64(f1) + UInt64(pad1) + (sum >> 32)
        f1 = UInt32(truncatingIfNeeded: sum)
        sum = UInt64(f2) + UInt64(pad2) + (sum >> 32)
        f2 = UInt32(truncatingIfNeeded: sum)
        sum = UInt64(f3) + UInt64(pad3) + (sum >> 32)
        f3 = UInt32(truncatingIfNeeded: sum)

        var output = [UInt8](repeating: 0, count: 16)
        store32LE(&output, 0, f0)
        store32LE(&output, 4, f1)
        store32LE(&output, 8, f2)
        store32LE(&output, 12, f3)
        return Data(output)
    }
}
