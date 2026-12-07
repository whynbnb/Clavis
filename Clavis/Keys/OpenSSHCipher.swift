import Foundation
import CommonCrypto

enum OpenSSHKeyDecryptError: Error {
    case invalidParameters
    case invalidData
    case unsupportedCipher
}

/// Cipher parameters for an encrypted `openssh-key-v1` container.
struct OpenSSHCipherSpec {
    enum Mode {
        case ctr
        case cbc
    }

    let keyLength: Int
    let ivLength: Int
    let mode: Mode

    init?(_ name: String) {
        switch name {
        case "aes128-ctr":
            self.init(keyLength: 16, ivLength: 16, mode: .ctr)
        case "aes192-ctr":
            self.init(keyLength: 24, ivLength: 16, mode: .ctr)
        case "aes256-ctr":
            self.init(keyLength: 32, ivLength: 16, mode: .ctr)
        case "aes128-cbc":
            self.init(keyLength: 16, ivLength: 16, mode: .cbc)
        case "aes192-cbc":
            self.init(keyLength: 24, ivLength: 16, mode: .cbc)
        case "aes256-cbc":
            self.init(keyLength: 32, ivLength: 16, mode: .cbc)
        default:
            return nil
        }
    }

    private init(keyLength: Int, ivLength: Int, mode: Mode) {
        self.keyLength = keyLength
        self.ivLength = ivLength
        self.mode = mode
    }

    func decrypt(ciphertext: Data, key: Data, iv: Data) throws -> Data {
        guard key.count == keyLength, iv.count == ivLength else {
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
