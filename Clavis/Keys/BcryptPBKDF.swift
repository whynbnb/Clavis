import Foundation
import CryptoKit
import Darwin

enum BcryptPBKDFError: Error {
    case invalidParameters
}

/// OpenBSD `bcrypt_pbkdf`, the key derivation function used by encrypted
/// `openssh-key-v1` private keys. The output is used as an AES key followed by
/// the cipher IV, so callers must treat it as secret material.
enum BcryptPBKDF {
    private static let blockSize = 32

    static func deriveKey(
        passphrase: String,
        salt: Data,
        rounds: UInt32,
        length: Int
    ) throws -> SecureBytes {
        guard !passphrase.isEmpty,
              !salt.isEmpty,
              rounds >= 1,
              // The pure-Swift Blowfish is ~1000x slower than OpenSSH's C
              // implementation; cap the work factor so a crafted key cannot
              // freeze import indefinitely.
              rounds <= 256,
              length > 0,
              length <= 1024 else {
            throw BcryptPBKDFError.invalidParameters
        }

        var password = Array(passphrase.utf8)
        var sha2pass = Array(SHA512.hash(data: Data(password)))
        defer {
            password.wipeBytes()
            sha2pass.wipeBytes()
        }

        let stride = (length + blockSize - 1) / blockSize
        var amount = (length + stride - 1) / stride
        var remaining = length
        var output = [UInt8](repeating: 0, count: length)
        var count: UInt32 = 1

        while remaining > 0 {
            var counter = Data()
            counter.append(UInt8((count >> 24) & 0xff))
            counter.append(UInt8((count >> 16) & 0xff))
            counter.append(UInt8((count >> 8) & 0xff))
            counter.append(UInt8(count & 0xff))

            var seed = Data()
            seed.append(salt)
            seed.append(counter)

            var sha2salt = Array(SHA512.hash(data: seed))
            var tmpout = bcryptHash(sha2pass: sha2pass, sha2salt: sha2salt)
            var block = tmpout

            if rounds > 1 {
                for _ in 1..<rounds {
                    sha2salt = Array(SHA512.hash(data: Data(tmpout)))
                    tmpout = bcryptHash(sha2pass: sha2pass, sha2salt: sha2salt)
                    for i in 0..<blockSize {
                        block[i] ^= tmpout[i]
                    }
                }
            }

            amount = min(amount, remaining)
            for i in 0..<amount {
                let destination = i * stride + Int(count - 1)
                if destination >= length { break }
                output[destination] = block[i]
            }
            remaining -= amount
            count &+= 1

            sha2salt.wipeBytes()
            tmpout.wipeBytes()
            block.wipeBytes()
        }

        let result = SecureBytes(Data(output))
        output.wipeBytes()
        return result
    }

    private static func bcryptHash(sha2pass: [UInt8], sha2salt: [UInt8]) -> [UInt8] {
        var state = Blowfish()
        state.expandState(salt: sha2salt, key: sha2pass)
        for _ in 0..<64 {
            state.expand0State(key: sha2salt)
            state.expand0State(key: sha2pass)
        }

        let magic = Array("OxychromaticBlowfishSwatDynamite".utf8)
        var cdata = [UInt32](repeating: 0, count: 8)
        var index = 0
        for i in 0..<8 {
            cdata[i] = Blowfish.streamToWord(magic, index: &index)
        }

        for _ in 0..<64 {
            var i = 0
            while i < 8 {
                (cdata[i], cdata[i + 1]) = state.encrypt(cdata[i], cdata[i + 1])
                i += 2
            }
        }

        var out = [UInt8](repeating: 0, count: 32)
        for i in 0..<8 {
            out[4 * i] = UInt8(truncatingIfNeeded: cdata[i])
            out[4 * i + 1] = UInt8(truncatingIfNeeded: cdata[i] >> 8)
            out[4 * i + 2] = UInt8(truncatingIfNeeded: cdata[i] >> 16)
            out[4 * i + 3] = UInt8(truncatingIfNeeded: cdata[i] >> 24)
        }
        return out
    }
}

extension Array where Element == UInt8 {
    /// Best-effort wipe for transient secret buffers. Swift may still have
    /// copied the storage elsewhere, so this is not a guarantee.
    mutating func wipeBytes() {
        guard !isEmpty else { return }
        withUnsafeMutableBytes { raw in
            guard let base = raw.baseAddress else { return }
            _ = memset_s(base, raw.count, 0, raw.count)
        }
    }
}
