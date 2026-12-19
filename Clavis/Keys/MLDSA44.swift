import Foundation
import CryptoKit
import Security

enum MLDSA44Error: LocalizedError, Equatable {
    case invalidSeed
    case invalidPublicKey
    case randomGenerationFailed
    case signingFailed

    var errorDescription: String? {
        switch self {
        case .invalidSeed: return L10n.t("ML-DSA-44 密钥种子无效。")
        case .invalidPublicKey: return L10n.t("ML-DSA-44 公钥无效。")
        case .randomGenerationFailed: return L10n.t("无法生成 ML-DSA-44 随机数。")
        case .signingFailed: return L10n.t("ML-DSA-44 签名失败。")
        }
    }
}

/// ML-DSA-44 + Ed25519 composite keys as used by OpenSSH's
/// `ssh-mldsa44-ed25519` algorithm (composite signatures draft).
enum MLDSA44 {
    static let seedLength = 32
    static let ed25519SeedLength = 32
    static let combinedSeedLength = 64
    static let publicKeyLength = 1312
    static let ed25519PublicKeyLength = 32
    static let combinedPublicKeyLength = 1344
    static let signatureLength = 2420
    static let combinedSignatureLength = 2484
    static let algorithmName = "ssh-mldsa44-ed25519"
    static let compositePrefix = "CompositeAlgorithmSignatures2025"
    static let compositeLabel = "COMPSIG-MLDSA44-Ed25519-SHA512"

    static func generateSeed() throws -> Data {
        var seed = Data(count: combinedSeedLength)
        let status = seed.withUnsafeMutableBytes { buffer -> OSStatus in
            guard let base = buffer.baseAddress else { return errSecAllocate }
            return SecRandomCopyBytes(kSecRandomDefault, combinedSeedLength, base)
        }
        guard status == errSecSuccess else {
            seed.wipe()
            throw MLDSA44Error.randomGenerationFailed
        }
        return seed
    }

    static func publicKey(fromSeed seed: Data) throws -> Data {
        guard seed.count == combinedSeedLength else { throw MLDSA44Error.invalidSeed }
        var seedBytes = [UInt8](seed)
        defer { seedBytes.wipeBytes() }
        var mldsaPublicKey = Data(count: publicKeyLength)
        seedBytes.withUnsafeBufferPointer { seedBuffer in
            mldsaPublicKey.withUnsafeMutableBytes { output in
                guard let seedBase = seedBuffer.baseAddress,
                      let outputBase = output.baseAddress?.assumingMemoryBound(to: UInt8.self) else {
                    return
                }
                _ = clavis_mldsa44_keypair_from_seed(outputBase, seedBase)
            }
        }
        let ed25519Seed = Data(seedBytes[seedLength..<combinedSeedLength])
        let ed25519Private = try Curve25519.Signing.PrivateKey(rawRepresentation: ed25519Seed)
        return mldsaPublicKey + ed25519Private.publicKey.rawRepresentation
    }

    /// Builds the composite message `m'` from draft-ietf-lamps-pq-composite-sigs.
    static func compositeMessage(for message: Data) -> Data {
        var result = Data()
        result.append(contentsOf: compositePrefix.utf8)
        result.append(contentsOf: compositeLabel.utf8)
        result.append(0) // empty context
        result.append(contentsOf: SHA512.hash(data: message))
        return result
    }

    static func signature(message: Data, seed: Data) throws -> Data {
        guard seed.count == combinedSeedLength else { throw MLDSA44Error.invalidSeed }
        var randomness = try generateSeed()
        defer { randomness.wipe() }
        var seedBytes = [UInt8](seed)
        defer { seedBytes.wipeBytes() }
        var rndBytes = [UInt8](randomness.prefix(seedLength))
        defer { rndBytes.wipeBytes() }
        let composite = compositeMessage(for: message)
        let labelBytes = Array(compositeLabel.utf8)
        let compositeBytes = [UInt8](composite)
        var mldsaSignature = Data(count: signatureLength)
        let status: Int32 = seedBytes.withUnsafeBufferPointer { seedBuffer in
            rndBytes.withUnsafeBufferPointer { rndBuffer in
                compositeBytes.withUnsafeBufferPointer { messageBuffer in
                    labelBytes.withUnsafeBufferPointer { contextBuffer in
                        mldsaSignature.withUnsafeMutableBytes { output in
                            guard let seedBase = seedBuffer.baseAddress,
                                  let rndBase = rndBuffer.baseAddress,
                                  let messageBase = messageBuffer.baseAddress,
                                  let contextBase = contextBuffer.baseAddress,
                                  let outputBase = output.baseAddress?.assumingMemoryBound(to: UInt8.self) else {
                                return Int32(-1)
                            }
                            return clavis_mldsa44_sign_seeded(
                                outputBase,
                                messageBase,
                                messageBuffer.count,
                                contextBase,
                                contextBuffer.count,
                                seedBase,
                                rndBase
                            )
                        }
                    }
                }
            }
        }
        guard status == 0 else { throw MLDSA44Error.signingFailed }

        let ed25519Seed = Data(seedBytes[seedLength..<combinedSeedLength])
        let ed25519Private = try Curve25519.Signing.PrivateKey(rawRepresentation: ed25519Seed)
        let ed25519Signature = try ed25519Private.signature(for: composite)
        return mldsaSignature + ed25519Signature
    }

    static func verify(signature: Data, message: Data, publicKey: Data) -> Bool {
        guard signature.count == combinedSignatureLength,
              publicKey.count == combinedPublicKeyLength else {
            return false
        }
        let composite = compositeMessage(for: message)
        let compositeBytes = [UInt8](composite)
        let labelBytes = Array(compositeLabel.utf8)
        let publicKeyBytes = [UInt8](publicKey)
        let signatureBytes = [UInt8](signature)
        let mldsaValid: Bool = publicKeyBytes.withUnsafeBufferPointer { publicBuffer in
            labelBytes.withUnsafeBufferPointer { contextBuffer in
                compositeBytes.withUnsafeBufferPointer { messageBuffer in
                    signatureBytes.withUnsafeBufferPointer { signatureBuffer in
                        guard let publicBase = publicBuffer.baseAddress,
                              let contextBase = contextBuffer.baseAddress,
                              let messageBase = messageBuffer.baseAddress,
                              let signatureBase = signatureBuffer.baseAddress else {
                            return false
                        }
                        return clavis_mldsa44_verify(
                            signatureBase,
                            messageBase,
                            messageBuffer.count,
                            contextBase,
                            contextBuffer.count,
                            publicBase
                        ) == 0
                    }
                }
            }
        }
        guard mldsaValid else { return false }
        do {
            let ed25519Public = try Curve25519.Signing.PublicKey(
                rawRepresentation: publicKey.suffix(ed25519PublicKeyLength)
            )
            let ed25519Signature = signature.suffix(64)
            return ed25519Public.isValidSignature(ed25519Signature, for: composite)
        } catch {
            return false
        }
    }
}
