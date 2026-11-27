import Foundation
import Security
import Darwin

enum SSHAgentMessageType: UInt8 {
    case failure = 5
    case requestIdentities = 11
    case identitiesAnswer = 12
    case signRequest = 13
    case signResponse = 14
    case addIdentity = 17
    case removeIdentity = 18
    case removeAllIdentities = 19
    case lock = 22
    case unlock = 23
    case extensionMessage = 27
}

struct AgentSignRequestData: Sendable {
    let keyBlob: Data
    let data: Data
    let flags: UInt32
}

enum AgentRequest: Sendable {
    case requestIdentities
    case sign(AgentSignRequestData)
    case lock
    case unlock
    case unsupported(UInt8)
}

enum AgentProtocolError: Error {
    case empty
    case tooLarge
    case malformed
}

enum AgentProtocol {
    static let maxMessageSize = 256 * 1024

    static func parse(_ payload: Data) throws -> AgentRequest {
        guard let typeByte = payload.first else { throw AgentProtocolError.empty }
        var reader = SSHReader(payload.dropFirst())
        switch SSHAgentMessageType(rawValue: typeByte) {
        case .requestIdentities:
            return .requestIdentities
        case .signRequest:
            let keyBlob = try reader.readString()
            let data = try reader.readString()
            guard data.count <= maxMessageSize else { throw AgentProtocolError.tooLarge }
            let flags = try reader.readUInt32()
            return .sign(AgentSignRequestData(keyBlob: keyBlob, data: data, flags: flags))
        case .lock:
            return .lock
        case .unlock:
            return .unlock
        case .addIdentity, .removeIdentity, .removeAllIdentities:
            return .unsupported(typeByte)
        case .extensionMessage:
            return .unsupported(typeByte)
        case .failure, .identitiesAnswer, .signResponse, .none:
            throw AgentProtocolError.malformed
        }
    }

    static func identitiesAnswer(_ identities: [(blob: Data, comment: String)]) -> Data {
        var writer = SSHWriter()
        writer.write(byte: SSHAgentMessageType.identitiesAnswer.rawValue)
        writer.write(uint32: UInt32(identities.count))
        for identity in identities {
            writer.write(string: identity.blob)
            writer.write(string: identity.comment)
        }
        return writer.data
    }

    static func signResponse(_ signatureBlob: Data) -> Data {
        var writer = SSHWriter()
        writer.write(byte: SSHAgentMessageType.signResponse.rawValue)
        writer.write(string: signatureBlob)
        return writer.data
    }

    static var failure: Data { Data([SSHAgentMessageType.failure.rawValue]) }
}

// MARK: - Client identity

struct ClientIdentity: Sendable, Hashable, Codable {
    let pid: Int32
    let uid: uid_t
    let executablePath: String
    let signingIdentifier: String?
    let teamIdentifier: String?

    var displayName: String {
        let name = (executablePath as NSString).lastPathComponent
        if name.isEmpty { return "PID \(pid)" }
        return name
    }

    var subsystemLabel: String {
        if let signingIdentifier, !signingIdentifier.isEmpty {
            return signingIdentifier
        }
        return executablePath
    }

    var stableKey: String {
        if let signingIdentifier, !signingIdentifier.isEmpty {
            return "\(signingIdentifier)|\(teamIdentifier ?? "")"
        }
        return executablePath
    }

    var summary: String {
        "\(displayName) · PID \(pid)"
    }
}

@_silgen_name("proc_pidpath")
private func clavis_proc_pidpath(_ pid: Int32, _ buffer: UnsafeMutableRawPointer, _ buffersize: UInt32) -> Int32

enum ClientIdentityResolver {
    static func resolve(fileDescriptor: Int32) -> ClientIdentity? {
        var pid: pid_t = 0
        var pidLength = socklen_t(MemoryLayout<pid_t>.size)
        let pidResult = getsockopt(fileDescriptor, SOL_LOCAL, LOCAL_PEERPID, &pid, &pidLength)
        guard pidResult == 0 else { return nil }

        var uid: uid_t = 0
        var gid: gid_t = 0
        guard getpeereid(fileDescriptor, &uid, &gid) == 0, uid == getuid() else { return nil }

        var pathBuffer = [CChar](repeating: 0, count: 4096)
        var path = ""
        if clavis_proc_pidpath(pid, &pathBuffer, UInt32(pathBuffer.count)) > 0 {
            let bytes = pathBuffer.lazy.map { UInt8(bitPattern: $0) }.prefix { $0 != 0 }
            path = String(decoding: bytes, as: UTF8.self)
        }

        var signingIdentifier: String?
        var teamIdentifier: String?
        var code: SecCode?
        let attributes: [CFString: Any] = [kSecGuestAttributePid: NSNumber(value: pid)]
        if SecCodeCopyGuestWithAttributes(nil, attributes as CFDictionary, [], &code) == errSecSuccess,
           let code {
            var staticCode: SecStaticCode?
            if SecCodeCopyStaticCode(code, SecCSFlags(rawValue: 0), &staticCode) == errSecSuccess,
               let staticCode {
                if path.isEmpty {
                    var url: CFURL?
                    if SecCodeCopyPath(staticCode, SecCSFlags(rawValue: 0), &url) == errSecSuccess,
                       let url {
                        path = (url as URL).path
                    }
                }
                var information: CFDictionary?
                if SecCodeCopySigningInformation(
                    staticCode,
                    SecCSFlags(rawValue: kSecCSSigningInformation),
                    &information
                ) == errSecSuccess,
                   let dictionary = information as? [String: Any] {
                    signingIdentifier = dictionary[kSecCodeInfoIdentifier as String] as? String
                    teamIdentifier = dictionary[kSecCodeInfoTeamIdentifier as String] as? String
                }
            }
        }

        return ClientIdentity(
            pid: pid,
            uid: uid,
            executablePath: path,
            signingIdentifier: signingIdentifier,
            teamIdentifier: teamIdentifier
        )
    }
}
