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
    /// The code directory hash. Two processes carrying the same hash run the
    /// same signed binary even if the app was copied to another path.
    var codeHash: Data? = nil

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
        // A signing identifier without a real team is self-declarable by any
        // locally ad-hoc signed process, so it must never identify a client
        // for grant reuse. Team-signed apps keep team+identifier identity;
        // everything else is keyed by its code directory hash (falling back
        // to the executable path only when no hash is available).
        if let teamIdentifier, !teamIdentifier.isEmpty,
           let signingIdentifier, !signingIdentifier.isEmpty {
            return "id:\(signingIdentifier)|team:\(teamIdentifier)"
        }
        if let codeHash, !codeHash.isEmpty {
            return "cdhash:" + codeHash.map { String(format: "%02x", $0) }.joined()
        }
        return "path:\(executablePath)"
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
        return resolve(pid: pid, uid: uid)
    }

    static func resolve(pid: pid_t, uid: uid_t = getuid()) -> ClientIdentity? {
        guard let path = executablePath(pid: pid) else { return nil }

        var signingIdentifier: String?
        var teamIdentifier: String?
        var codeHash: Data?
        var code: SecCode?
        let attributes: [CFString: Any] = [kSecGuestAttributePid: NSNumber(value: pid)]
        if SecCodeCopyGuestWithAttributes(nil, attributes as CFDictionary, [], &code) == errSecSuccess,
           let code {
            var staticCode: SecStaticCode?
            if SecCodeCopyStaticCode(code, SecCSFlags(rawValue: 0), &staticCode) == errSecSuccess,
               let staticCode {
                var information: CFDictionary?
                if SecCodeCopySigningInformation(
                    staticCode,
                    SecCSFlags(rawValue: kSecCSSigningInformation),
                    &information
                ) == errSecSuccess,
                   let dictionary = information as? [String: Any] {
                    signingIdentifier = dictionary[kSecCodeInfoIdentifier as String] as? String
                    teamIdentifier = dictionary[kSecCodeInfoTeamIdentifier as String] as? String
                    codeHash = dictionary[kSecCodeInfoUnique as String] as? Data
                }
            }
        }

        return ClientIdentity(
            pid: pid,
            uid: uid,
            executablePath: path,
            signingIdentifier: signingIdentifier,
            teamIdentifier: teamIdentifier,
            codeHash: codeHash
        )
    }

    static func executablePath(pid: pid_t) -> String? {
        guard pid > 0 else { return nil }
        var buffer = [CChar](repeating: 0, count: 4096)
        guard clavis_proc_pidpath(pid, &buffer, UInt32(buffer.count)) > 0 else { return nil }
        let bytes = buffer.lazy.map { UInt8(bitPattern: $0) }.prefix { $0 != 0 }
        let path = String(decoding: bytes, as: UTF8.self)
        return path.isEmpty ? nil : path
    }

    /// Only the Clavis process itself may drive the control channel.
    ///
    /// The UI and the background agent are the same signed executable. Their
    /// code directory hash is stable across copies and updates of the same
    /// build, but changes when the app is rebuilt. Falling back to the
    /// executable path keeps old ad-hoc builds working even when the signing
    /// information is not readable.
    static func isTrustedControlPeer(fileDescriptor: Int32) -> Bool {
        isTrustedControlPeer(resolve(fileDescriptor: fileDescriptor))
    }

    static func isTrustedControlPeer(_ identity: ClientIdentity?) -> Bool {
        guard let identity, !identity.executablePath.isEmpty else { return false }
        if let peerHash = identity.codeHash, let ownHash = ownCodeHash {
            return peerHash == ownHash
        }
        guard let bundleIdentifier = Bundle.main.bundleIdentifier,
              identity.signingIdentifier == bundleIdentifier,
              let ownPath = Bundle.main.executableURL?
                .resolvingSymlinksInPath()
                .standardizedFileURL
                .path else {
            return false
        }
        let peerPath = URL(fileURLWithPath: identity.executablePath)
            .resolvingSymlinksInPath()
            .standardizedFileURL
            .path
        return peerPath == ownPath
    }

    /// True when a *rejected* control peer still looks like another copy of
    /// Clavis. App Sandbox can hide the code signature of a copy outside this
    /// app's container (`signingIdentifier == nil`), so the bundle layout is
    /// the only remaining signal. Such a peer is never granted control, but
    /// the daemon should step aside so the copy the user just launched can
    /// start its own agent. Worst case a local process can ask for a restart.
    static func looksLikeStaleClavisPeer(_ identity: ClientIdentity?) -> Bool {
        guard let identity, !identity.executablePath.isEmpty else { return false }
        let peerPath = URL(fileURLWithPath: identity.executablePath)
            .resolvingSymlinksInPath()
            .standardizedFileURL
            .path
        if let ownPath = Bundle.main.executableURL?
            .resolvingSymlinksInPath()
            .standardizedFileURL
            .path,
           peerPath == ownPath {
            return false
        }
        guard peerPath.hasSuffix("/Contents/MacOS/Clavis") else { return false }
        if let signing = identity.signingIdentifier {
            return signing == Bundle.main.bundleIdentifier
        }
        return true
    }

    /// The current process's code directory hash, used to authenticate the
    /// UI/agent pair without trusting a self-declared bundle identifier.
    static let ownCodeHash: Data? = {
        var code: SecCode?
        guard SecCodeCopySelf([], &code) == errSecSuccess, let code else { return nil }
        var staticCode: SecStaticCode?
        guard SecCodeCopyStaticCode(code, SecCSFlags(rawValue: 0), &staticCode) == errSecSuccess,
              let staticCode else { return nil }
        var information: CFDictionary?
        guard SecCodeCopySigningInformation(
            staticCode,
            SecCSFlags(rawValue: kSecCSSigningInformation),
            &information
        ) == errSecSuccess,
              let dictionary = information as? [String: Any] else { return nil }
        return dictionary[kSecCodeInfoUnique as String] as? Data
    }()
}
