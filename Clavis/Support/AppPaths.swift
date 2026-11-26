import Foundation
import OSLog

enum ClavisLog {
    static let subsystem = "me.whynbnb.Clavis"
    static let agent = Logger(subsystem: subsystem, category: "agent")
    static let keys = Logger(subsystem: subsystem, category: "keys")
    static let auth = Logger(subsystem: subsystem, category: "auth")
    static let backup = Logger(subsystem: subsystem, category: "backup")
    static let ui = Logger(subsystem: subsystem, category: "ui")
}

enum AppPaths {
    static let appFolderName = "Clavis"
    static let socketFileName = "agent.sock"
    static let maxSocketPathLength = 103 // sockaddr_un.sun_path is 104 bytes including NUL

    /// App Sandbox moves Application Support into the app container. Other
    /// processes running as the same user can still reach the socket as long as
    /// the path is short enough and permissions are 0600.
    static var supportDirectory: URL {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.temporaryDirectory
        let url = base.appendingPathComponent(appFolderName, isDirectory: true)
        try? FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        try? FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: url.path)
        return url
    }

    static var socketURL: URL {
        let preferred = supportDirectory.appendingPathComponent(socketFileName)
        if preferred.path.utf8.count <= maxSocketPathLength {
            return preferred
        }
        // Almost never needed, but a very long user name must not produce a
        // truncated sun_path (which silently connects to the wrong socket).
        let fallbackFolder = FileManager.default.temporaryDirectory.appendingPathComponent(appFolderName, isDirectory: true)
        try? FileManager.default.createDirectory(at: fallbackFolder, withIntermediateDirectories: true)
        return fallbackFolder.appendingPathComponent(socketFileName)
    }

    static var keysFile: URL { supportDirectory.appendingPathComponent("keys.json") }
    static var settingsFile: URL { supportDirectory.appendingPathComponent("settings.json") }
    static var auditFile: URL { supportDirectory.appendingPathComponent("audit.jsonl") }
    static var lockFile: URL { supportDirectory.appendingPathComponent("agent.lock") }

    static var sshAuthSockExport: String {
        "export SSH_AUTH_SOCK=\"\(socketURL.path)\""
    }
}
