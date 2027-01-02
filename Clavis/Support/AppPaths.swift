import Foundation
import OSLog
import Darwin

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

    static var socketURL: URL { socketURL(named: socketFileName) }

    /// Control channel between the UI and the background agent process.
    static var controlSocketURL: URL { socketURL(named: "ctl.sock") }

    static var daemonLockURL: URL { supportDirectory.appendingPathComponent("agent-daemon.lock") }
    static var daemonPIDURL: URL { supportDirectory.appendingPathComponent("agent-daemon.pid") }
    /// Build identity of the running daemon (version, build, code hash).
    /// Lets a new app detect an old daemon left over after an in-place update.
    static var daemonBuildURL: URL { supportDirectory.appendingPathComponent("agent-daemon.build") }
    static var uiLockURL: URL { supportDirectory.appendingPathComponent("ui.lock") }

    private static func socketURL(named name: String) -> URL {
        let preferred = supportDirectory.appendingPathComponent(name)
        if preferred.path.utf8.count <= maxSocketPathLength {
            return preferred
        }
        // Almost never needed, but a very long user name must not produce a
        // truncated sun_path (which silently connects to the wrong socket).
        let fallbackFolder = FileManager.default.temporaryDirectory.appendingPathComponent(appFolderName, isDirectory: true)
        try? FileManager.default.createDirectory(at: fallbackFolder, withIntermediateDirectories: true)
        return fallbackFolder.appendingPathComponent(name)
    }

    static var keysFile: URL { supportDirectory.appendingPathComponent("keys.json") }
    static var settingsFile: URL { supportDirectory.appendingPathComponent("settings.json") }
    static var auditFile: URL { supportDirectory.appendingPathComponent("audit.jsonl") }
    static var lockFile: URL { supportDirectory.appendingPathComponent("agent.lock") }

    static var sshAuthSockExport: String {
        "export SSH_AUTH_SOCK=\"\(socketURL.path)\""
    }
}

/// Coordinates UNIX socket startup/shutdown across the UI and the background
/// daemon. `flock` prevents two processes from both unlinking a stale-looking
/// socket and stealing each other's endpoint; inode checks keep `stop()` from
/// unlinking a socket that now belongs to another server.
struct SocketFileIdentity: Equatable, Sendable {
    let device: dev_t
    let inode: ino_t
}

enum SocketPathGuard {
    static func lockURL(for socketURL: URL) -> URL {
        socketURL.deletingLastPathComponent()
            .appendingPathComponent(socketURL.lastPathComponent + ".lock")
    }

    static func withLock<T>(at lockURL: URL, _ body: () throws -> T) rethrows -> T {
        try? FileManager.default.createDirectory(
            at: lockURL.deletingLastPathComponent(),
            withIntermediateDirectories: true
        )
        let fd = open(lockURL.path, O_CREAT | O_RDWR, 0o600)
        guard fd >= 0 else { return try body() }
        defer {
            flock(fd, LOCK_UN)
            close(fd)
        }
        while flock(fd, LOCK_EX) != 0 {
            if errno != EINTR { break }
        }
        return try body()
    }

    static func identity(atPath path: String) -> SocketFileIdentity? {
        var info = stat()
        guard stat(path, &info) == 0 else { return nil }
        return SocketFileIdentity(device: info.st_dev, inode: info.st_ino)
    }

    static func unlinkIfOwned(path: String, identity: SocketFileIdentity?, lockURL: URL) {
        guard let identity else { return }
        withLock(at: lockURL) {
            guard let current = Self.identity(atPath: path), current == identity else { return }
            unlink(path)
        }
    }
}
