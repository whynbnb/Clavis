import AppKit
import Darwin
import Foundation

extension Notification.Name {
    /// Posted by a second launch so the running UI can reveal its window.
    static let clavisShowMainWindow = Notification.Name("me.whynbnb.Clavis.showMainWindow")
}

/// Keeps a single foreground UI process. The SSH agent is shared through the
/// background daemon; a second UI would only duplicate the menu bar item and
/// approval prompts. `flock` is released automatically when the process exits.
enum SingleInstanceGuard {
    nonisolated(unsafe) private static var lockDescriptor: Int32?

    static func claim() -> Bool {
        let path = AppPaths.uiLockURL.path
        try? FileManager.default.createDirectory(
            at: AppPaths.uiLockURL.deletingLastPathComponent(),
            withIntermediateDirectories: true
        )
        let fd = open(path, O_CREAT | O_RDWR, 0o600)
        guard fd >= 0 else { return true }
        guard flock(fd, LOCK_EX | LOCK_NB) == 0 else {
            close(fd)
            return false
        }
        ftruncate(fd, 0)
        let line = "\(getpid())\n"
        _ = line.withCString { write(fd, $0, strlen($0)) }
        // Keep the descriptor open for the lifetime of the UI process.
        lockDescriptor = fd
        return true
    }

    /// Releases the lock early so a replacement process can start while this
    /// one is still shutting down (used by “重启”).
    static func release() {
        guard let fd = lockDescriptor else { return }
        lockDescriptor = nil
        flock(fd, LOCK_UN)
        close(fd)
    }

    static func activateExisting() {
        let path = AppPaths.uiLockURL.path
        let requestedAt = UserDefaults.standard.double(forKey: "clavis.backgroundLaunchRequestedAt")
        let backgroundWake = requestedAt > 0
            && Date().timeIntervalSince1970 - requestedAt < 10
        UserDefaults.standard.removeObject(forKey: "clavis.backgroundLaunchRequestedAt")

        if let text = try? String(contentsOfFile: path, encoding: .utf8),
           let pid = pid_t(text.trimmingCharacters(in: .whitespacesAndNewlines)),
           let app = NSRunningApplication(processIdentifier: pid) {
            app.activate(options: [.activateIgnoringOtherApps])
        }
        // A background wake only needs the existing UI to present the request;
        // a user launch should bring the main window forward.
        if !backgroundWake {
            DistributedNotificationCenter.default().post(
                name: .clavisShowMainWindow,
                object: nil
            )
        }
    }
}
