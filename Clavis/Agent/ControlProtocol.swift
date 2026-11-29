import Foundation
import AppKit
import Darwin

/// Newline-delimited JSON over a UNIX socket. The channel is private to the
/// app container (0600) and is used for two things:
///
/// * the background agent process asks the UI to present an approval, and
/// * the UI asks the agent to lock/unlock/reload keys and reports decisions.
struct ControlMessage: Codable, Sendable {
    enum Kind: String, Codable, Sendable {
        case hello
        case status
        case settings
        case reloadKeys
        case signRequest
        case approvalDecision
        case approvalResolved
        case approvalAuthFailed
        case requestEnded
        case lock
        case unlock
        case restartAgent
        case setAgentEnabled
        case keysChanged
        case auditChanged
        case shutdown
    }

    var kind: Kind
    var role: String?
    var pid: Int32?
    var agentRunning: Bool?
    var locked: Bool?
    var request: SignRequest?
    var requestID: UUID?
    var allow: Bool?
    var remember: Bool?
    var pin: Data?
    var detail: String?
    var message: String?
    var enabled: Bool?
    var snapshot: SettingsSnapshot?

    init(
        kind: Kind,
        role: String? = nil,
        pid: Int32? = nil,
        agentRunning: Bool? = nil,
        locked: Bool? = nil,
        request: SignRequest? = nil,
        requestID: UUID? = nil,
        allow: Bool? = nil,
        remember: Bool? = nil,
        pin: Data? = nil,
        detail: String? = nil,
        message: String? = nil,
        enabled: Bool? = nil,
        snapshot: SettingsSnapshot? = nil
    ) {
        self.kind = kind
        self.role = role
        self.pid = pid
        self.agentRunning = agentRunning
        self.locked = locked
        self.request = request
        self.requestID = requestID
        self.allow = allow
        self.remember = remember
        self.pin = pin
        self.detail = detail
        self.message = message
        self.enabled = enabled
        self.snapshot = snapshot
    }
}

enum ControlFraming {
    static let maximumLine = 1_048_576

    static func encode(_ message: ControlMessage) -> Data? {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        guard var data = try? encoder.encode(message) else { return nil }
        data.append(0x0A)
        return data
    }

    static func decode(_ line: Data) -> ControlMessage? {
        guard !line.isEmpty else { return nil }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return try? decoder.decode(ControlMessage.self, from: line)
    }
}

enum UnixSocketAddress {
    static func make(path: String) -> (sockaddr_un, socklen_t)? {
        guard path.utf8.count < 104 else { return nil }
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        withUnsafeMutablePointer(to: &address.sun_path) { pointer in
            pointer.withMemoryRebound(to: CChar.self, capacity: 104) { destination in
                _ = strlcpy(destination, path, 104)
            }
        }
        let length = socklen_t(MemoryLayout<sockaddr_un>.offset(of: \.sun_path)! + path.utf8.count + 1)
        return (address, length)
    }

    static func connect(path: String) -> Int32? {
        guard let (address, length) = make(path: path) else { return nil }
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { return nil }
        _ = fcntl(fd, F_SETFD, FD_CLOEXEC)
        let result = withUnsafePointer(to: address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(fd, $0, length)
            }
        }
        guard result == 0 else {
            close(fd)
            return nil
        }
        return fd
    }

    static func isAlive(path: String) -> Bool {
        guard let fd = connect(path: path) else { return false }
        close(fd)
        return true
    }
}

// MARK: - File-descriptor channel

final class ControlChannel: @unchecked Sendable {
    let fileDescriptor: Int32

    private let queue = DispatchQueue(label: "me.whynbnb.Clavis.control.channel")
    private let onMessage: @Sendable (ControlMessage) -> Void
    private let onClose: @Sendable (Int32) -> Void

    private var source: DispatchSourceRead?
    private var buffer = Data()
    private var closed = false

    init(
        fileDescriptor: Int32,
        onMessage: @escaping @Sendable (ControlMessage) -> Void,
        onClose: @escaping @Sendable (Int32) -> Void
    ) {
        self.fileDescriptor = fileDescriptor
        self.onMessage = onMessage
        self.onClose = onClose
        _ = fcntl(fileDescriptor, F_SETFD, FD_CLOEXEC)
        var one: Int32 = 1
        _ = setsockopt(fileDescriptor, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
        var timeout = timeval(tv_sec: 5, tv_usec: 0)
        _ = setsockopt(fileDescriptor, SOL_SOCKET, SO_SNDTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))

        let readSource = DispatchSource.makeReadSource(fileDescriptor: fileDescriptor, queue: queue)
        readSource.setEventHandler { [weak self] in self?.readAvailable() }
        readSource.setCancelHandler { [fd = fileDescriptor] in Darwin.close(fd) }
        readSource.resume()
        source = readSource
    }

    func send(_ message: ControlMessage) {
        guard let data = ControlFraming.encode(message) else { return }
        queue.async { [weak self] in
            guard let self, !self.closed else { return }
            if !Self.writeAll(fd: self.fileDescriptor, data: data) {
                self.closeOnQueue()
            }
        }
    }

    func close() {
        queue.async { [weak self] in self?.closeOnQueue() }
    }

    private func closeOnQueue() {
        guard !closed else { return }
        closed = true
        source?.cancel()
        source = nil
        onClose(fileDescriptor)
    }

    private func readAvailable() {
        guard !closed else { return }
        var chunk = [UInt8](repeating: 0, count: 32 * 1024)
        let count = read(fileDescriptor, &chunk, chunk.count)
        if count > 0 {
            buffer.append(contentsOf: chunk[0..<count])
            guard buffer.count <= ControlFraming.maximumLine * 8 else {
                closeOnQueue()
                return
            }
            while let newline = buffer.firstIndex(of: 0x0A) {
                let line = buffer[buffer.startIndex..<newline]
                buffer.removeSubrange(buffer.startIndex...newline)
                guard line.count <= ControlFraming.maximumLine else {
                    closeOnQueue()
                    return
                }
                if let message = ControlFraming.decode(Data(line)) {
                    onMessage(message)
                }
            }
        } else if count == 0 {
            closeOnQueue()
        } else if errno != EAGAIN && errno != EINTR {
            closeOnQueue()
        }
    }

    private static func writeAll(fd: Int32, data: Data) -> Bool {
        var written = 0
        return data.withUnsafeBytes { raw -> Bool in
            guard let base = raw.baseAddress else { return true }
            while written < raw.count {
                let result = write(fd, base.advanced(by: written), raw.count - written)
                if result > 0 {
                    written += result
                } else if result < 0 && errno == EINTR {
                    continue
                } else {
                    return false
                }
            }
            return true
        }
    }
}

// MARK: - Server (background process)

final class ControlServer: @unchecked Sendable {
    private static let maxClients = 8

    private let queue = DispatchQueue(label: "me.whynbnb.Clavis.control.server")
    private let socketURL: URL
    private let onMessage: @Sendable (ControlMessage) -> Void
    private let onClientsChanged: @Sendable (Bool) -> Void
    private let onStalePeer: @Sendable () -> Void
    private let stateLock = NSLock()

    private var listenerFD: Int32 = -1
    private var source: DispatchSourceRead?
    private var clients: [Int32: ControlChannel] = [:]

    init(
        socketURL: URL = AppPaths.controlSocketURL,
        onMessage: @escaping @Sendable (ControlMessage) -> Void,
        onClientsChanged: @escaping @Sendable (Bool) -> Void,
        onStalePeer: @escaping @Sendable () -> Void = {}
    ) {
        self.socketURL = socketURL
        self.onMessage = onMessage
        self.onClientsChanged = onClientsChanged
        self.onStalePeer = onStalePeer
    }

    var hasClient: Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return !clients.isEmpty
    }

    func start() throws {
        let path = socketURL.path
        guard let (address, length) = UnixSocketAddress.make(path: path) else {
            throw AgentServerError.socketPathTooLong
        }
        try FileManager.default.createDirectory(
            at: socketURL.deletingLastPathComponent(),
            withIntermediateDirectories: true
        )
        if FileManager.default.fileExists(atPath: path) {
            if UnixSocketAddress.isAlive(path: path) {
                throw AgentServerError.alreadyRunning
            }
            unlink(path)
        }

        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw AgentServerError.system("socket", errno) }
        _ = fcntl(fd, F_SETFD, FD_CLOEXEC)
        var flags = fcntl(fd, F_GETFL)
        flags |= O_NONBLOCK
        _ = fcntl(fd, F_SETFL, flags)

        let bindResult = withUnsafePointer(to: address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(fd, $0, length)
            }
        }
        guard bindResult == 0 else {
            let code = errno
            close(fd)
            throw AgentServerError.system("bind", code)
        }
        chmod(path, 0o600)
        guard listen(fd, 8) == 0 else {
            let code = errno
            close(fd)
            unlink(path)
            throw AgentServerError.system("listen", code)
        }

        let readSource = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
        readSource.setEventHandler { [weak self] in self?.acceptPending() }
        readSource.setCancelHandler { close(fd) }
        readSource.resume()

        stateLock.lock()
        listenerFD = fd
        source = readSource
        stateLock.unlock()
    }

    func stop() {
        stateLock.lock()
        guard listenerFD >= 0 else {
            stateLock.unlock()
            return
        }
        listenerFD = -1
        let source = self.source
        self.source = nil
        let active = Array(clients.values)
        clients.removeAll()
        stateLock.unlock()

        for client in active { client.close() }
        source?.cancel()
        unlink(socketURL.path)
        onClientsChanged(false)
    }

    func send(_ message: ControlMessage) {
        stateLock.lock()
        let active = Array(clients.values)
        stateLock.unlock()
        for client in active { client.send(message) }
    }

    private func acceptPending() {
        stateLock.lock()
        let fd = listenerFD
        stateLock.unlock()
        guard fd >= 0 else { return }

        while true {
            let clientFD = accept(fd, nil, nil)
            if clientFD < 0 {
                let code = errno
                if code == EAGAIN || code == EWOULDBLOCK || code == EINTR { break }
                break
            }
            var uid: uid_t = 0
            var gid: gid_t = 0
            guard getpeereid(clientFD, &uid, &gid) == 0, uid == getuid() else {
                close(clientFD)
                continue
            }
            // Only the Clavis process may drive approvals, settings, and
            // unlock. Comparing the self-declared signing identifier is not
            // enough because a local process can ad-hoc sign with the same
            // identifier; the peer must also run from this app's executable
            // path. See ClientIdentityResolver.isTrustedControlPeer.
            let identity = ClientIdentityResolver.resolve(fileDescriptor: clientFD)
            guard ClientIdentityResolver.isTrustedControlPeer(identity) else {
                // A different copy of the same app (for example after an
                // update or a move) cannot talk to this agent. Let the daemon
                // step aside so the new copy can start its own agent instead
                // of leaving the UI without a working control channel.
                if ClientIdentityResolver.looksLikeStaleClavisPeer(identity) {
                    onStalePeer()
                }
                ClavisLog.agent.error("Rejected untrusted control connection: path=\(identity?.executablePath ?? "nil", privacy: .public) id=\(identity?.signingIdentifier ?? "nil", privacy: .public) hash=\(identity?.codeHash?.count ?? -1)")
                close(clientFD)
                continue
            }
            // Re-check capacity/listener per socket. One accept wake-up can
            // drain a whole backlog, and `stop()` may have run concurrently.
            stateLock.lock()
            let stillListening = listenerFD == fd
            let atCapacity = clients.count >= Self.maxClients
            stateLock.unlock()
            if !stillListening {
                close(clientFD)
                return
            }
            if atCapacity {
                close(clientFD)
                continue
            }
            let channel = ControlChannel(
                fileDescriptor: clientFD,
                onMessage: { [weak self] message in
                    self?.onMessage(message)
                },
                onClose: { [weak self] descriptor in
                    self?.remove(descriptor)
                }
            )
            stateLock.lock()
            guard listenerFD == fd else {
                stateLock.unlock()
                channel.close()
                return
            }
            clients[clientFD] = channel
            let connected = !clients.isEmpty
            stateLock.unlock()
            if connected { onClientsChanged(true) }
        }
    }

    private func remove(_ descriptor: Int32) {
        stateLock.lock()
        clients.removeValue(forKey: descriptor)
        let connected = !clients.isEmpty
        stateLock.unlock()
        onClientsChanged(connected)
    }
}

// MARK: - Client (UI process)

@MainActor
@Observable
final class ControlClient {
    private(set) var connected = false
    private(set) var lastError: String?

    @ObservationIgnored var onMessage: (@MainActor (ControlMessage) -> Void)?
    @ObservationIgnored var onConnect: (@MainActor () -> Void)?
    @ObservationIgnored var onDisconnect: (@MainActor () -> Void)?
    @ObservationIgnored private var channel: ControlChannel?
    @ObservationIgnored private var channelToken: UUID?
    @ObservationIgnored private var reconnectTask: Task<Void, Never>?
    @ObservationIgnored private var autoReconnect = false
    @ObservationIgnored private var handshakeContinuation: CheckedContinuation<Bool, Never>?
    @ObservationIgnored private var handshakeTimeout: Task<Void, Never>?

    init() {}

    @discardableResult
    func connect(timeout: TimeInterval = 3) async -> Bool {
        autoReconnect = false
        disconnect(reconnect: false)
        let deadline = Date().addingTimeInterval(max(timeout, 0.1))
        while Date() < deadline {
            if open() {
                let remaining = max(deadline.timeIntervalSinceNow, 0.2)
                if await waitForHandshake(timeout: min(1.2, remaining)) {
                    connected = true
                    lastError = nil
                    autoReconnect = true
                    onConnect?()
                    return true
                }
                closeChannel()
            }
            try? await Task.sleep(nanoseconds: 150_000_000)
        }
        connected = false
        lastError = L10n.t("后台 Agent 未运行。")
        return false
    }

    /// Keep trying to reach the daemon in the background (used after an
    /// in-process fallback; the UI hands over as soon as it connects).
    func beginReconnecting() {
        autoReconnect = true
        if !connected {
            startReconnect()
        }
    }

    func disconnect(reconnect: Bool) {
        autoReconnect = reconnect
        reconnectTask?.cancel()
        reconnectTask = nil
        resolveHandshake(false)
        closeChannel()
        if connected {
            connected = false
        }
        if reconnect {
            startReconnect()
        }
    }

    /// Returns false when there is no live control channel. The message is
    /// dropped in that case; callers that change security state should surface
    /// the failure instead of assuming the daemon received it.
    @discardableResult
    func send(_ message: ControlMessage) -> Bool {
        guard let channel else { return false }
        channel.send(message)
        return true
    }

    private func open() -> Bool {
        guard let fd = UnixSocketAddress.connect(path: AppPaths.controlSocketURL.path) else {
            return false
        }
        var flags = fcntl(fd, F_GETFL)
        flags |= O_NONBLOCK
        _ = fcntl(fd, F_SETFL, flags)
        let token = UUID()
        let channel = ControlChannel(
            fileDescriptor: fd,
            onMessage: { [weak self] message in
                Task { @MainActor in
                    guard let self, self.channelToken == token else { return }
                    // The daemon answers `.hello` with `.status`; that is our
                    // proof that the peer actually accepted the connection
                    // instead of closing an untrusted socket.
                    self.resolveHandshake(true)
                    self.onMessage?(message)
                }
            },
            onClose: { [weak self] _ in
                Task { @MainActor in
                    guard let self, self.channelToken == token else { return }
                    let wasConnected = self.connected
                    self.channel = nil
                    self.channelToken = nil
                    self.connected = false
                    self.resolveHandshake(false)
                    if wasConnected {
                        self.onDisconnect?()
                    }
                    // Do not start a second reconnect loop from a rejected
                    // handshake; the loop that owns this attempt will retry.
                    if wasConnected, self.autoReconnect, self.reconnectTask == nil {
                        self.startReconnect()
                    }
                }
            }
        )
        self.channel = channel
        self.channelToken = token
        return true
    }

    private func closeChannel() {
        channelToken = nil
        channel?.close()
        channel = nil
    }

    private func waitForHandshake(timeout: TimeInterval) async -> Bool {
        await withCheckedContinuation { continuation in
            handshakeContinuation = continuation
            handshakeTimeout = Task { @MainActor [weak self] in
                try? await Task.sleep(nanoseconds: UInt64(max(timeout, 0.2) * 1_000_000_000))
                guard !Task.isCancelled else { return }
                self?.resolveHandshake(false)
            }
            send(ControlMessage(kind: .hello, role: "ui", pid: getpid()))
        }
    }

    private func resolveHandshake(_ success: Bool) {
        handshakeTimeout?.cancel()
        handshakeTimeout = nil
        guard let continuation = handshakeContinuation else { return }
        handshakeContinuation = nil
        continuation.resume(returning: success)
    }

    private func startReconnect() {
        reconnectTask?.cancel()
        reconnectTask = Task { [weak self] in
            var delay: UInt64 = 1_000_000_000
            while !Task.isCancelled {
                do {
                    try await Task.sleep(nanoseconds: delay)
                } catch {
                    return
                }
                guard let self, !self.connected else {
                    self?.reconnectTask = nil
                    return
                }
                if self.open(), await self.waitForHandshake(timeout: 1.0) {
                    self.connected = true
                    self.autoReconnect = true
                    self.reconnectTask = nil
                    self.onConnect?()
                    return
                }
                self.closeChannel()
                delay = min(delay * 2, 5_000_000_000)
            }
        }
    }
}

// MARK: - Daemon launcher (UI process)

enum DebuggerCheck {
    /// A sandboxed process spawned as a child of a debugged app can abort in
    /// libsecinit before `main`. Under a debugger we therefore prefer a
    /// LaunchServices instance (a normal sandbox) and fall back to the
    /// in-process agent instead of spawning a child.
    static var isBeingDebugged: Bool {
        let environment = ProcessInfo.processInfo.environment
        if environment["__XCODE_BUILT_PRODUCTS_DIR_PATHS"] != nil { return true }
        if environment["DYLD_INSERT_LIBRARIES"]?.contains("Xcode") == true { return true }
        var info = kinfo_proc()
        var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()]
        var size = MemoryLayout<kinfo_proc>.stride
        let result = sysctl(&mib, u_int(mib.count), &info, &size, nil, 0)
        return result == 0 && (info.kp_proc.p_flag & P_TRACED) != 0
    }
}

enum DaemonLauncher {
    static func isRunning() -> Bool {
        UnixSocketAddress.isAlive(path: AppPaths.controlSocketURL.path)
    }

    /// A daemon from another copy or build of Clavis can hold the control and
    /// agent sockets. It has the same bundle identifier, so it is safe to ask
    /// it to stop and let the current app start its own agent. Only same-user
    /// Clavis processes are eligible, and a daemon running from this exact
    /// executable path is left alone.
    @discardableResult
    static func retireStaleDaemonIfNeeded() -> Bool {
        guard let pid = daemonPID(), pid != getpid() else {
            ClavisLog.agent.info("retire: no daemon pid file")
            return false
        }
        guard let rawPath = ClientIdentityResolver.executablePath(pid: pid) else {
            ClavisLog.agent.info("retire: no executable path for \(pid)")
            return false
        }
        let peerPath = URL(fileURLWithPath: rawPath)
            .resolvingSymlinksInPath()
            .standardizedFileURL
            .path
        guard peerPath.hasSuffix("/Contents/MacOS/Clavis"),
              let ownPath = Bundle.main.executableURL?
                .resolvingSymlinksInPath()
                .standardizedFileURL
                .path,
              peerPath != ownPath else {
            ClavisLog.agent.info("retire: skip pid=\(pid) path=\(peerPath, privacy: .public)")
            return false
        }
        // If the signature can be read, make sure this is really a copy of
        // Clavis and not an unrelated process that happens to use the name.
        if let identity = ClientIdentityResolver.resolve(pid: pid),
           let signing = identity.signingIdentifier,
           signing != Bundle.main.bundleIdentifier {
            ClavisLog.agent.info("retire: wrong signing id \(signing, privacy: .public)")
            return false
        }
        kill(pid, SIGTERM)
        ClavisLog.agent.info("Asked stale agent daemon \(pid) to stop")
        return true
    }

    /// Wait for the stale daemon to release the sockets before launching a
    /// replacement. The old process also retires itself when it rejects the
    /// control handshake, but that happens slightly after the connect attempt.
    static func waitUntilStopped(timeout: TimeInterval) async {
        let deadline = Date().addingTimeInterval(max(timeout, 0))
        while Date() < deadline {
            if !isRunning() { return }
            try? await Task.sleep(nanoseconds: 100_000_000)
        }
    }

    /// Ask the running daemon to stop without the control channel. Used by
    /// “完全退出” while the channel is reconnecting: the daemon is our own
    /// child / same-user Clavis process, so SIGTERM is enough.
    static func requestShutdown() {
        guard let pid = daemonPID(), pid != getpid() else { return }
        if let rawPath = ClientIdentityResolver.executablePath(pid: pid) {
            let path = URL(fileURLWithPath: rawPath)
                .resolvingSymlinksInPath()
                .standardizedFileURL
                .path
            guard path.hasSuffix("/Contents/MacOS/Clavis") else {
                ClavisLog.agent.error("Refusing to stop non-Clavis process \(pid)")
                return
            }
            if let identity = ClientIdentityResolver.resolve(pid: pid),
               let signing = identity.signingIdentifier,
               signing != Bundle.main.bundleIdentifier {
                ClavisLog.agent.error("Refusing to stop process \(pid) with signing id \(signing, privacy: .public)")
                return
            }
        } else {
            // Without a readable executable path we cannot verify the pid.
            return
        }
        if kill(pid, SIGTERM) != 0 {
            ClavisLog.agent.error("Could not stop agent daemon \(pid): errno \(errno)")
        }
    }

    static func daemonPID() -> pid_t? {
        guard let text = try? String(contentsOf: AppPaths.daemonPIDURL, encoding: .utf8),
              let pid = pid_t(text.trimmingCharacters(in: .whitespacesAndNewlines)),
              pid > 0 else { return nil }
        if kill(pid, 0) != 0, errno == ESRCH {
            try? FileManager.default.removeItem(at: AppPaths.daemonPIDURL)
            return nil
        }
        return pid
    }

    /// Starts the background agent as a detached child of this process. The
    /// child keeps running if the UI quits, which is what makes the agent
    /// independent of the window and menu bar.
    ///
    /// A sandboxed child of a debugged process can abort in libsecinit before
    /// `main` (`SYSCALL_SET_USERLAND_PROFILE`). While a debugger is attached we
    /// therefore leave the agent in-process instead of spawning a child.
    @discardableResult
    static func ensureRunning() -> Bool {
        if isRunning() { return true }
        guard !DebuggerCheck.isBeingDebugged else { return false }
        guard let executable = Bundle.main.executableURL else { return false }
        let process = Process()
        process.executableURL = executable
        process.arguments = ["--agent-daemon"]
        var environment = ProcessInfo.processInfo.environment
        environment["CLAVIS_DAEMON"] = "1"
        process.environment = environment
        process.standardInput = FileHandle.nullDevice
        if let log = daemonLogHandle() {
            process.standardOutput = log
            process.standardError = log
        } else {
            process.standardOutput = FileHandle.nullDevice
            process.standardError = FileHandle.nullDevice
        }
        do {
            try process.run()
            return true
        } catch {
            ClavisLog.agent.error("Failed to launch agent daemon: \(error.localizedDescription, privacy: .public)")
            return false
        }
    }

    private static func daemonLogHandle() -> FileHandle? {
        #if DEBUG
        let url = AppPaths.supportDirectory.appendingPathComponent("agent-daemon.log")
        if !FileManager.default.fileExists(atPath: url.path) {
            FileManager.default.createFile(atPath: url.path, contents: nil, attributes: [.posixPermissions: 0o600])
        }
        let handle = try? FileHandle(forWritingTo: url)
        _ = try? handle?.seekToEnd()
        return handle
        #else
        return nil
        #endif
    }
}
