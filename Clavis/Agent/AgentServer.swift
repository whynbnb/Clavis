import Foundation
import Darwin

enum AgentServerError: LocalizedError {
    case alreadyRunning
    case socketPathTooLong
    case system(String, Int32)

    var errorDescription: String? {
        switch self {
        case .alreadyRunning:
            return L10n.t("另一个 Clavis agent 正在使用这个 socket。")
        case .socketPathTooLong:
            return L10n.t("socket 路径超过系统上限（104 字节）。")
        case let .system(operation, code):
            return L10n.t("%@ 失败：%@ (%@)", operation, String(cString: strerror(code)), String(code))
        }
    }
}

typealias AgentRequestHandler = @Sendable (AgentRequest, ClientIdentity) async -> Data

final class AgentServer: @unchecked Sendable {
    private let socketURL: URL
    private let handler: AgentRequestHandler
    private let acceptQueue = DispatchQueue(label: "me.whynbnb.Clavis.agent.accept")
    private let stateLock = NSLock()

    private var listenerFD: Int32 = -1
    private var source: DispatchSourceRead?
    private var connections: [Int32: AgentConnection] = [:]
    private var running = false
    private var boundInode: SocketFileIdentity?

    private let maxConnections = 32

    init(socketURL: URL = AppPaths.socketURL, handler: @escaping AgentRequestHandler) {
        self.socketURL = socketURL
        self.handler = handler
    }

    var isRunning: Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return running
    }

    var connectionCount: Int {
        stateLock.lock()
        defer { stateLock.unlock() }
        return connections.count
    }

    func start() throws {
        try SocketPathGuard.withLock(at: SocketPathGuard.lockURL(for: socketURL)) {
            try startLocked()
        }
    }

    private func startLocked() throws {
        stateLock.lock()
        if running {
            stateLock.unlock()
            return
        }
        stateLock.unlock()

        let path = socketURL.path
        guard path.utf8.count < 104 else { throw AgentServerError.socketPathTooLong }
        try FileManager.default.createDirectory(
            at: socketURL.deletingLastPathComponent(),
            withIntermediateDirectories: true
        )

        // Refuse to steal a live socket. A stale socket fails connect() and is
        // safe to unlink. The file lock serializes this check across processes.
        if FileManager.default.fileExists(atPath: path) {
            if canConnect(to: path) {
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

        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        withUnsafeMutablePointer(to: &address.sun_path) { pointer in
            pointer.withMemoryRebound(to: CChar.self, capacity: 104) { destination in
                _ = strlcpy(destination, path, 104)
            }
        }
        let length = socklen_t(MemoryLayout<sockaddr_un>.offset(of: \.sun_path)! + path.utf8.count + 1)
        let bindResult = withUnsafePointer(to: &address) { pointer in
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
        guard listen(fd, 16) == 0 else {
            let code = errno
            close(fd)
            unlink(path)
            throw AgentServerError.system("listen", code)
        }
        boundInode = SocketPathGuard.identity(atPath: path)

        let readSource = DispatchSource.makeReadSource(fileDescriptor: fd, queue: acceptQueue)
        readSource.setEventHandler { [weak self] in
            self?.acceptPending()
        }
        readSource.setCancelHandler {
            close(fd)
        }

        stateLock.lock()
        listenerFD = fd
        source = readSource
        running = true
        stateLock.unlock()
        readSource.resume()
        ClavisLog.agent.info("Agent listening at \(path, privacy: .public)")
    }

    func stop() {
        stateLock.lock()
        guard running else {
            stateLock.unlock()
            return
        }
        running = false
        listenerFD = -1
        let source = self.source
        self.source = nil
        let active = Array(connections.values)
        connections.removeAll()
        stateLock.unlock()

        for connection in active {
            connection.close()
        }
        source?.cancel()
        SocketPathGuard.unlinkIfOwned(
            path: socketURL.path,
            identity: boundInode,
            lockURL: SocketPathGuard.lockURL(for: socketURL)
        )
        boundInode = nil
        ClavisLog.agent.info("Agent stopped")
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
                ClavisLog.agent.error("accept failed: \(code)")
                break
            }
            _ = fcntl(clientFD, F_SETFD, FD_CLOEXEC)
            var one: Int32 = 1
            _ = setsockopt(clientFD, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
            var timeout = timeval(tv_sec: 10, tv_usec: 0)
            _ = setsockopt(clientFD, SOL_SOCKET, SO_SNDTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))

            // Re-check per accepted socket: one accept wake-up can drain a
            // whole backlog, and a batch must not push us past the cap.
            stateLock.lock()
            let stillListening = running && listenerFD == fd
            let atCapacity = connections.count >= maxConnections
            stateLock.unlock()
            if !stillListening {
                close(clientFD)
                return
            }
            if atCapacity {
                close(clientFD)
                continue
            }
            guard let client = ClientIdentityResolver.resolve(fileDescriptor: clientFD) else {
                close(clientFD)
                continue
            }

            let connection = AgentConnection(
                fileDescriptor: clientFD,
                client: client,
                handler: handler,
                onClose: { [weak self] descriptor in
                    self?.removeConnection(descriptor)
                }
            )
            stateLock.lock()
            let canInsert = running && listenerFD == fd && connections.count < maxConnections
            if canInsert {
                connections[clientFD] = connection
            }
            stateLock.unlock()
            guard canInsert else {
                close(clientFD)
                return
            }
            connection.start()
        }
    }

    private func removeConnection(_ descriptor: Int32) {
        stateLock.lock()
        connections.removeValue(forKey: descriptor)
        stateLock.unlock()
    }

    private func canConnect(to path: String) -> Bool {
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { return false }
        defer { close(fd) }
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        withUnsafeMutablePointer(to: &address.sun_path) { pointer in
            pointer.withMemoryRebound(to: CChar.self, capacity: 104) { destination in
                _ = strlcpy(destination, path, 104)
            }
        }
        let length = socklen_t(MemoryLayout<sockaddr_un>.offset(of: \.sun_path)! + path.utf8.count + 1)
        return withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(fd, $0, length)
            }
        } == 0
    }
}

// MARK: - Per-connection framing

private final class AgentConnection: @unchecked Sendable {
    private let fd: Int32
    private let client: ClientIdentity
    private let handler: AgentRequestHandler
    private let onClose: @Sendable (Int32) -> Void
    private let queue = DispatchQueue(label: "me.whynbnb.Clavis.agent.connection")
    private let idleTimeout: TimeInterval = 600

    private var source: DispatchSourceRead?
    private var timer: DispatchSourceTimer?
    private var buffer = Data()
    private var pending: [Data] = []
    private var processing = false
    private var closed = false
    private var lastActivity = Date()
    /// The handler currently waiting for approval/signing. Cancelling it lets
    /// the approval centers drop the panel as soon as the SSH client leaves.
    private var handlerTask: Task<Void, Never>?

    init(
        fileDescriptor: Int32,
        client: ClientIdentity,
        handler: @escaping AgentRequestHandler,
        onClose: @escaping @Sendable (Int32) -> Void
    ) {
        self.fd = fileDescriptor
        self.client = client
        self.handler = handler
        self.onClose = onClose
    }

    func start() {
        let readSource = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
        readSource.setEventHandler { [weak self] in
            self?.readAvailable()
        }
        readSource.setCancelHandler { [fd] in
            Darwin.close(fd)
        }
        readSource.resume()
        source = readSource

        let idleTimer = DispatchSource.makeTimerSource(queue: queue)
        idleTimer.schedule(deadline: .now() + 30, repeating: 30, leeway: .seconds(5))
        idleTimer.setEventHandler { [weak self] in
            guard let self else { return }
            if Date().timeIntervalSince(self.lastActivity) > self.idleTimeout {
                self.close()
            }
        }
        idleTimer.resume()
        timer = idleTimer
    }

    func close() {
        queue.async { [weak self] in
            self?.closeOnQueue()
        }
    }

    private func closeOnQueue() {
        guard !closed else { return }
        closed = true
        source?.cancel()
        source = nil
        timer?.cancel()
        timer = nil
        pending.removeAll()
        buffer.removeAll(keepingCapacity: false)
        handlerTask?.cancel()
        handlerTask = nil
        onClose(fd)
    }

    private func readAvailable() {
        guard !closed else { return }
        var chunk = [UInt8](repeating: 0, count: 64 * 1024)
        let count = read(fd, &chunk, chunk.count)
        if count > 0 {
            lastActivity = Date()
            buffer.append(contentsOf: chunk[0..<count])
            parseFrames()
        } else if count == 0 {
            close()
        } else if errno != EAGAIN && errno != EINTR {
            close()
        }
    }

    private func parseFrames() {
        while buffer.count >= 4 {
            let start = buffer.startIndex
            let length = (UInt32(buffer[start]) << 24)
                | (UInt32(buffer[start + 1]) << 16)
                | (UInt32(buffer[start + 2]) << 8)
                | UInt32(buffer[start + 3])
            guard length > 0, length <= UInt32(AgentProtocol.maxMessageSize) else {
                close()
                return
            }
            let total = 4 + Int(length)
            guard buffer.count >= total else { return }
            let payload = buffer.subdata(in: start + 4..<start + total)
            buffer.removeFirst(total)
            enqueue(payload)
        }
    }

    private func enqueue(_ payload: Data) {
        if pending.count >= 32 {
            close()
            return
        }
        pending.append(payload)
        if !processing {
            processing = true
            processNext()
        }
    }

    private func processNext() {
        guard !closed else { return }
        guard !pending.isEmpty else {
            processing = false
            return
        }
        let payload = pending.removeFirst()
        let handler = self.handler
        let client = self.client
        let queue = self.queue

        // Do not retain the connection for the whole handler await. If the
        // client disconnects and the connection is closed, the pending task
        // must not keep the socket/connection state alive until the handler
        // (for example LocalAuthentication) finally returns.
        handlerTask = Task { [weak self] in
            let response: Data
            do {
                let request = try AgentProtocol.parse(payload)
                response = await handler(request, client)
            } catch {
                ClavisLog.agent.error("Malformed agent request: \(String(describing: error), privacy: .public)")
                response = AgentProtocol.failure
            }
            queue.async { [weak self] in
                guard let self else { return }
                self.handlerTask = nil
                guard !self.closed else { return }
                self.lastActivity = Date()
                if self.writeAll(AgentConnection.frame(response)) {
                    self.processNext()
                }
            }
        }
    }

    private static func frame(_ payload: Data) -> Data {
        var data = Data()
        let length = UInt32(payload.count).bigEndian
        withUnsafeBytes(of: length) { data.append(contentsOf: $0) }
        data.append(payload)
        return data
    }

    @discardableResult
    private func writeAll(_ data: Data) -> Bool {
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
                    close()
                    return false
                }
            }
            return true
        }
    }
}
