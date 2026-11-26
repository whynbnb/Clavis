import Foundation
import Darwin

/// Small, explicit holder for secret bytes. Uses mlock when possible and wipes
/// the allocation on deinit. Callers should still keep the lifetime short.
final class SecureBytes: @unchecked Sendable {
    private let pointer: UnsafeMutableRawPointer
    let count: Int

    init(_ data: Data) {
        count = max(data.count, 1)
        pointer = UnsafeMutableRawPointer.allocate(byteCount: count, alignment: 1)
        pointer.initializeMemory(as: UInt8.self, repeating: 0, count: count)
        if !data.isEmpty {
            data.copyBytes(to: pointer.assumingMemoryBound(to: UInt8.self), count: data.count)
        }
        _ = mlock(pointer, count)
    }

    convenience init(utf8 string: String) {
        self.init(Data(string.utf8))
    }

    deinit {
        _ = memset_s(pointer, count, 0, count)
        _ = munlock(pointer, count)
        pointer.deallocate()
    }

    var data: Data {
        Data(bytes: pointer, count: count)
    }

    func withUnsafeBytes<R>(_ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R {
        try body(UnsafeRawBufferPointer(start: pointer, count: count))
    }
}

extension Data {
    /// Best-effort wipe for transient copies. Swift may still have copied the
    /// buffer elsewhere, so never treat this as a guarantee.
    mutating func wipe() {
        guard !isEmpty else { return }
        withUnsafeMutableBytes { raw in
            guard let base = raw.baseAddress else { return }
            _ = memset_s(base, raw.count, 0, raw.count)
        }
        removeAll(keepingCapacity: false)
    }
}
