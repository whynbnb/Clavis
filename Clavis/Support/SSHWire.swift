import Foundation

/// Minimal big-endian writer for the SSH wire format (RFC 4251).
struct SSHWriter: Sendable {
    private(set) var data = Data()

    init() {}

    mutating func write(byte: UInt8) {
        data.append(byte)
    }

    mutating func write(bool: Bool) {
        data.append(bool ? 1 : 0)
    }

    mutating func write(uint32: UInt32) {
        var value = uint32.bigEndian
        withUnsafeBytes(of: &value) { data.append(contentsOf: $0) }
    }

    mutating func write(string: Data) {
        write(uint32: UInt32(string.count))
        data.append(string)
    }

    mutating func write(string: String) {
        write(string: Data(string.utf8))
    }

    /// Writes an SSH mpint. SSH mpints are two's-complement, but all values we
    /// emit are non-negative, so a leading zero is enough when the high bit is set.
    mutating func write(mpint value: Data) {
        var bytes = value
        while bytes.count > 1, bytes.first == 0 {
            bytes.removeFirst()
        }
        if bytes.isEmpty {
            write(uint32: 0)
            return
        }
        if bytes[bytes.startIndex] & 0x80 != 0 {
            bytes.insert(0, at: bytes.startIndex)
        }
        write(string: bytes)
    }
}

enum SSHWireError: Error, Equatable {
    case truncated
    case stringTooLarge
}

/// Minimal big-endian reader for the SSH wire format.
struct SSHReader {
    private var data: Data
    private var offset: Int

    init(_ data: Data) {
        self.data = data
        self.offset = data.startIndex
    }

    /// Best-effort wipe of the backing bytes. Call after the reader is no
    /// longer needed when the input may contain private key material.
    mutating func wipe() {
        data.wipe()
    }

    var remaining: Int { data.endIndex - offset }

    private mutating func take(_ count: Int) throws -> Data {
        guard count >= 0, remaining >= count else { throw SSHWireError.truncated }
        let start = offset
        offset += count
        return data.subdata(in: start..<offset)
    }

    mutating func readByte() throws -> UInt8 {
        guard remaining >= 1 else { throw SSHWireError.truncated }
        let byte = data[offset]
        offset += 1
        return byte
    }

    mutating func readBool() throws -> Bool {
        try readByte() != 0
    }

    mutating func readUInt32() throws -> UInt32 {
        let bytes = try take(4)
        return bytes.withUnsafeBytes { $0.loadUnaligned(as: UInt32.self).bigEndian }
    }

    mutating func readUInt64() throws -> UInt64 {
        let bytes = try take(8)
        return bytes.withUnsafeBytes { $0.loadUnaligned(as: UInt64.self).bigEndian }
    }

    mutating func readString() throws -> Data {
        let length = try readUInt32()
        guard length <= 32 * 1024 * 1024 else { throw SSHWireError.stringTooLarge }
        return try take(Int(length))
    }

    /// Reads a fixed number of raw bytes that are not length-prefixed, such as
    /// the authentication tag appended after the OpenSSH private key blob.
    mutating func readRaw(_ count: Int) throws -> Data {
        try take(count)
    }

    mutating func readStringUTF8() throws -> String {
        let data = try readString()
        guard let string = String(data: data, encoding: .utf8) else {
            throw SSHWireError.truncated
        }
        return string
    }
}
