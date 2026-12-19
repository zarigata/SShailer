import Foundation

/// Malformed SSH wire data (RFC 4251 §5).
public struct SSHWireError: Error, CustomStringConvertible, Equatable {
    public let detail: String
    public static let truncated = SSHWireError(detail: "truncated message")
    public static let overlongString = SSHWireError(detail: "string runs past the end")
    public var description: String { "malformed SSH data: \(detail)" }
}

// MARK: - SSH wire encoding (RFC 4251 §5)

extension Data {
    /// Appends an RFC 4251 string: uint32 length followed by the bytes.
    public mutating func appendSSHString(_ bytes: Data) {
        Swift.withUnsafeBytes(of: UInt32(bytes.count).bigEndian) { append(contentsOf: $0) }
        append(bytes)
    }

    public mutating func appendSSHString(_ text: String) { appendSSHString(Data(text.utf8)) }

    /// Appends an RFC 4251 mpint: unsigned big-endian, no leading zeros, 0x00 in front when the high bit is set.
    public mutating func appendSSHMPInt(_ integer: Data) {
        var bytes = Data(integer.drop { $0 == 0 })
        if let first = bytes.first, first & 0x80 != 0 { bytes.insert(0x00, at: 0) }
        appendSSHString(bytes)
    }

    /// First string of a public key blob: the algorithm name, e.g. "ecdsa-sha2-nistp256".
    public var sshAlgorithmName: String? {
        var reader = SSHWireReader(self)
        return (try? reader.string()).flatMap { String(data: $0, encoding: .utf8) }
    }
}

/// Field-by-field reader for SSH wire messages; every read throws instead of running past the end.
public struct SSHWireReader {
    private let bytes: [UInt8]
    private var offset = 0
    /// True once every byte has been read.
    public var isAtEnd: Bool { offset == bytes.count }

    public init(_ data: Data) { bytes = Array(data) }

    public mutating func byte() throws -> UInt8 {
        guard offset < bytes.count else { throw SSHWireError.truncated }
        defer { offset += 1 }
        return bytes[offset]
    }

    public mutating func uint32() throws -> UInt32 {
        guard offset + 4 <= bytes.count else { throw SSHWireError.truncated }
        defer { offset += 4 }
        return UInt32(bytes[offset]) << 24 | UInt32(bytes[offset + 1]) << 16 | UInt32(bytes[offset + 2]) << 8 | UInt32(bytes[offset + 3])
    }

    public mutating func string() throws -> Data {
        let length = Int(try uint32())
        guard offset + length <= bytes.count else { throw SSHWireError.overlongString }
        defer { offset += length }
        return Data(bytes[offset..<offset + length])
    }

    /// Everything not yet read.
    public mutating func rest() -> Data {
        defer { offset = bytes.count }
        return Data(bytes[offset...])
    }
}
