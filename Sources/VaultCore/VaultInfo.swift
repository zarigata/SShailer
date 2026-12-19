import Foundation

/// Format constants and size limits of the `.ssvlt` file (implemented in VaultCore).
public enum VaultInfo {
    public static let formatMagic: [UInt8] = Array("SSHVLT\u{1A}".utf8)
    public static let formatVersion: UInt8 = 1
    /// Largest payload (encrypted records) ever read or written.
    public static let maxPayloadBytes = 64 * 1024 * 1024
    /// Largest whole file: payload, the 64 KiB header format maximum and the 12 prefix bytes.
    public static let maxFileBytes = maxPayloadBytes + 65_536 + 12
}
