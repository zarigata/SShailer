import Foundation

/// Marker type for the vault module (implemented in VaultCore).
public enum VaultInfo {
    public static let formatMagic: [UInt8] = Array("SSHVLT\u{1A}".utf8)
    public static let formatVersion: UInt8 = 1
}
