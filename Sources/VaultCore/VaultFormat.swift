import Core
import Foundation

public enum VaultError: Error, Equatable, CustomStringConvertible {
    case notAVault
    case unsupportedVersion(UInt8)
    /// The structure is damaged: header, payload or records.
    case corrupted(String)
    case wrongSecret
    /// The vault has no wrapper for this unlock method.
    case noWrapper
    /// The last way to unlock the vault cannot be removed.
    case lastWrapper
    case tooLarge(String)
    /// The file did not read back as written (USB stick removed, disk full).
    case verificationFailed

    public var description: String {
        switch self {
        case .notAVault: "This file is not an SShailer vault."
        case .unsupportedVersion(let version): "The vault uses format version \(version), which this version of SShailer cannot read."
        case .corrupted(let what): "The vault file is damaged (\(what)). Restore it from a backup copy."
        case .wrongSecret: "Wrong password or recovery phrase."
        case .noWrapper: "The vault cannot be opened this way: it has no matching wrapper."
        case .lastWrapper: "The last way to unlock the vault cannot be removed. Add another one first."
        case .tooLarge(let what): "The vault \(what) is larger than SShailer accepts."
        case .verificationFailed: "The vault file did not read back as written. Check the USB stick and try again."
        }
    }
}

/// One way to unlock the vault. Every wrapper protects the same random master key, so a wrapper
/// can be added or revoked without re-encrypting the records.
public struct VaultWrapper: Codable, Sendable, Equatable {
    public enum Kind: String, Codable, Sendable {
        /// Password stretched with Argon2id.
        case password
        /// BIP39 24-word phrase (plus optional 25th word) stretched with PBKDF2 and HKDF.
        case mnemonic
    }

    public var type: Kind
    /// Argon2 parameters; nil for a mnemonic wrapper (its KDF is fixed by BIP39).
    public var kdf: KDFParameters?
    public var salt: Data
    public var nonce: Data
    /// The master key encrypted with the key derived from the secret.
    public var wrappedMasterKey: Data
    public var tag: Data
    public var createdAt: Date

    public init(type: Kind, kdf: KDFParameters?, salt: Data, nonce: Data, wrappedMasterKey: Data, tag: Data, createdAt: Date) {
        self.type = type
        self.kdf = kdf
        self.salt = salt
        self.nonce = nonce
        self.wrappedMasterKey = wrappedMasterKey
        self.tag = tag
        self.createdAt = createdAt
    }
}

/// Plaintext file header. Its bytes are the authenticated data of the payload, so any edit to
/// the header (wrappers included) makes the payload fail to open.
public struct VaultHeader: Codable, Sendable, Equatable {
    public var vaultID: UUID
    public var name: String
    public var createdAt: Date
    public var updatedAt: Date
    public var appVersion: String
    public var recordCount: Int
    public var cipher: String
    /// Lamport clock: the highest record clock written by any copy.
    public var clock: UInt64
    public var wrappers: [VaultWrapper]

    public init(vaultID: UUID = UUID(), name: String, createdAt: Date = .now, updatedAt: Date = .now,
                appVersion: String = VaultHeader.currentAppVersion, recordCount: Int = 0, clock: UInt64 = 0,
                wrappers: [VaultWrapper] = []) {
        self.vaultID = vaultID
        self.name = name
        self.createdAt = createdAt
        self.updatedAt = updatedAt
        self.appVersion = appVersion
        self.recordCount = recordCount
        self.cipher = "AES-256-GCM"
        self.clock = clock
        self.wrappers = wrappers
    }

    public static let currentAppVersion = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "dev"
}

/// Version envelope around a typed payload. `body` is a binary plist; `clock` orders copies
/// during a merge, `deletedAt` marks a tombstone.
public struct VaultRecord: Codable, Sendable, Equatable, Identifiable {
    public enum Kind: String, Codable, Sendable {
        case host
        case key
    }

    public var id: UUID
    public var kind: Kind
    public var clock: UInt64
    public var updatedAt: Date
    public var deletedAt: Date?
    public var body: Data

    public init(id: UUID, kind: Kind, clock: UInt64, updatedAt: Date, deletedAt: Date? = nil, body: Data) {
        self.id = id
        self.kind = kind
        self.clock = clock
        self.updatedAt = updatedAt
        self.deletedAt = deletedAt
        self.body = body
    }
}

/// A host profile together with the secrets the app keeps in the Keychain when the host lives
/// in the app instead of a vault.
public struct VaultHost: Codable, Sendable, Equatable {
    public var profile: HostProfile
    public var password: Secret?
    public var keyPassphrase: Secret?

    public init(profile: HostProfile, password: Secret? = nil, keyPassphrase: Secret? = nil) {
        self.profile = profile
        self.password = password
        self.keyPassphrase = keyPassphrase
    }
}

/// A private key (OpenSSH or PKCS#8 PEM) with its passphrase.
public struct VaultKey: Codable, Sendable, Equatable, Identifiable {
    public var id: UUID
    public var name: String
    public var privateKey: Data
    public var passphrase: Secret?
    public var publicKeyLine: String

    public init(id: UUID = UUID(), name: String, privateKey: Data, passphrase: Secret? = nil, publicKeyLine: String) {
        self.id = id
        self.name = name
        self.privateKey = privateKey
        self.passphrase = passphrase
        self.publicKeyLine = publicKeyLine
    }
}
