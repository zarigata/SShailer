import Foundation
import CryptoKit
import libssh2

/// A server host key captured during the handshake, before any credential is sent.
public struct HostKey: Sendable, Hashable, CustomStringConvertible {
    /// OpenSSH algorithm name, e.g. "ssh-ed25519", "rsa-sha2-512", "ecdsa-sha2-nistp256".
    public let algorithm: String
    /// Raw SSH public key blob (wire format).
    public let blob: Data

    public init(algorithm: String, blob: Data) {
        self.algorithm = algorithm
        self.blob = blob
    }

    /// `SHA256:` + unpadded base64 of the SHA-256 digest of the blob — identical to OpenSSH's format.
    public var fingerprint: String {
        let digest = SHA256.hash(data: blob)
        return "SHA256:" + Data(digest).base64EncodedString().replacingOccurrences(of: "=", with: "")
    }

    public var description: String { "\(algorithm) \(fingerprint)" }

    /// Maps libssh2's `LIBSSH2_HOSTKEY_TYPE_*` to OpenSSH algorithm names.
    static func algorithmName(forType type: Int32) -> String {
        switch type {
        case LIBSSH2_HOSTKEY_TYPE_RSA: return "ssh-rsa"
        case LIBSSH2_HOSTKEY_TYPE_DSS: return "ssh-dss"
        case LIBSSH2_HOSTKEY_TYPE_ECDSA_256: return "ecdsa-sha2-nistp256"
        case LIBSSH2_HOSTKEY_TYPE_ECDSA_384: return "ecdsa-sha2-nistp384"
        case LIBSSH2_HOSTKEY_TYPE_ECDSA_521: return "ecdsa-sha2-nistp521"
        case LIBSSH2_HOSTKEY_TYPE_ED25519: return "ssh-ed25519"
        default: return "unknown(\(type))"
        }
    }

    /// libssh2 known-hosts "key type" bits for this key (required when writing `known_hosts`).
    var knownHostKeyType: Int32 {
        switch algorithm {
        case "ssh-rsa", "rsa-sha2-256", "rsa-sha2-512": return LIBSSH2_KNOWNHOST_KEY_SSHRSA
        case "ssh-dss": return LIBSSH2_KNOWNHOST_KEY_SSHDSS
        case "ecdsa-sha2-nistp256": return LIBSSH2_KNOWNHOST_KEY_ECDSA_256
        case "ecdsa-sha2-nistp384": return LIBSSH2_KNOWNHOST_KEY_ECDSA_384
        case "ecdsa-sha2-nistp521": return LIBSSH2_KNOWNHOST_KEY_ECDSA_521
        case "ssh-ed25519": return LIBSSH2_KNOWNHOST_KEY_ED25519
        default: return LIBSSH2_KNOWNHOST_KEY_UNKNOWN
        }
    }
}

/// Decides whether a server's host key is trusted. Called after the handshake and before authentication.
public protocol HostKeyVerifier: Sendable {
    func verify(host: String, port: Int, key: HostKey) async -> Bool
}

/// Accepts every host key. Testing only — the app never uses this as a default.
public struct AcceptAllHostKeyVerifier: HostKeyVerifier {
    public init() {}
    public func verify(host: String, port: Int, key: HostKey) async -> Bool { true }
}

/// Always rejects. Useful as a safe default until a real verifier is wired up.
public struct RejectAllHostKeyVerifier: HostKeyVerifier {
    public init() {}
    public func verify(host: String, port: Int, key: HostKey) async -> Bool { false }
}

/// Thread-safe access to an OpenSSH `known_hosts` file through libssh2's known-hosts API.
public final class KnownHostsStore: @unchecked Sendable {
    public enum Match: Sendable, Equatable { case match, mismatch, notFound }

    public let path: String
    private let lock = NSLock()
    private var store: OpaquePointer?
    private var session: OpaquePointer?

    /// `path` defaults to `~/.ssh/known_hosts`.
    public init(path: String = NSHomeDirectory() + "/.ssh/known_hosts") {
        self.path = path
        LibSSH2.warmUp()
        // libssh2's known-hosts API only uses the session for its allocator.
        session = libssh2_session_init_ex(nil, nil, nil, nil)
        store = libssh2_knownhost_init(session)
        if let store {
            libssh2_knownhost_readfile(store, path, LIBSSH2_KNOWNHOST_FILE_OPENSSH)
        }
    }

    deinit {
        if let store { libssh2_knownhost_free(store) }
        if let session { libssh2_session_free(session) }
    }

    private static let baseTypeMask: Int32 = LIBSSH2_KNOWNHOST_TYPE_PLAIN | LIBSSH2_KNOWNHOST_KEYENC_RAW

    /// Mask describing a raw key blob of a given type for libssh2's known-hosts API.
    private static func typeMask(for key: HostKey) -> Int32 {
        baseTypeMask | key.knownHostKeyType
    }

    /// `[host]:port` form for non-standard ports, as OpenSSH writes it.
    private static func hostSpec(_ host: String, _ port: Int) -> String {
        port == 22 ? host : "[\(host)]:\(port)"
    }

    public func check(host: String, port: Int, key: HostKey) -> Match {
        lock.lock(); defer { lock.unlock() }
        guard let store else { return .notFound }
        var entry: UnsafeMutablePointer<libssh2_knownhost>?
        let mask = Self.typeMask(for: key)
        let rc = key.blob.withUnsafeBytes { raw in
            libssh2_knownhost_checkp(store, host, Int32(port),
                                     raw.bindMemory(to: CChar.self).baseAddress, raw.count,
                                     mask, &entry)
        }
        switch rc {
        case LIBSSH2_KNOWNHOST_CHECK_MATCH: return .match
        case LIBSSH2_KNOWNHOST_CHECK_MISMATCH: return .mismatch
        default: return .notFound
        }
    }

    /// Adds the host/key pair (replacing a different key for the same host) and writes the file.
    public func add(host: String, port: Int, key: HostKey, comment: String? = nil) {
        lock.lock(); defer { lock.unlock() }
        guard let store else { return }
        var entry: UnsafeMutablePointer<libssh2_knownhost>?
        let mask = Self.typeMask(for: key)
        key.blob.withUnsafeBytes { raw in
            _ = libssh2_knownhost_addc(store, Self.hostSpec(host, port), nil,
                                       raw.bindMemory(to: CChar.self).baseAddress, raw.count,
                                       comment, comment?.utf8.count ?? 0,
                                       mask, &entry)
        }
        libssh2_knownhost_writefile(store, path, LIBSSH2_KNOWNHOST_FILE_OPENSSH)
    }

    /// Removes every stored entry for `host` (any key) and writes the file.
    public func remove(host: String, port: Int) {
        lock.lock(); defer { lock.unlock() }
        guard let store else { return }
        let spec = Self.hostSpec(host, port)
        // Deleting invalidates the cursor, so restart the scan after each removal.
        var removed = true
        while removed {
            removed = false
            var entry: UnsafeMutablePointer<libssh2_knownhost>?
            var previous: UnsafeMutablePointer<libssh2_knownhost>? = nil
            while libssh2_knownhost_get(store, &entry, previous) == 0, let entry {
                if let name = entry.pointee.name, String(cString: name) == spec {
                    libssh2_knownhost_del(store, entry)
                    removed = true
                    break
                }
                previous = entry
            }
        }
        libssh2_knownhost_writefile(store, path, LIBSSH2_KNOWNHOST_FILE_OPENSSH)
    }

    /// Number of entries currently loaded.
    public var count: Int {
        lock.lock(); defer { lock.unlock() }
        guard let store else { return 0 }
        var entry: UnsafeMutablePointer<libssh2_knownhost>?
        var prev: UnsafeMutablePointer<libssh2_knownhost>? = nil
        var n = 0
        while libssh2_knownhost_get(store, &entry, prev) == 0, let entry {
            n += 1
            prev = entry
        }
        return n
    }
}

/// Verifier that trusts exactly what a `KnownHostsStore` trusts.
public struct KnownHostsVerifier: HostKeyVerifier {
    public let store: KnownHostsStore
    /// Called for unknown or changed keys so the UI can ask the user (TOFU / change warning).
    public var onUnknown: @Sendable (_ host: String, _ port: Int, _ key: HostKey, _ match: KnownHostsStore.Match) async -> Bool

    public init(store: KnownHostsStore,
                onUnknown: @escaping @Sendable (String, Int, HostKey, KnownHostsStore.Match) async -> Bool = { _, _, _, _ in false }) {
        self.store = store
        self.onUnknown = onUnknown
    }

    public func verify(host: String, port: Int, key: HostKey) async -> Bool {
        let match = store.check(host: host, port: port, key: key)
        switch match {
        case .match: return true
        case .mismatch, .notFound: return await onUnknown(host, port, key, match)
        }
    }
}
