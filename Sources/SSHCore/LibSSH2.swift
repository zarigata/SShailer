import Foundation
import libssh2
import OpenSSL

/// One-time process-wide initialisation of libssh2 and its crypto backend (thread-safe, idempotent).
public enum LibSSH2 {
    private static let initialized: Void = {
        // The first call wins, so this must precede any other OpenSSL use in the process.
        //
        // NO_ATEXIT: OpenSSL otherwise installs an atexit handler that tears its algorithm
        // stores down during `exit()`. With OpenSSL linked statically into a Swift process that
        // teardown runs after Swift's own runtime cleanup has begun and crashes (verified with
        // OpenSSL 3.6.2 on macOS 26: SIGSEGV in impl_free <- OPENSSL_cleanup). The OS reclaims
        // all memory at exit anyway; an app must never "crash on quit" over a library's housekeeping.
        // NO_LOAD_CONFIG: libssh2 needs only built-in default-provider algorithms, so skip openssl.cnf
        // and whatever engines/providers it would pull in.
        OPENSSL_init_crypto(UInt64(OPENSSL_INIT_NO_ATEXIT | OPENSSL_INIT_NO_LOAD_CONFIG), nil)
        libssh2_init(0)
    }()

    public static func warmUp() { _ = initialized }

    /// The linked libssh2 version string, e.g. "1.11.1".
    public static var version: String {
        warmUp()
        guard let v = libssh2_version(0) else { return "unknown" }
        return String(cString: v)
    }

    /// The linked OpenSSL version string, e.g. "OpenSSL 3.6.2 7 Apr 2026".
    public static var openSSLVersion: String {
        warmUp()
        return String(cString: OpenSSL_version(0))
    }
}
