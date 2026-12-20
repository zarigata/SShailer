// swift-tools-version: 6.1
// SShailer — native macOS SSH/SFTP workspace. See README.md, CHANGELOG.md and docs/.
import Foundation
import PackageDescription

// The Command Line Tools toolchain ships swift-testing as a framework outside the
// default search paths; Xcode-based toolchains include it natively. Add the
// search path only when it is needed so the manifest works with both.
let cltDeveloperFrameworks = "/Library/Developer/CommandLineTools/Library/Developer/Frameworks"
// Runtime location of `lib_TestingInterop.dylib` in the Command Line Tools.
let cltDeveloperLib = "/Library/Developer/CommandLineTools/Library/Developer/usr/lib"
let needsCLTTesting = FileManager.default.fileExists(atPath: "\(cltDeveloperFrameworks)/Testing.framework")
let testingSwiftSettings: [SwiftSetting] = needsCLTTesting ? [.unsafeFlags(["-F", cltDeveloperFrameworks])] : []
let testingLinkerSettings: [LinkerSetting] = needsCLTTesting
    ? [.unsafeFlags(["-F", cltDeveloperFrameworks]),
       .unsafeFlags(["-Xlinker", "-rpath", "-Xlinker", cltDeveloperFrameworks]),
       .unsafeFlags(["-Xlinker", "-rpath", "-Xlinker", cltDeveloperLib])]
    : []

let package = Package(
    name: "SShailer",
    platforms: [.macOS(.v15)],
    products: [
        .executable(name: "SShailer", targets: ["SShailer"]),
        .library(name: "SSHCore", targets: ["SSHCore"]),
        .library(name: "VaultCore", targets: ["VaultCore"]),
    ],
    dependencies: [
        // OpenSSL libcrypto: crypto backend for libssh2.
        .package(url: "https://github.com/Lakr233/openssl-spm.git", from: "3.6.0"),
        // Terminal emulator (AppKit TerminalView, 2.0 API).
        .package(url: "https://github.com/migueldeicaza/SwiftTerm.git", from: "1.99.6"),
        // Argon2id for the vault password KDF (pure Swift 6).
        .package(url: "https://github.com/mimiclone/argon2-swift.git", from: "1.0.4"),
    ],
    targets: [
        // MARK: Vendored C
        .target(
            name: "libssh2",
            dependencies: [.product(name: "OpenSSL", package: "openssl-spm")],
            path: "Vendor/libssh2",
            exclude: ["COPYING", "VERSION"],
            sources: ["src"],
            publicHeadersPath: "include",
            cSettings: [
                .headerSearchPath("src"),
                .define("LIBSSH2DEBUG", .when(configuration: .debug)),
                // Crypto backend
                .define("LIBSSH2_OPENSSL"),
                // Compression (system zlib)
                .define("LIBSSH2_HAVE_ZLIB"),
                // Standard C headers
                .define("HAVE_SYS_TYPES_H"),
                .define("HAVE_SYS_SOCKET_H"),
                // Without this agent.c #undefs PF_UNIX and compiles out the Unix-domain agent
                // backend entirely (libssh2_agent_connect then returns -1 without an error).
                .define("HAVE_SYS_UN_H"),
                // poll() instead of select() for libssh2's blocking waits (select is UB for fd >= 1024).
                .define("HAVE_POLL"),
                .define("HAVE_SYS_IOCTL_H"),
                .define("HAVE_SYS_SELECT_H"),
                .define("HAVE_SYS_TIME_H"),
                .define("HAVE_SYS_UIO_H"),
                .define("HAVE_UNISTD_H"),
                .define("HAVE_NETINET_IN_H"),
                .define("HAVE_ARPA_INET_H"),
                .define("HAVE_STDLIB_H"),
                .define("HAVE_STRING_H"),
                .define("HAVE_INTTYPES_H"),
                // Functions
                .define("HAVE_SNPRINTF"),
                .define("HAVE_STRTOLL"),
                .define("HAVE_GETTIMEOFDAY"),
                // Platform
                .define("HAVE_O_NONBLOCK"),
                .define("HAVE_LIBSSL"),
                .define("HAVE_LIBZ"),
            ],
            linkerSettings: [.linkedLibrary("z")]
        ),

        // MARK: Swift modules
        // Saved hosts and settings: records, JSON persistence, no UI.
        .target(name: "Core"),
        .target(name: "SSHCore", dependencies: [
            "Core",
            "libssh2",
            .product(name: "OpenSSL", package: "openssl-spm"), // only for OPENSSL_init_crypto flags
        ]),
        .target(name: "VaultCore", dependencies: [
            "Core",
            .product(name: "SwiftArgon2", package: "argon2-swift"),
        ]),
        // Glue between SSHCore shell channels and SwiftTerm views (one session = one terminal tab).
        .target(name: "TerminalKit", dependencies: [
            "SSHCore",
            .product(name: "SwiftTerm", package: "SwiftTerm"),
        ]),
        // Passwords and passphrases in the Keychain (Touch ID guard needs an Apple-issued identity).
        .target(name: "KeychainCore", dependencies: ["Core"]),
        // In-process ssh-agent over a Unix socket, with Touch ID-gated Secure Enclave keys.
        // Core is imported (SSH wire helpers); without the declared dependency a clean build can
        // compile this target before Core's module exists.
        .target(name: "AgentKit", dependencies: ["Core"]),
        // AI Copilot backends: Ollama (native NDJSON) and any OpenAI-compatible endpoint (SSE).
        .target(name: "AIKit"),
        // Key inspection, generation and PuTTY .ppk import on top of libcrypto.
        .target(name: "KeyOps", dependencies: [
            "Core",
            .product(name: "OpenSSL", package: "openssl-spm"),
            .product(name: "SwiftArgon2", package: "argon2-swift"),
        ]),
        .executableTarget(name: "SShailer", dependencies: ["Core", "SSHCore", "KeychainCore", "KeyOps", "VaultCore", "TerminalKit", "AgentKit", "AIKit"]),
        .executableTarget(name: "sshail", dependencies: ["Core", "SSHCore", "KeychainCore", "KeyOps", "VaultCore"]),

        // MARK: Tests
        .testTarget(name: "CoreTests", dependencies: ["Core"], swiftSettings: testingSwiftSettings, linkerSettings: testingLinkerSettings),
        .testTarget(name: "KeyOpsTests", dependencies: ["KeyOps"], swiftSettings: testingSwiftSettings, linkerSettings: testingLinkerSettings),
        .testTarget(name: "SSHCoreTests", dependencies: ["SSHCore"], swiftSettings: testingSwiftSettings, linkerSettings: testingLinkerSettings),
        .testTarget(name: "AgentKitTests", dependencies: ["AgentKit"], swiftSettings: testingSwiftSettings, linkerSettings: testingLinkerSettings),
        .testTarget(name: "KeychainCoreTests", dependencies: ["KeychainCore"], swiftSettings: testingSwiftSettings, linkerSettings: testingLinkerSettings),
        .testTarget(name: "VaultCoreTests", dependencies: ["VaultCore"], swiftSettings: testingSwiftSettings, linkerSettings: testingLinkerSettings),
        .testTarget(name: "AIKitTests", dependencies: ["AIKit"], swiftSettings: testingSwiftSettings, linkerSettings: testingLinkerSettings),
    ]
)
