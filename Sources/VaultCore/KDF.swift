import Foundation
import SwiftArgon2

/// Argon2id cost of a vault's password wrapper. Stored as numbers in the header so a file
/// always says what it was wrapped with, whatever a later app version defaults to (plan §6).
public struct KDFParameters: Codable, Sendable, Equatable {
    public var memoryKiB: UInt32
    public var iterations: UInt32
    public var parallelism: UInt32

    public init(memoryKiB: UInt32, iterations: UInt32, parallelism: UInt32) {
        self.memoryKiB = memoryKiB
        self.iterations = iterations
        self.parallelism = parallelism
    }

    // p=4, not the plan's p=1: RFC 9106 §8.4 recommends 4 lanes, and on this pure-Swift library
    // p=1 misses the ≤ 1 s unlock gate (1.30 s vs 0.44 s at 256 MiB, docs/spike-results.md A5).
    public static let fast = KDFParameters(memoryKiB: 64 * 1024, iterations: 3, parallelism: 4)
    public static let balanced = KDFParameters(memoryKiB: 256 * 1024, iterations: 3, parallelism: 4)
    public static let paranoid = KDFParameters(memoryKiB: 512 * 1024, iterations: 3, parallelism: 4)
}

public enum VaultKDF {
    public static let keyLength: UInt32 = 32
    public static let saltLength = 16

    /// 32-byte key-encryption key from a password and a random `saltLength`-byte salt.
    public static func derive(password: Data, salt: Data, parameters: KDFParameters) async throws -> Data {
        let argon2 = try Argon2(params: Argon2Params(parallelism: parameters.parallelism,
                                                     tagLength: keyLength,
                                                     memorySize: parameters.memoryKiB,
                                                     iterations: parameters.iterations,
                                                     variant: .argon2id))
        return try await argon2.compute(password: password, salt: salt)
    }

    /// RFC 9106 §5.3 Argon2id test vector (m=32 KiB, t=3, p=4). False means the KDF computes
    /// non-standard values: such a vault would only ever open with this exact library build.
    public static func rfc9106VectorMatches() async -> Bool {
        let expected: [UInt8] = [0x0d, 0x64, 0x0d, 0xf5, 0x8d, 0x78, 0x76, 0x6c, 0x08, 0xc0, 0x37, 0xa3, 0x4a, 0x8b, 0x53, 0xc9,
                                 0xd0, 0x1e, 0xf0, 0x45, 0x2d, 0x75, 0xb6, 0x5e, 0xb5, 0x25, 0x20, 0xe9, 0x6b, 0x01, 0xe6, 0x59]
        let argon2 = try? Argon2(params: Argon2Params(parallelism: 4, tagLength: 32, memorySize: 32, iterations: 3, variant: .argon2id))
        guard let argon2 else { return false }
        let tag = try? await argon2.compute(password: Data(repeating: 0x01, count: 32),
                                            salt: Data(repeating: 0x02, count: 16),
                                            secret: Data(repeating: 0x03, count: 8),
                                            associatedData: Data(repeating: 0x04, count: 12))
        return tag == Data(expected)
    }
}
