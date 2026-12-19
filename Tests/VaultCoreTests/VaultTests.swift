import Core
import Foundation
import Testing
@testable import VaultCore

struct VaultTests {
    @Test func bip39Vector() throws {
        // bitcoin/bips bip-0039 vector: 32 zero bytes, passphrase "TREZOR".
        let phrase = Array(repeating: "abandon", count: 23) + ["art"]
        #expect(try Mnemonic.seed(phrase: phrase, passphrase: "TREZOR").prefix(16).map { String(format: "%02x", $0) }.joined()
                == "bda85446c68413707090a52022edd26a")
        #expect(throws: Mnemonic.Mistake.badChecksum) { try Mnemonic.validated(Array(repeating: "abandon", count: 24).joined(separator: " ")) }
    }

    @Test func roundTrip() async throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("ssv-\(UUID().uuidString).ssvlt")
        defer { try? FileManager.default.removeItem(at: url) }
        let host = VaultHost(profile: .init(name: "lab", hostname: "10.0.0.6", username: "admin"), password: Secret("pw"))
        let vault = try await Vault.create(url: url, name: "Test", password: Secret("hunter2"), kdf: .fast)
        try vault.upsert(host)
        try vault.save()
        let reopened = try await Vault.open(url: url, password: Secret("hunter2"))
        #expect(try reopened.hosts() == [host])
        await #expect(throws: VaultError.wrongSecret) { try await Vault.open(url: url, password: Secret("nope")) }
    }
}
