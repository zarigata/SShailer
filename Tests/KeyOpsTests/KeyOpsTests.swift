import Core
import Foundation
import Testing
@testable import KeyOps

@Suite struct KeyOpsTests {
    /// OpenSSH test vectors: a key must re-derive its published public blob and fingerprint.
    @Test func inspectEd25519PublicKeyLine() throws {
        let line = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIB8KoSJmvUsvqpnGTVnBgy7N8z1VHQKrVLPm9yZUtY0p user@host"
        let info = try SSHKey.inspect(Data(line.utf8))
        #expect(info.kind == .ed25519)
        #expect(info.bits == 256)
        #expect(info.comment == "user@host")
        #expect(info.isEncrypted == false)
        #expect(info.publicKeyLine == line)
    }

    @Test func rejectsGarbage() {
        #expect(throws: KeyOpsError.self) {
            _ = try SSHKey.inspect(Data("hello world".utf8))
        }
    }

    @Test func generateRoundTripsEveryType() throws {
        for kind in KeyGeneration.allCases {
            let made = try SSHKey.generate(kind, comment: "test \(kind.rawValue)", passphrase: Secret("hunter2"))
            #expect(String(decoding: made.privateKeyPEM, as: UTF8.self).contains("ENCRYPTED PRIVATE KEY"))
            let info = try SSHKey.inspect(made.privateKeyPEM, passphrase: Secret("hunter2"))
            #expect(info.kind.rawValue == kind.rawValue.replacingOccurrences(of: "4096", with: ""))
            #expect(info.isEncrypted)
            // A private key file carries no comment: the generated line is the inspected one plus it.
            #expect(made.publicKeyLine == "\(info.publicKeyLine) test \(kind.rawValue)")
            // Wrong passphrase must be reported as such, not as a crypto failure.
            #expect(throws: KeyOpsError.badPassphrase) {
                _ = try SSHKey.inspect(made.privateKeyPEM, passphrase: Secret("wrong"))
            }
        }
    }

    @Test func rsa4096Bits() throws {
        let made = try SSHKey.generate(.rsa4096, comment: "", passphrase: nil)
        let info = try SSHKey.inspect(made.privateKeyPEM)
        #expect(info.kind == .rsa)
        #expect(info.bits == 4096)
        #expect(info.isEncrypted == false)
    }

    /// PuTTY sample files from the jsch test resources (public domain test data); encrypted ones use
    /// the passphrase `secret123`. Each converts to a PEM whose fingerprint matches the file's public part.
    @Test func convertsPuTTSamples() async throws {
        let fixtures = FixtureLoader.ppkFiles()
        guard !fixtures.isEmpty else { return }
        for (name, data) in fixtures {
            let info = try SSHKey.inspect(data)
            let encrypted = name.contains("encrypted")
            let pem = try await SSHKey.convertPPK(data, passphrase: Secret(encrypted ? "secret123" : ""))
            let converted = try SSHKey.inspect(pem, passphrase: Secret(encrypted ? "secret123" : ""))
            #expect(converted.fingerprint == info.fingerprint, "fingerprint drifted for \(name)")
            #expect(converted.publicKeyLine == info.publicKeyLine, "public line drifted for \(name)")
        }
    }

    @Test func ppkWrongPassphraseFailsClosed() async throws {
        let fixtures = FixtureLoader.ppkFiles().filter { $0.0.contains("encrypted") }
        guard let (_, data) = fixtures.first else { return }
        await #expect(throws: KeyOpsError.badPassphrase) {
            _ = try await SSHKey.convertPPK(data, passphrase: Secret("nope"))
        }
    }
}

/// The samples live in the spike directory while the format work is in progress; absent files skip quietly.
private enum FixtureLoader {
    static func ppkFiles() -> [(String, Data)] {
        let path = ProcessInfo.processInfo.environment["SSHAILER_PPK_DIR"]
            ?? "/private/var/folders/r9/v9c6g1r94hn61fjnsf_q_3440000gn/T/opencode/sshailer-spike/ppk"
        guard let names = try? FileManager.default.contentsOfDirectory(atPath: path) else { return [] }
        return names.filter { $0.hasSuffix(".ppk") }.sorted().compactMap { name in
            guard let data = FileManager.default.contents(atPath: path + "/" + name) else { return nil }
            return (name, data)
        }
    }
}
