import Core
import Foundation
import KeychainCore
import KeyOps
import Network
import SSHCore
import VaultCore

// sshail — thin CLI over SSHCore, KeyOps and VaultCore. Today: `sshail smoke` runs the Phase 0
// end-to-end check, `sshail kdf` times the vault KDF (plan A5), `sshail keys` exercises KeyOps.
// Later: `sshail user@host` for quick terminal sessions from the app's engine.

struct FingerprintVerifier: HostKeyVerifier {
    let expected: String
    func verify(host: String, port: Int, key: HostKey) async -> Bool {
        print("  server host key: \(key.algorithm) \(key.fingerprint)")
        return key.fingerprint == expected
    }
}

func rssMB() -> Double {
    var info = rusage()
    getrusage(RUSAGE_SELF, &info)
    return Double(info.ru_maxrss) / 1_048_576
}

/// Live TCP sockets of this process, counted with `lsof` (the plan's A3 acceptance check).
func tcpConnectionCount() -> Int? {
    let process = Process()
    process.executableURL = URL(fileURLWithPath: "/usr/sbin/lsof")
    process.arguments = ["-a", "-i", "TCP", "-p", String(getpid()), "-F", "n"]
    let pipe = Pipe()
    process.standardOutput = pipe
    process.standardError = FileHandle.nullDevice
    guard (try? process.run()) != nil else { return nil }
    let output = String(decoding: pipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
    process.waitUntilExit()
    return output.split(separator: "\n").filter { $0.hasPrefix("n") }.count
}

func smoke() async {
    setvbuf(stdout, nil, _IONBF, 0) // never lose results to a buffered stdout
    let env = ProcessInfo.processInfo.environment
    let port = Int(env["SPIKE_PORT"] ?? "2222")!
    let user = env["SPIKE_USER"] ?? NSUserName()
    let keyPath = env["SPIKE_KEY"]!
    let expectedFingerprint = env["SPIKE_FINGERPRINT"]!
    let agentSocket = env["SSH_AUTH_SOCK"]
    let work = env["SPIKE_DIR"]!
    let start = Date()
    var failures = 0

    func check(_ name: String, _ ok: Bool, _ detail: String = "") {
        print("\(ok ? "✔" : "✘") \(name)\(detail.isEmpty ? "" : " — \(detail)")")
        if !ok { failures += 1 }
    }

    // --- 1. Public key auth (key from memory) + fingerprint verification
    let keyData = try! Data(contentsOf: URL(fileURLWithPath: keyPath))
    let methods: [AuthMethod] = [.publicKey(.init(privateKey: keyData))] + (agentSocket != nil ? [.agent(socketPath: nil)] : [])
    let conn: SSHConnection
    do {
        conn = try await SSHConnection.connect(host: "127.0.0.1", port: port, username: user, auth: methods,
                                               verifier: FingerprintVerifier(expected: expectedFingerprint))
        check("connect + public key auth", true, String(format: "%.0f ms", Date().timeIntervalSince(start) * 1000))
    } catch {
        check("connect + public key auth", false, "\(error)")
        exit(1)
    }

    // --- 2. Agent auth through SSH_AUTH_SOCK (the libssh2_agent_* path; the socket is the private
    // agent the spike script started, or AgentKit's socket once that exists)
    if let agentSocket {
        do {
            let viaAgent = try await SSHConnection.connect(host: "127.0.0.1", port: port, username: user,
                                                           auth: [.agent(socketPath: agentSocket)],
                                                           verifier: FingerprintVerifier(expected: expectedFingerprint))
            let (_, status) = try await viaAgent.run("echo AGENT_OK")
            check("agent auth via SSH_AUTH_SOCK", status == 0, "status=\(status ?? -1)")
            await viaAgent.close()
        } catch { check("agent auth via SSH_AUTH_SOCK", false, "\(error)") }
    } else {
        print("• agent auth skipped (no SSH_AUTH_SOCK)")
    }

    // --- 3. exec
    do {
        let (out, status) = try await conn.run("echo hello from SShailer; echo cols=$COLUMNS; uname -sm")
        let text = String(decoding: out, as: UTF8.self)
        check("exec", status == 0 && text.contains("hello from SShailer"), "status=\(status ?? -1) \(text.replacingOccurrences(of: "\n", with: " | "))")
    } catch { check("exec", false, "\(error)") }

    // --- 4. exec with non-zero exit propagates status
    do {
        let (_, status) = try await conn.run("exit 7")
        check("exit status", status == 7, "status=\(status ?? -1)")
    } catch { check("exit status", false, "\(error)") }

    // --- 5. shell with PTY (env + size)
    do {
        let shell = try await conn.openShell(term: "xterm-256color", cols: 120, rows: 40, env: ["SSHAILER": "1"])
        // Wait for the first output (banner/prompt) before typing: a login shell may discard
        // typeahead that lands before it starts reading the tty.
        var out = try await shell.read()
        try await shell.write("echo SHELL_OK size=$(stty size) sshailer=$SSHAILER; exit\n")
        out.append(try await shell.readToEnd())
        let text = String(decoding: out, as: UTF8.self)
        check("shell + PTY 120x40 + env", text.contains("SHELL_OK") && text.contains("size=40 120") && text.contains("sshailer=1"),
              text.replacingOccurrences(of: "\u{1B}", with: "ESC").replacingOccurrences(of: "\n", with: " | ").prefix(200).description)
    } catch { check("shell + PTY", false, "\(error)") }

    // --- 6. Three concurrent channels interleaving on ONE connection
    do {
        let a = try await conn.exec("for i in 1 2 3; do echo A$i; sleep 0.3; done")
        let b = try await conn.exec("for i in 1 2 3; do echo B$i; sleep 0.3; done")
        let c = try await conn.exec("for i in 1 2 3; do echo C$i; sleep 0.3; done")
        async let oa = a.readToEnd()
        async let ob = b.readToEnd()
        async let oc = c.readToEnd()
        let (ra, rb, rc) = try await (oa, ob, oc)
        let sa = String(decoding: ra, as: UTF8.self), sb = String(decoding: rb, as: UTF8.self), sc = String(decoding: rc, as: UTF8.self)
        check("3 concurrent exec channels multiplexed", sa.contains("A3") && sb.contains("B3") && sc.contains("C3"))
        _ = await a.finish(); _ = await b.finish(); _ = await c.finish()
    } catch { check("concurrent channels", false, "\(error)") }

    // --- 7. SFTP: list, write/read round trip, mkdir, rename, chmod, upload/download 8 MB, remove
    do {
        let sftp = try await conn.openSFTP()
        let home = try await sftp.realPath(".")
        let entries = try await sftp.list(home)
        check("SFTP list \(home)", entries.count > 0, "\(entries.count) entries, e.g. \(entries.prefix(3).map { "\($0.attributes.permissionString) \($0.filename)" }.joined(separator: ", "))")

        let probe = "\(home)/.sshailer-spike-\(getpid())"
        try await sftp.mkdir(probe, mode: 0o700)
        let dirAttrs = try await sftp.stat(probe)
        check("SFTP mkdir + stat", dirAttrs.isDirectory && dirAttrs.permissionBits == 0o700, "mode \(dirAttrs.permissionString)")

        try await sftp.write("\(probe)/note.txt", data: Data("hello sftp".utf8))
        let back = try await sftp.read("\(probe)/note.txt")
        check("SFTP write + read round trip", back == Data("hello sftp".utf8))

        try await sftp.rename("\(probe)/note.txt", to: "\(probe)/renamed.txt")
        try await sftp.chmod("\(probe)/renamed.txt", mode: 0o600)
        let fileAttrs = try await sftp.stat("\(probe)/renamed.txt")
        check("SFTP rename + chmod", fileAttrs.isRegularFile && fileAttrs.permissionBits == 0o600,
              "flags=0o\(String(fileAttrs.flags, radix: 8)) mode \(fileAttrs.permissionString)")

        var big = Data(count: 8 * 1024 * 1024)
        big.withUnsafeMutableBytes { raw in
            for i in 0..<raw.count { raw[i] = UInt8(truncatingIfNeeded: i &* 31 &+ 7) }
        }
        let local = "\(work)/big.bin"
        try big.write(to: URL(fileURLWithPath: local))
        let t0 = Date()
        try await sftp.upload(from: URL(fileURLWithPath: local), to: "\(probe)/big.bin")
        let uploadSeconds = Date().timeIntervalSince(t0)
        let t1 = Date()
        try await sftp.download("\(probe)/big.bin", to: URL(fileURLWithPath: "\(work)/big-down.bin"))
        let downloadSeconds = Date().timeIntervalSince(t1)
        let roundTripped = try! Data(contentsOf: URL(fileURLWithPath: "\(work)/big-down.bin"))
        check("SFTP upload + download 8 MB", roundTripped == big,
              String(format: "up %.1f MB/s, down %.1f MB/s", 8 / uploadSeconds, 8 / downloadSeconds))

        try await sftp.remove("\(probe)/big.bin")
        try await sftp.remove("\(probe)/renamed.txt")
        try await sftp.rmdir(probe)
        let after = try? await sftp.stat(probe)
        check("SFTP remove + rmdir", after == nil, after.map { "still there: flags=0o\(String($0.flags, radix: 8))" } ?? "gone")
        await sftp.close()
    } catch { check("SFTP", false, "\(error)") }

    // --- 8. direct-tcpip forwarding: open a tunnel to the sshd itself through the server, read its banner
    do {
        let tunnel = try await conn.openDirectTCPIP(host: "127.0.0.1", port: port)
        let banner = try await tunnel.read()
        let text = String(decoding: banner, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
        check("direct-tcpip tunnel", text.hasPrefix("SSH-2.0-"), text)
        await tunnel.close()
    } catch { check("direct-tcpip tunnel", false, "\(error)") }

    // --- 9. Host key persistence in known_hosts format
    do {
        let store = KnownHostsStore(path: "\(work)/known_hosts")
        store.add(host: "127.0.0.1", port: port, key: conn.hostKey, comment: "sshailer")
        let match = store.check(host: "127.0.0.1", port: port, key: conn.hostKey)
        let contents = try String(contentsOfFile: "\(work)/known_hosts", encoding: .utf8)
        check("known_hosts write + check", match == .match && contents.hasPrefix("[127.0.0.1]:\(port) ssh-ed25519 "), contents.trimmingCharacters(in: .whitespacesAndNewlines).prefix(60).description + "…")
    } catch { check("known_hosts", false, "\(error)") }

    // --- 10. Wrong host key is rejected before credentials are sent
    do {
        var wrong = conn.hostKey.blob
        wrong[wrong.count - 1] ^= 0xFF
        let badKey = HostKey(algorithm: conn.hostKey.algorithm, blob: wrong)
        _ = try await SSHConnection.connect(host: "127.0.0.1", port: port, username: user,
                                            auth: [.publicKey(.init(privateKey: keyData))],
                                            verifier: FingerprintVerifier(expected: badKey.fingerprint))
        check("host key mismatch rejected", false, "connection unexpectedly succeeded")
    } catch SSHError.hostKeyRejected(let key) {
        check("host key mismatch rejected", true, "\(key.algorithm) rejected")
    } catch { check("host key mismatch rejected", false, "\(error)") }

    // --- 11. Wrong key fails with the server's method list
    do {
        let bogus = Data("-----BEGIN OPENSSH PRIVATE KEY-----\nbogus\n-----END OPENSSH PRIVATE KEY-----\n".utf8)
        _ = try await SSHConnection.connect(host: "127.0.0.1", port: port, username: user,
                                            auth: [.publicKey(.init(privateKey: bogus))],
                                            verifier: FingerprintVerifier(expected: expectedFingerprint))
        check("bad key → authFailed with methods", false, "unexpectedly authenticated")
    } catch let error as SSHError {
        if case .authFailed(let methods) = error { check("bad key → authFailed with methods", true, methods.joined(separator: ",")) }
        else { check("bad key → authFailed", false, "\(error)") }
    } catch { check("bad key → authFailed", false, "\(error)") }

    // --- 12. Connection refused surfaces as .connect
    do {
        _ = try await SSHConnection.connect(host: "127.0.0.1", port: 1, username: user, auth: [.none],
                                            verifier: AcceptAllHostKeyVerifier(),
                                            options: { var o = SSHOptions(); o.connectTimeout = 3; return o }())
        check("connection refused → .connect", false, "unexpectedly connected")
    } catch let error as SSHError {
        if case .connect = error { check("connection refused → .connect", true, "\(error)") }
        else { check("connection refused → .connect", false, "\(error)") }
    } catch { check("connection refused → .connect", false, "\(error)") }

    // --- 13. Every channel above shared ONE TCP connection, and the closed connections are really gone
    if let count = tcpConnectionCount() {
        check("exactly one TCP connection still open", count == 1, "lsof: \(count)")
    } else { check("exactly one TCP connection still open", false, "lsof unavailable") }

    await conn.close()
    print(String(format: "peak RSS: %.1f MB", rssMB()))
    print(failures == 0 ? "ALL CHECKS PASSED" : "\(failures) CHECK(S) FAILED")
    exit(failures == 0 ? 0 : 2)
}

/// Plan A5: Argon2id at the three vault profiles, five runs each, release build only.
func kdf() async {
    setvbuf(stdout, nil, _IONBF, 0)
    #if DEBUG
    print("WARNING: debug build — SwiftArgon2 is 20-100x slower without -O; use `swift build -c release --product sshail`")
    #endif
    let vector = await VaultKDF.rfc9106VectorMatches()
    print("\(vector ? "✔" : "✘") RFC 9106 Argon2id test vector")
    let salt = Data(repeating: 0x42, count: VaultKDF.saltLength)
    let password = Data("correct horse battery staple".utf8)
    let clock = ContinuousClock()
    func time(_ label: String, _ params: KDFParameters) async -> Double {
        var samples: [Double] = []
        for _ in 0..<5 {
            let start = clock.now
            _ = try! await VaultKDF.derive(password: password, salt: salt, parameters: params)
            let elapsed = start.duration(to: clock.now)
            samples.append(Double(elapsed.components.seconds) * 1000 + Double(elapsed.components.attoseconds) / 1e15)
        }
        let sorted = samples.sorted()
        let median = sorted[sorted.count / 2]
        print(String(format: "  \(label.padding(toLength: 22, withPad: " ", startingAt: 0)) \(params.memoryKiB / 1024) MiB t=\(params.iterations) p=\(params.parallelism)   min %5.0f ms   median %5.0f ms   max %5.0f ms",
                     sorted[0], median, sorted[sorted.count - 1]))
        return median
    }
    // Spec says p=1 (plan §6); p=4 is RFC 9106's own recommended lane count, so both are measured.
    for (name, base) in [("fast", KDFParameters.fast), ("balanced", .balanced), ("paranoid", .paranoid)] {
        for lanes: UInt32 in [1, 4] {
            var params = base
            params.parallelism = lanes
            let median = await time("\(name) p=\(lanes)", params)
            if params.memoryKiB == KDFParameters.balanced.memoryKiB {
                print("\(median <= 1000 ? "✔" : "✘") 256 MiB t=3 p=\(lanes) median ≤ 1.0 s")
            }
        }
    }
    exit(vector ? 0 : 2)
}

/// Round-trips a throwaway secret through the Keychain, once plain and once asking for Touch ID.
func keychain() {
    var ok = true
    func check(_ name: String, _ passed: Bool, _ detail: String = "") {
        print("\(passed ? "✔" : "✘") \(name)\(detail.isEmpty ? "" : " — \(detail)")")
        if !passed { ok = false }
    }
    let service = "com.sshailer.sshail.selftest", account = "roundtrip-\(UUID().uuidString)"
    defer { try? Keychain.delete(service: service, account: account) }

    do {
        let protection = try Keychain.set(Secret("first"), service: service, account: account)
        check("login keychain write", protection == .loginKeychain, "\(protection)")
        check("read back", try Keychain.get(service: service, account: account) == Secret("first"))
        check("exists", Keychain.exists(service: service, account: account))
        _ = try Keychain.set(Secret("second"), service: service, account: account)
        check("overwrite", try Keychain.get(service: service, account: account) == Secret("second"))
        try Keychain.delete(service: service, account: account)
        check("delete", !Keychain.exists(service: service, account: account))

        let guarded = try Keychain.set(Secret("guarded"), service: service, account: account, requireUserPresence: true)
        switch guarded {
        case .userPresence:
            check("Touch ID guarded item", (try Keychain.get(service: service, account: account, allowPrompt: false)) == nil,
                  "read without prompt is refused")
            try Keychain.delete(service: service, account: account)
        case .loginKeychain:
            print("• Touch ID guard unavailable for this build (no Apple-issued identity) — fell back to the login keychain")
            try Keychain.delete(service: service, account: account)
        }
    } catch {
        check("keychain self-test", false, "\(error)")
    }
    print(ok ? "KEYCHAIN SELF-TEST PASSED" : "KEYCHAIN SELF-TEST FAILED")
    exit(ok ? 0 : 1)
}


/// Phase 3b: generate every key type, inspect PuTTY samples and convert them, then log in with a
/// converted key. Samples come from `SPIKE_PPK_DIR` (default: the spike directory's `ppk/`).
func keys() async {
    setvbuf(stdout, nil, _IONBF, 0)
    var ok = true
    func check(_ name: String, _ passed: Bool, _ detail: String = "") {
        print("\(passed ? "✔" : "✘") \(name)\(detail.isEmpty ? "" : " — \(detail)")")
        if !passed { ok = false }
    }
    let env = ProcessInfo.processInfo.environment
    let work = env["SPIKE_PPK_DIR"] ?? "/private/var/folders/r9/v9c6g1r94hn61fjnsf_q_3440000gn/T/opencode/sshailer-spike/ppk"

    for kind in KeyGeneration.allCases {
        let clock = ContinuousClock()
        let start = clock.now
        do {
            let made = try SSHKey.generate(kind, comment: "sshail keys", passphrase: Secret("secret123"))
            let ms = start.duration(to: clock.now) / .milliseconds(1)
            let info = try SSHKey.inspect(made.privateKeyPEM, passphrase: Secret("secret123"))
            check("generate \(kind.label)", made.publicKeyLine.hasPrefix(info.publicKeyLine) && info.isEncrypted, "\(info.summary), \(ms) ms")
            let plain = try SSHKey.generate(kind, comment: "sshail keys", passphrase: nil)
            let pem = String(decoding: plain.privateKeyPEM, as: UTF8.self)
            let bare = try SSHKey.inspect(plain.privateKeyPEM)
            check("generate \(kind.label) unencrypted", !bare.isEncrypted && bare.kind == info.kind,
                  "\(bare.summary), \(pem.split(separator: "\n").first.map(String.init) ?? "")")
        } catch { check("generate \(kind.label)", false, "\(error)") }
    }

    var converted: [(name: String, pem: Data, line: String, ppk: Data)] = []
    if let names = try? FileManager.default.contentsOfDirectory(atPath: work) {
        for name in names.filter({ $0.hasSuffix(".ppk") }).sorted() {
            let data = try! Data(contentsOf: URL(fileURLWithPath: "\(work)/\(name)"))
            let encrypted = name.contains("encrypted")
            do {
                let info = try SSHKey.inspect(data)
                let pem = try await SSHKey.convertPPK(data, passphrase: Secret(encrypted ? "secret123" : ""))
                let back = try SSHKey.inspect(pem, passphrase: Secret(encrypted ? "secret123" : ""))
                check("ppk \(name)", back.fingerprint == info.fingerprint && back.isEncrypted == encrypted, "\(info.summary) comment=\(info.comment)")
                converted.append((name, pem, info.publicKeyLine, data))
            } catch { check("ppk \(name)", false, "\(error)") }
        }
        if let encrypted = converted.first(where: { $0.name.contains("encrypted") }) {
            do {
                _ = try await SSHKey.convertPPK(encrypted.ppk, passphrase: Secret("x"))
                check("ppk \(encrypted.name) wrong passphrase rejected", false, "accepted")
            } catch KeyOpsError.badPassphrase { check("ppk \(encrypted.name) wrong passphrase rejected", true) }
            catch { check("ppk \(encrypted.name) wrong passphrase rejected", false, "\(error)") }
        }
    } else { print("• no PuTTY samples in \(work)") }

    // Directory scan and file writing (the Keys UI builds on these).
    let found = SSHKey.keys(in: URL(fileURLWithPath: work))
    check("scan lists the PuTTY samples", found.count == converted.count && found.allSatisfy(\.isPPK), "\(found.count) files")
    do {
        let dir = URL(fileURLWithPath: work).deletingLastPathComponent().appendingPathComponent("keys-scratch")
        try? FileManager.default.removeItem(at: dir)
        let made = try SSHKey.generate(.ed25519, comment: "sshail write", passphrase: nil)
        let target = dir.appendingPathComponent("scratch_key")
        try SSHKey.write(privateKey: made.privateKeyPEM, publicKeyLine: made.publicKeyLine, to: target)
        let mode = (try? FileManager.default.attributesOfItem(atPath: target.path)[.posixPermissions] as? Int) ?? 0
        let listed = SSHKey.keys(in: dir).map(\.url.lastPathComponent)
        check("write 0600 + .pub, then listed", mode & 0o777 == 0o600 && listed == ["scratch_key"], "mode \(String(mode & 0o777, radix: 8)), listed \(listed)")
        let locked = try SSHKey.generate(.ed25519, comment: "sshail locked", passphrase: Secret("secret123"))
        try SSHKey.write(privateKey: locked.privateKeyPEM, publicKeyLine: locked.publicKeyLine, to: dir.appendingPathComponent("locked"))
        let scanned = SSHKey.keys(in: dir).first { $0.url.lastPathComponent == "locked" }?.info
        check("scan describes an encrypted key by its .pub", scanned?.isEncrypted == true && scanned?.publicKeyLine == locked.publicKeyLine, scanned?.summary ?? "missing")
        do {
            try SSHKey.write(privateKey: made.privateKeyPEM, publicKeyLine: made.publicKeyLine, to: target)
            check("write never replaces a key", false)
        } catch KeyOpsError.fileExists { check("write never replaces a key", true) }
    } catch { check("write", false, "\(error)") }

    // Log in with a converted key: the public line goes into the spike's authorized_keys.
    if let port = env["SPIKE_PORT"].flatMap(Int.init), let user = env["SPIKE_USER"], let authorized = env["SPIKE_AUTHORIZED_KEYS"],
       let plain = converted.first(where: { !$0.name.contains("encrypted") }) {
        let (name, pem, line) = (plain.name, plain.pem, plain.line)
        let fingerprint = env["SPIKE_FINGERPRINT"]!
        do {
            let existing = (try? String(contentsOfFile: authorized, encoding: .utf8)) ?? ""
            if !existing.contains(line) { try (existing + line + "\n").write(toFile: authorized, atomically: true, encoding: .utf8) }
            let conn = try await SSHConnection.connect(host: "127.0.0.1", port: port, username: user,
                                                       auth: [.publicKey(.init(privateKey: pem))], verifier: FingerprintVerifier(expected: fingerprint))
            let (out, status) = try await conn.run("echo PPK_KEY_OK")
            check("login with converted \(name)", status == 0 && String(decoding: out, as: UTF8.self).contains("PPK_KEY_OK"))
            await conn.close()
        } catch { check("login with converted \(name)", false, "\(error)") }
    }
    print(ok ? "KEYS SELF-TEST PASSED" : "KEYS SELF-TEST FAILED")
    exit(ok ? 0 : 1)
}

/// Phase 4: the vault format. Recovery phrases (BIP39 vectors), password and phrase wrappers, wrong
/// secrets, damaged files, merging two copies and the rolling backups. Files go to `SPIKE_VAULT_DIR`
/// (default: the spike directory's `vault-scratch/`, wiped at start and at the end).
func vault() async {
    setvbuf(stdout, nil, _IONBF, 0)
    var ok = true
    func check(_ name: String, _ passed: Bool, _ detail: String = "") {
        print("\(passed ? "✔" : "✘") \(name)\(detail.isEmpty ? "" : " — \(detail)")")
        if !passed { ok = false }
    }
    /// Opens with a password; "opened" or the error text.
    func opens(_ url: URL, password: String) async -> String {
        do { _ = try await Vault.open(url: url, password: Secret(password)); return "opened" }
        catch { return "\(error)" }
    }
    func opens(_ url: URL, mnemonic: String) async -> String {
        do { _ = try Vault.open(url: url, mnemonic: mnemonic); return "opened" }
        catch { return "\(error)" }
    }
    let env = ProcessInfo.processInfo.environment
    let work = URL(fileURLWithPath: env["SPIKE_VAULT_DIR"]
                   ?? "/private/var/folders/r9/v9c6g1r94hn61fjnsf_q_3440000gn/T/opencode/sshailer-spike/vault-scratch", isDirectory: true)
    let fm = FileManager.default
    try? fm.removeItem(at: work)
    try? fm.createDirectory(at: work, withIntermediateDirectories: true)
    let file = work.appendingPathComponent("usb.ssvlt")

    // Recovery phrase (BIP39 test vector: 256 zero bits, passphrase "TREZOR").
    let zeroPhrase = Array(repeating: "abandon", count: 23).joined(separator: " ") + " art"
    do {
        let seed = try Mnemonic.seed(phrase: Mnemonic.validated("  " + zeroPhrase.uppercased() + "\n"), passphrase: "TREZOR")
        let hex = seed.prefix(16).map { String(format: "%02x", $0) }.joined()
        check("BIP39 vector (24 words + 25th word)", hex == "bda85446c68413707090a52022edd26a", hex)
        let fresh = Mnemonic.generate()
        check("BIP39 generate validates", (try? Mnemonic.validated(fresh))?.count == 24 && fresh.split(separator: " ").count == 24)
        check("BIP39 checksum rejects a changed word", (try? Mnemonic.validated(String(zeroPhrase.dropLast(3)) + " abandon")) == nil)
        check("BIP39 rejects 23 words", (try? Mnemonic.validated(String(zeroPhrase.dropLast(4)))) == nil)
    } catch { check("BIP39 vector", false, "\(error)") }
    check("Argon2id RFC 9106 vector", await VaultKDF.rfc9106VectorMatches())

    // Create with both wrappers, store a host (with its password) and a key, reopen.
    let host = VaultHost(profile: HostProfile(name: "edge", hostname: "10.0.0.5", username: "root",
                                              auth: [.agent, .keyFile(path: "~/.ssh/id_ed25519")]), password: Secret("pw"))
    let key = VaultKey(name: "id_ed25519", privateKey: Data("-----BEGIN OPENSSH PRIVATE KEY-----\nxx\n-----END OPENSSH PRIVATE KEY-----\n".utf8),
                       passphrase: Secret("kp"), publicKeyLine: "ssh-ed25519 AAAATEST")
    let phrase = Mnemonic.generate()
    do {
        let created = try await Vault.create(url: file, name: "Spike", password: Secret("hunter2"), mnemonic: phrase, kdf: .fast)
        try created.upsert(host)
        try created.upsert(key)
        try created.save()
        let reopened = try await Vault.open(url: file, password: Secret("hunter2"))
        let size = (try? fm.attributesOfItem(atPath: file.path)[.size]) ?? 0
        check("create, save, reopen with password", try reopened.hosts() == [host] && reopened.keys() == [key]
              && reopened.header.vaultID == created.header.vaultID, "\(reopened.records.count) records, \(size) bytes")
        check("file starts with the vault magic", Array((try? Data(contentsOf: file))?.prefix(VaultInfo.formatMagic.count) ?? Data()) == VaultInfo.formatMagic)
        check("25th word matters", (try? Vault.open(url: file, mnemonic: phrase, passphrase: "x")) == nil)
    } catch { check("create, save, reopen with password", false, "\(error)") }
    check("wrong password rejected", await opens(file, password: "nope") == "\(VaultError.wrongSecret)")

    do {
        let byPhrase = try Vault.open(url: file, mnemonic: phrase)
        check("reopen with the recovery phrase", try byPhrase.hosts() == [host] && byPhrase.header.wrappers.count == 2)
        try byPhrase.revokeWrapper(.password)
        try byPhrase.save()
        check("revoked wrapper no longer opens", await opens(file, password: "hunter2") == "\(VaultError.noWrapper)")
        do { try byPhrase.revokeWrapper(.mnemonic); check("last wrapper stays", false, "removed") }
        catch VaultError.lastWrapper { check("last wrapper stays", true) }
        catch { check("last wrapper stays", false, "\(error)") }
        try await byPhrase.add(password: Secret("new-pass"), kdf: .fast)
        try byPhrase.save()
        check("new password wrapper opens", await opens(file, password: "new-pass") == "opened")
    } catch { check("wrappers", false, "\(error)") }

    // Two copies drift apart: one adds a host, the other deletes the key. Merging gives both changes.
    do {
        let copyA = work.appendingPathComponent("a.ssvlt"), copyB = work.appendingPathComponent("b.ssvlt")
        try fm.copyItem(at: file, to: copyA)
        try fm.copyItem(at: file, to: copyB)
        let a = try Vault.open(url: copyA, mnemonic: phrase)
        let b = try await Vault.open(url: copyB, password: Secret("new-pass"))
        try a.upsert(VaultHost(profile: HostProfile(name: "lab", hostname: "10.0.0.6", username: "admin")))
        try a.save()
        b.delete(id: key.id)
        try b.save()
        let merged = try Vault.open(url: copyA, mnemonic: phrase)
        let other = try await Vault.open(url: copyB, password: Secret("new-pass"))
        merged.merge(other)
        try merged.save()
        let names = try merged.hosts().map(\.profile.name).sorted()
        let liveKeys = try merged.keys()
        check("merge two copies (union, tombstone)", names == ["edge", "lab"] && liveKeys.isEmpty
              && merged.records.contains { $0.id == key.id && $0.deletedAt != nil }, "\(names), \(merged.records.count) records")
        check("merge keeps the clock monotonic", merged.header.clock > a.header.clock && merged.header.clock >= b.header.clock,
              "\(a.header.clock) / \(b.header.clock) → \(merged.header.clock)")
    } catch { check("merge two copies", false, "\(error)") }

    // Damaged files must fail cleanly.
    let good = (try? Data(contentsOf: file)) ?? Data()
    var tampered = good
    if !tampered.isEmpty { tampered[tampered.count - 1] ^= 0xff } // GCM tag
    var badVersion = good
    if badVersion.count > VaultInfo.formatMagic.count { badVersion[VaultInfo.formatMagic.count] = 9 }
    let cases: [(String, Data)] = [("empty file", Data()), ("random bytes", Data((0..<64).map { _ in UInt8.random(in: 0...255) })),
                                   ("truncated", Data(good.prefix(20))), ("version 9", badVersion), ("flipped payload tag", tampered)]
    for (name, data) in cases {
        let url = work.appendingPathComponent("damaged.ssvlt")
        try? data.write(to: url)
        let result = await opens(url, password: "new-pass")
        check("damaged: \(name)", result != "opened", result)
    }

    // Rolling backups: `.1` is the previous version, `.3` the oldest of three.
    let backups = (1...3).map { fm.fileExists(atPath: "\(file.path).\($0)") }
    check("three rolling backups", backups.allSatisfy { $0 }, "\(backups)")
    // Saves on `file`: create (no records) → records → password revoked → new password.
    let older = await opens(URL(fileURLWithPath: file.path + ".1"), mnemonic: phrase)
    let oldest = await opens(URL(fileURLWithPath: file.path + ".2"), password: "hunter2")
    let first = await opens(URL(fileURLWithPath: file.path + ".3"), password: "hunter2")
    check("backups hold the older versions", older == "opened" && oldest == "opened" && first == "opened", "\(older) / \(oldest) / \(first)")
    try? fm.removeItem(at: work)
    print(ok ? "VAULT SELF-TEST PASSED" : "VAULT SELF-TEST FAILED")
    exit(ok ? 0 : 1)
}

/// Phase 6a: local and SOCKS5 listeners tunnel through one connection's `direct-tcpip` channels.
/// The tunnels point back at the spike sshd, so its banner comes back through them.
func forwards() async {
    setvbuf(stdout, nil, _IONBF, 0)
    var ok = true
    func check(_ name: String, _ passed: Bool, _ detail: String = "") {
        print("\(passed ? "✔" : "✘") \(name)\(detail.isEmpty ? "" : " — \(detail)")")
        if !passed { ok = false }
    }
    let env = ProcessInfo.processInfo.environment
    let port = Int(env["SPIKE_PORT"] ?? "2222")!
    let user = env["SPIKE_USER"] ?? NSUserName()
    let keyData = try! Data(contentsOf: URL(fileURLWithPath: env["SPIKE_KEY"]!))
    let conn: SSHConnection
    do {
        conn = try await SSHConnection.connect(host: "127.0.0.1", port: port, username: user,
                                               auth: [.publicKey(.init(privateKey: keyData))],
                                               verifier: FingerprintVerifier(expected: env["SPIKE_FINGERPRINT"]!))
    } catch {
        print("✘ connect — \(error)")
        exit(1)
    }

    let local = PortForwardListener(port: 0, target: .fixed(host: "127.0.0.1", port: port))
    do {
        try await local.start(on: conn)
        let first = await banner(through: local.actualPort)
        let second = await banner(through: local.actualPort)
        check("local forward carries two tunnels", first?.hasPrefix("SSH-2.0-") == true && second?.hasPrefix("SSH-2.0-") == true,
              "port \(local.actualPort), \(first ?? "nothing")")
    } catch { check("local forward carries two tunnels", false, "\(error)") }

    let clash = PortForwardListener(port: local.actualPort, target: .socks5)
    do {
        try await clash.start(on: conn)
        clash.stop()
        check("a busy port is refused", false, "started anyway")
    } catch { check("a busy port is refused", true, "\(error)") }

    let dynamic = PortForwardListener(port: 0, target: .socks5)
    do {
        try await dynamic.start(on: conn)
        let viaSocks = await banner(through: dynamic.actualPort, socksTo: port)
        check("SOCKS5 forward connects", viaSocks?.hasPrefix("SSH-2.0-") == true, "port \(dynamic.actualPort), \(viaSocks ?? "nothing")")
        let socks4 = await greetingReply(through: dynamic.actualPort, greeting: Data([4, 1, 0]))
        check("a SOCKS4 greeting is refused", socks4 == Data([5, 0xFF]), socks4.map { "\($0)" } ?? "nothing")
    } catch { check("SOCKS5 forward connects", false, "\(error)") }

    let freedPort = dynamic.actualPort
    dynamic.stop()
    let again = PortForwardListener(port: freedPort, target: .socks5)
    do {
        try await again.start(on: conn)
        again.stop()
        check("stop releases the port", true)
    } catch { check("stop releases the port", false, "\(error)") }

    local.stop()
    await conn.close()
    print(ok ? "FORWARDS SELF-TEST PASSED" : "FORWARDS SELF-TEST FAILED")
    exit(ok ? 0 : 1)
}

/// Connects to a local tunnel port (through a SOCKS5 CONNECT when `socksTo` is set) and returns the
/// first line the destination sends; nil when nothing comes back.
func banner(through tunnelPort: Int, socksTo targetPort: Int? = nil) async -> String? {
    let tcp = NWConnection(host: "127.0.0.1", port: NWEndpoint.Port(rawValue: UInt16(clamping: tunnelPort))!, using: .tcp)
    tcp.start(queue: DispatchQueue(label: "sshail.forwards.client"))
    defer { tcp.cancel() }
    func send(_ data: Data) async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            tcp.send(content: data, contentContext: .defaultStream, isComplete: false,
                      completion: .contentProcessed { error in
                if let error { continuation.resume(throwing: error) } else { continuation.resume() }
            })
        }
    }
    func receive(_ count: Int) async throws -> Data {
        var data = Data()
        while data.count < count {
            let chunk = try await receiveChunk(tcp, minimum: count - data.count, maximum: count - data.count)
            if chunk.isEmpty { throw SSHError.channelClosed }
            data.append(chunk)
        }
        return data
    }
    do {
        if let targetPort {
            try await send(Data([5, 1, 0]))
            let reply = try await receive(2)
            guard reply == Data([5, 0]) else { return nil }
            try await send(Data([5, 1, 0, 1, 127, 0, 0, 1, UInt8(targetPort >> 8), UInt8(targetPort & 0xFF)]))
            let connected = try await receive(10)
            guard connected[0] == 5, connected[1] == 0 else { return nil }
        }
        var line = Data()
        while line.count < 256, !line.contains(0x0A) {
            let chunk = try await receiveChunk(tcp, minimum: 1, maximum: 256)
            if chunk.isEmpty { break }
            line.append(chunk)
        }
        return String(decoding: line.prefix { $0 != 0x0A }, as: UTF8.self)
    } catch {
        return nil
    }
}

/// Sends `greeting` to a tunnel port and returns the two bytes it answers (nil when it just closes).
func greetingReply(through tunnelPort: Int, greeting: Data) async -> Data? {
    let tcp = NWConnection(host: "127.0.0.1", port: NWEndpoint.Port(rawValue: UInt16(clamping: tunnelPort))!, using: .tcp)
    tcp.start(queue: DispatchQueue(label: "sshail.forwards.client"))
    defer { tcp.cancel() }
    do {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            tcp.send(content: greeting, contentContext: .defaultStream, isComplete: false,
                      completion: .contentProcessed { error in
                if let error { continuation.resume(throwing: error) } else { continuation.resume() }
            })
        }
        return try await receiveChunk(tcp, minimum: 2, maximum: 2)
    } catch {
        return nil
    }
}

/// One `receive` call as a continuation (the SDK has no async variant).
func receiveChunk(_ tcp: NWConnection, minimum: Int, maximum: Int) async throws -> Data {
    try await withCheckedThrowingContinuation { continuation in
        tcp.receive(minimumIncompleteLength: minimum, maximumLength: maximum) { content, _, _, error in
            if let error { continuation.resume(throwing: error) } else { continuation.resume(returning: content ?? Data()) }
        }
    }
}

let args = CommandLine.arguments
if args.count > 1, args[1] == "smoke" {
    await smoke()
} else if args.count > 1, args[1] == "kdf" {
    await kdf()
} else if args.count > 1, args[1] == "keychain" {
    keychain()
} else if args.count > 1, args[1] == "keys" {
    await keys()
} else if args.count > 1, args[1] == "vault" {
    await vault()
} else if args.count > 1, args[1] == "forwards" {
    await forwards()
} else {
    print("usage: sshail smoke   (env: SPIKE_PORT SPIKE_USER SPIKE_KEY SPIKE_FINGERPRINT SPIKE_DIR [SSH_AUTH_SOCK])")
    print("       sshail kdf     (Argon2id timing for the vault profiles; run the release build)")
    print("       sshail keychain (Keychain round trip; run the release build)")
    print("       sshail keys     (generate + inspect + PuTTY import; env: SPIKE_PPK_DIR [SPIKE_PORT SPIKE_USER SPIKE_FINGERPRINT SPIKE_AUTHORIZED_KEYS])")
    print("       sshail vault    (vault format self-test; env: SPIKE_VAULT_DIR)")
    print("       sshail forwards (local + SOCKS5 listeners over direct-tcpip; env: SPIKE_PORT SPIKE_USER SPIKE_KEY SPIKE_FINGERPRINT)")
    print("libssh2 \(LibSSH2.version), \(LibSSH2.openSSLVersion)")
}
