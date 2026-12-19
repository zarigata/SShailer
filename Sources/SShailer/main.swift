import AppKit
import AgentKit
import AIKit
import SSHCore
import SwiftTerm
import TerminalKit
import VaultCore

// Phase 0 spikes over one AppKit window hosting a SwiftTerm TerminalView. Replaced by the real SwiftUI app in Phase 1.
//   SShailer                        interactive SSH shell (SPIKE_PORT SPIKE_USER SPIKE_KEY SPIKE_FINGERPRINT)
//   SShailer --self-test            A1: types a command, checks echo + PTY size, resize, render, settled phys_footprint
//   SShailer --agent-test           A4: Secure Enclave key served by the in-process agent; signing needs Touch ID
//   SShailer --ai-test              A6: Ollama NDJSON + OpenAI-compatible SSE streaming, first token latency, cancel
//   SShailer --eject-test           A7: locks when the vault's volume is detached (SPIKE_DMG = disk image path)
//   SShailer --launch-check         A8: window paints from inside an .app bundle, then exits (scripts/build-app.sh)

struct FingerprintVerifier: HostKeyVerifier {
    let expected: String
    func verify(host: String, port: Int, key: HostKey) async -> Bool { key.fingerprint == expected }
}

struct SpikeTarget {
    let port: Int
    let user: String
    let key: Data
    let fingerprint: String

    init(_ env: [String: String] = ProcessInfo.processInfo.environment) throws {
        guard let port = Int(env["SPIKE_PORT"] ?? ""), let user = env["SPIKE_USER"],
              let keyPath = env["SPIKE_KEY"], let fingerprint = env["SPIKE_FINGERPRINT"] else {
            throw SSHError.invalidState("set SPIKE_PORT, SPIKE_USER, SPIKE_KEY and SPIKE_FINGERPRINT")
        }
        self.port = port
        self.user = user
        self.key = try Data(contentsOf: URL(fileURLWithPath: keyPath))
        self.fingerprint = fingerprint
    }
}

/// Resident set size of this process in KB, as `ps -o rss=` reports it.
func currentRSSKB() -> Int? {
    let process = Process()
    process.executableURL = URL(fileURLWithPath: "/bin/ps")
    process.arguments = ["-o", "rss=", "-p", String(getpid())]
    let pipe = Pipe()
    process.standardOutput = pipe
    process.standardError = FileHandle.nullDevice
    guard (try? process.run()) != nil else { return nil }
    let output = String(decoding: pipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
    process.waitUntilExit()
    return Int(output.trimmingCharacters(in: .whitespacesAndNewlines))
}

/// Physical footprint in bytes: what Activity Monitor's "Memory" column shows for this process.
/// Unlike RSS it excludes shared system-framework pages, so it is the number the RAM budget should track.
func currentFootprintBytes() -> UInt64? {
    var info = task_vm_info_data_t()
    var count = mach_msg_type_number_t(MemoryLayout<task_vm_info_data_t>.size / MemoryLayout<natural_t>.size)
    let kr = withUnsafeMutablePointer(to: &info) {
        $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
            task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO), $0, &count)
        }
    }
    return kr == KERN_SUCCESS ? info.phys_footprint : nil
}

/// `SPIKE_RSS_TRACE=1` prints RSS + footprint at each stage of a spike; the memory-budget breakdown for A8.
func traceRSS(_ stage: String) {
    guard ProcessInfo.processInfo.environment["SPIKE_RSS_TRACE"] != nil, let kb = currentRSSKB() else { return }
    let fp = Double(currentFootprintBytes() ?? 0) / 1_048_576
    print(String(format: "  rss %-28@ %7d KB (%.1f MB)  footprint %.1f MB", stage as NSString, kb, Double(kb) / 1024, fp))
}

/// Runs a command to completion and returns its output; a non-zero exit throws with the output instead.
/// `environment` is merged over this process's environment.
@discardableResult
func runTool(_ path: String, _ arguments: [String], environment: [String: String] = [:]) async throws -> String {
    let (status, output) = await Task.detached { () -> (Int32, String) in
        let process = Process()
        process.executableURL = URL(fileURLWithPath: path)
        process.arguments = arguments
        if !environment.isEmpty {
            process.environment = ProcessInfo.processInfo.environment.merging(environment) { _, new in new }
        }
        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = pipe
        do { try process.run() } catch { return (1, "\(error)") }
        let output = String(decoding: pipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
            .trimmingCharacters(in: .whitespacesAndNewlines)
        process.waitUntilExit()
        return (process.terminationStatus, output)
    }.value
    guard status == 0 else { throw SSHError.invalidState("\(path) \(arguments.first ?? "") exited \(status): \(output)") }
    return output
}

/// Named pass/fail lines for one spike; the summary line is `<label> PASSED` or `<label> FAILED (<n>)`.
struct Checks {
    var failures = 0
    mutating func check(_ name: String, _ ok: Bool, _ detail: String = "") {
        print("\(ok ? "✔" : "✘") \(name)\(detail.isEmpty ? "" : " — \(detail)")")
        if !ok { failures += 1 }
    }
}

@MainActor
final class SpikeAppDelegate: NSObject, NSApplicationDelegate {
    static let initialSize = NSSize(width: 1000, height: 640)
    let window = NSWindow(contentRect: NSRect(origin: .zero, size: SpikeAppDelegate.initialSize),
                          styleMask: [.titled, .closable, .resizable, .miniaturizable],
                          backing: .buffered, defer: false)
    let terminal = TerminalView(frame: NSRect(origin: .zero, size: SpikeAppDelegate.initialSize))
    let session = SSHTerminalSession()
    private var connection: SSHConnection?
    private var detachExited: Date?

    func applicationDidFinishLaunching(_ notification: Notification) {
        setvbuf(stdout, nil, _IONBF, 0)
        traceRSS("app launched, view built")
        window.isReleasedWhenClosed = false
        window.title = "SShailer spike"
        window.contentView = terminal
        window.center()
        window.makeKeyAndOrderFront(nil)
        window.makeFirstResponder(terminal)
        NSApp.activate(ignoringOtherApps: true)
        traceRSS("window on screen")
        terminal.terminalDelegate = session
        session.onTitleChange = { [weak self] in self?.window.title = $0 }

        switch CommandLine.arguments.dropFirst().first {
        case "--self-test": Task { await self.connect(selfTest: true) }
        case "--agent-test": Task { await self.runAgentTest() }
        case "--ai-test": Task { await self.runAITest() }
        case "--eject-test": Task { await self.runEjectTest() }
        case "--launch-check": Task { await self.runLaunchCheck() }
        default: Task { await self.connect(selfTest: false) }
        }
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }

    private func connect(selfTest: Bool) async {
        do {
            let target = try SpikeTarget()
            let connection = try await SSHConnection.connect(host: "127.0.0.1", port: target.port, username: target.user,
                                                              auth: [.publicKey(.init(privateKey: target.key))],
                                                              verifier: FingerprintVerifier(expected: target.fingerprint))
            self.connection = connection
            let dims = terminal.terminalDimensions
            let shell = try await connection.openShell(cols: dims.cols, rows: dims.rows)
            session.attach(shell, to: terminal)
            session.onDisconnect = { error in print(error.map { "disconnected: \($0)" } ?? "shell exited") }
            traceRSS("ssh connected + shell")
            if selfTest { await runSelfTest() }
        } catch {
            print("connect failed: \(error)")
            if selfTest { exit(1) }
        }
    }

    // MARK: - Shared test helpers

    private func waitFor(_ what: String, timeout: TimeInterval = 15, _ condition: () -> Bool) async -> Bool {
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            if condition() { return true }
            try? await Task.sleep(for: .milliseconds(50))
        }
        print("  timeout waiting for \(what)")
        return false
    }

    private func finish(_ label: String, _ checks: Checks) -> Never {
        print("\(label) \(checks.failures == 0 ? "PASSED" : "FAILED (\(checks.failures))")")
        exit(checks.failures == 0 ? 0 : 1)
    }

    /// Draws the view offscreen and looks for more than one colour: proof that AppKit paints the terminal.
    private func rendersContent() -> Bool {
        guard let bitmap = terminal.bitmapImageRepForCachingDisplay(in: terminal.bounds),
              let pixels = bitmap.bitmapData, bitmap.bitsPerPixel == 32 else { return false }
        terminal.cacheDisplay(in: terminal.bounds, to: bitmap)
        var colours = Set<UInt32>()
        for y in stride(from: 0, to: bitmap.pixelsHigh, by: 8) {
            for x in stride(from: 0, to: bitmap.pixelsWide, by: 8) {
                let o = y * bitmap.bytesPerRow + x * 4
                colours.insert(UInt32(pixels[o]) << 24 | UInt32(pixels[o + 1]) << 16 | UInt32(pixels[o + 2]) << 8 | UInt32(pixels[o + 3]))
            }
        }
        return colours.count > 1
    }

    // MARK: - A1 self-test (window renders, typing works, phys_footprint ≤ 80 MB)

    private func runSelfTest() async {
        var checks = Checks()
        func screen() -> String { terminal.visibleRowsText(0..<terminal.terminalDimensions.rows).joined(separator: "\n") }

        // A login shell may discard typeahead that lands before its first prompt: wait for output first.
        let dims = terminal.terminalDimensions
        let prompted = await waitFor("first prompt") { !screen().trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }
        checks.check("shell output reaches the screen (\(dims.cols)x\(dims.rows))", prompted)
        guard prompted else { finish("A1 SELF-TEST", checks) }
        try? await Task.sleep(for: .milliseconds(200))

        // The command line goes in through the view's inputSender (the paste path), the Return key through
        // the view's keyDown (the path every physical key press takes).
        terminal.inputSender.send(data: ArraySlice("echo SPIKE_OK $((40+2)) size=$(stty size)".utf8))
        pressReturn()
        let expected = "SPIKE_OK 42 size=\(dims.rows) \(dims.cols)"
        let typed = await waitFor("echo output") { screen().contains(expected) }
        checks.check("typing works", typed, "\"\(expected)\" on screen: \(typed)")

        // Memory at the standard window size, once idle. The gate is phys_footprint (Activity Monitor's Memory
        // column): `ps -o rss=` also counts ~50 MB of shared system-framework pages plus the window's 20 MB
        // IOSurface backing store, so even an empty AppKit window is ~70 MB RSS on macOS 26 (docs/spike-results.md).
        // First paint warms CoreText and friends; those pages go back to the OS within seconds, so sample footprint
        // each second until two samples differ by less than 1 MB. SPIKE_HOLD=<seconds> adds a fixed wait first.
        // Measured before the render check: that offscreen bitmap is test instrumentation, not app memory.
        if let hold = ProcessInfo.processInfo.environment["SPIKE_HOLD"], let seconds = UInt32(hold) {
            print("holding \(seconds)s before the memory check…"); try? await Task.sleep(for: .seconds(seconds))
        }
        var previous: UInt64 = 0
        var samples = 0
        for _ in 0..<15 {
            try? await Task.sleep(for: .seconds(1))
            let current = currentFootprintBytes() ?? 0
            samples += 1
            if current > 0, abs(Int64(current) - Int64(previous)) < 1_048_576 { break }
            previous = current
        }
        if let kb = currentRSSKB() {
            print(String(format: "  ps -o rss= %d KB = %.1f MB at %dx%d (reported, not gated)", kb, Double(kb) / 1024, Int(window.frame.width), Int(window.frame.height)))
        }
        if let bytes = currentFootprintBytes() {
            let mb = Double(bytes) / 1_048_576
            checks.check("phys_footprint ≤ 80 MB", bytes <= 80 * 1_048_576, String(format: "%.1f MB after %d s settled", mb, samples))
        } else {
            checks.check("phys_footprint ≤ 80 MB", false, "task_info unavailable")
        }

        let rendered = rendersContent()
        checks.check("window renders", rendered, rendered ? "offscreen bitmap has text pixels" : "offscreen bitmap is blank")

        let before = terminal.terminalDimensions
        window.setContentSize(NSSize(width: 700, height: 420))
        let resized = await waitFor("view resize") { self.terminal.terminalDimensions != before }
        if resized {
            // The pty-req is chained ahead of the next write, so a short pause is only for the server's sake.
            try? await Task.sleep(for: .milliseconds(250))
            let now = terminal.terminalDimensions
            terminal.inputSender.send(data: ArraySlice("stty size".utf8))
            pressReturn()
            let reached = await waitFor("stty after resize") { screen().contains("\(now.rows) \(now.cols)") }
            checks.check("resize reaches the PTY", reached, "\(before.cols)x\(before.rows) → \(now.cols)x\(now.rows)")
        } else {
            checks.check("resize reaches the PTY", false)
        }
        traceRSS("after resize")
        finish("A1 SELF-TEST", checks)
    }

    /// A real Return key event delivered to the view's keyDown.
    private func pressReturn() {
        let event = NSEvent.keyEvent(with: .keyDown, location: .zero, modifierFlags: [],
                                     timestamp: ProcessInfo.processInfo.systemUptime, windowNumber: window.windowNumber,
                                     context: nil, characters: "\r", charactersIgnoringModifiers: "\r",
                                     isARepeat: false, keyCode: 36)!
        terminal.keyDown(with: event)
    }

    // MARK: - A4 agent + Secure Enclave (ssh-add -l lists the key; ssh and libssh2 sign after Touch ID)

    private func runAgentTest() async {
        setvbuf(stdout, nil, _IONBF, 0)  // a Touch ID prompt can stall the run; keep every line on disk
        var checks = Checks()
        let env = ProcessInfo.processInfo.environment
        // SPIKE_AGENT_SOFTWARE_KEY=1 serves a plain in-memory key: same wire path, no Touch ID prompt.
        let software = env["SPIKE_AGENT_SOFTWARE_KEY"] != nil
        let identity: P256Identity
        do {
            identity = try software ? P256Identity.inMemory(comment: "SShailer spike key")
                                    : P256Identity(comment: "SShailer spike key")
        } catch {
            checks.check("identity generated", false, "\(error)")
            finish("A4 AGENT-TEST", checks)
        }
        checks.check("identity generated", true, "\(identity.publicKeyBlob.sshAlgorithmName ?? "?"), \(software ? "software key" : "private key never leaves the chip")")

        let agent = SSHAgentServer(identities: [identity])
        do {
            try await agent.start()
        } catch {
            checks.check("agent listens", false, "\(error)")
            finish("A4 AGENT-TEST", checks)
        }
        // `finish` exits the process, so a `defer` would never run; every exit below goes through `done`.
        func done() -> Never {
            agent.stop()
            finish("A4 AGENT-TEST", checks)
        }
        checks.check("agent listens", true, agent.socketPath)

        // Authorise the key on the spike sshd and hand the OpenSSH client its public half.
        guard let keyPath = env["SPIKE_KEY"], let fingerprint = env["SPIKE_FINGERPRINT"], let port = Int(env["SPIKE_PORT"] ?? ""),
              let user = env["SPIKE_USER"] else {
            checks.check("SPIKE_* environment", false, "set SPIKE_PORT, SPIKE_USER, SPIKE_KEY and SPIKE_FINGERPRINT")
            done()
        }
        let directory = URL(fileURLWithPath: keyPath).deletingLastPathComponent()
        let pubKeyFile = directory.appendingPathComponent("se_key.pub")
        let authorizedKeys = directory.appendingPathComponent("authorized_keys")
        let line = identity.authorizedKeysLine
        do {
            try (line + "\n").write(to: pubKeyFile, atomically: true, encoding: .utf8)
            let existing = (try? String(contentsOf: authorizedKeys, encoding: .utf8)) ?? ""
            let kept = existing.split(separator: "\n", omittingEmptySubsequences: true)
                .filter { !$0.contains(identity.publicKeyBlob.base64EncodedString()) }
            try ((kept + [Substring(line)]).map(String.init).joined(separator: "\n") + "\n").write(to: authorizedKeys, atomically: true, encoding: .utf8)
        } catch {
            checks.check("public key installed", false, "\(error)")
            done()
        }
        let agentEnvironment = ["SSH_AUTH_SOCK": agent.socketPath]
        let listed = try? await runTool("/usr/bin/ssh-add", ["-l"], environment: agentEnvironment)
        checks.check("ssh-add -l lists the key", listed.map { $0.contains("(ECDSA)") } ?? false, listed ?? "ssh-add failed")
        // Listing needs no Touch ID, so unattended runs stop here.
        if env["SPIKE_AGENT_LIST_ONLY"] != nil { done() }
        // SPIKE_AGENT_HOLD=<seconds> keeps the agent up so `ssh -v` can be driven by hand.
        if let hold = env["SPIKE_AGENT_HOLD"], let seconds = UInt32(hold) {
            print("holding \(seconds)s with the agent up…"); try? await Task.sleep(for: .seconds(seconds)); done()
        }

        if !software { print("  touch Touch ID when prompted — two prompts follow") }
        let started = Date()

        // 1. The OpenSSH client signs through the agent (one Touch ID prompt).
        let sshArguments = ["-p", "\(port)", "-o", "IdentityAgent=\(agent.socketPath)", "-o", "IdentitiesOnly=yes", "-i", pubKeyFile.path,
                            "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR",
                            "\(user)@127.0.0.1", "echo SSH_OK"]
        let ssh: String
        do { ssh = try await runTool("/usr/bin/ssh", sshArguments, environment: agentEnvironment) }
        catch { ssh = "\(error)" }
        checks.check("ssh authenticates through the agent", ssh.contains("SSH_OK"), ssh)
        print("  ssh step took \(Int(Date().timeIntervalSince(started) * 1000)) ms including the prompt")

        // 2. Our own engine signs through the agent (second Touch ID prompt).
        do {
            let connection = try await SSHConnection.connect(host: "127.0.0.1", port: port, username: user,
                                                              auth: [.agent(socketPath: agent.socketPath)],
                                                              verifier: FingerprintVerifier(expected: fingerprint))
            let result = try await connection.run("echo LIBSSH2_OK")
            await connection.close()
            let output = String(decoding: result.output, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
            checks.check("libssh2 agent auth", result.exitStatus == 0 && output == "LIBSSH2_OK", "\(output), \(Int(Date().timeIntervalSince(started) * 1000)) ms for both prompts")
        } catch {
            checks.check("libssh2 agent auth", false, "\(error)")
        }
        done()
    }

    // MARK: - A6 AI streaming (first token latency, cancel leaves no request running)

    private struct StreamResult {
        var firstTokenMS: Int?
        var pieces = 0
        var text = ""
        var totalMS = 0
        /// Requests open right after the first piece: proves `activeRequestCount` really sees live streams.
        var openWhileStreaming = 0
        var error: String?

        var summary: String {
            if let error { return "error: \(error)" }
            return "first token \(firstTokenMS ?? 0) ms, \(pieces) pieces, \(text.count) chars in \(totalMS) ms, \(openWhileStreaming) request open while streaming, \"\(text.prefix(60))\""
        }
    }

    /// Consumes one stream to its end and times it.
    private func streamed(_ provider: AIProvider, _ request: ChatRequest, model: String) async -> StreamResult {
        let started = Date()
        var result = StreamResult()
        do {
            for try await piece in provider.stream(request, model: model) {
                if result.pieces == 0 {
                    result.firstTokenMS = Int(Date().timeIntervalSince(started) * 1000)
                    result.openWhileStreaming = await provider.activeRequestCount
                }
                result.pieces += 1
                result.text += piece
            }
        } catch {
            result.error = "\(error)"
        }
        result.totalMS = Int(Date().timeIntervalSince(started) * 1000)
        print("  \(provider.name): \(result.summary)")
        return result
    }

    private func runAITest() async {
        var checks = Checks()
        let env = ProcessInfo.processInfo.environment
        let base = env["SPIKE_AI_BASE"] ?? "http://127.0.0.1:11434"
        let model = env["SPIKE_AI_MODEL"] ?? "smollm2:135m"
        // One Ollama server speaks both protocols: native NDJSON on /api/chat and OpenAI-compatible SSE on /v1.
        let providers: [any AIProvider] = [OllamaProvider(baseURL: base), OpenAICompatibleProvider(baseURL: base + "/v1")]

        let status = await providers[0].probe()
        checks.check("probe", status.isRunning, "\(status.version ?? "no version") at \(base)")
        guard status.isRunning else { finish("A6 AI-TEST", checks) }

        for provider in providers {
            do {
                let models = try await provider.listModels()
                checks.check("\(provider.name) lists models", models.contains { $0.name == model }, models.map(\.name).joined(separator: ", "))
            } catch {
                checks.check("\(provider.name) lists models", false, "\(error)")
            }
        }

        let request = ChatRequest(messages: [.user("Say hi in three words.")])
        for provider in providers {
            let result = await streamed(provider, request, model: model)
            let ok = result.error == nil && !result.text.isEmpty && (result.firstTokenMS ?? .max) <= 10_000
            checks.check("\(provider.name) streams, first token ≤ 10 s", ok, result.summary)
        }

        // Cancel mid-stream: the consumer cancels itself after two pieces. Nothing may arrive after that,
        // and the HTTP request must be gone from the session within 1 s.
        let openai = providers[1]
        let consumer = Task.detached { () -> (StreamResult, Int, Date?) in
            var result = StreamResult()
            var late = 0
            var cancelAt: Date?
            let started = Date()
            do {
                for try await piece in openai.stream(ChatRequest(messages: [.user("Count from 1 to 60, one number per line.")]), model: model) {
                    if result.pieces == 2 { late += 1; continue }
                    if result.pieces == 0 { result.firstTokenMS = Int(Date().timeIntervalSince(started) * 1000) }
                    result.pieces += 1
                    result.text += piece
                    if result.pieces == 2 {
                        withUnsafeCurrentTask { $0?.cancel() }
                        cancelAt = Date()
                    }
                }
            } catch is CancellationError {
            } catch {
                result.error = "\(error)"
            }
            return (result, late, cancelAt)
        }
        let (partial, late, cancelAt) = await consumer.value
        var active = await openai.activeRequestCount
        let deadline = Date().addingTimeInterval(1.0)
        while active > 0 && Date() < deadline {
            try? await Task.sleep(for: .milliseconds(20))
            active = await openai.activeRequestCount
        }
        let goneMS = cancelAt.map { Int(Date().timeIntervalSince($0) * 1000) } ?? -1
        checks.check("cancel mid-stream leaves no request running", late == 0 && active == 0 && partial.error == nil,
                     "got \(late) pieces after cancel, \(active) requests in the session \(goneMS) ms later; kept \"\(partial.text.prefix(40))\"")
        finish("A6 AI-TEST", checks)
    }

    // MARK: - A7 eject-lock (lock fires within 1 s of detach)

    private func runEjectTest() async {
        var checks = Checks()
        let image = URL(fileURLWithPath: ProcessInfo.processInfo.environment["SPIKE_DMG"] ?? "/tmp/sshailer-spike.dmg")
        let volume = URL(fileURLWithPath: "/Volumes/SShailerSpike")
        let vault = volume.appendingPathComponent("keys.ssvlt")
        var mountedAt: Date?
        var lockedAt: Date?
        // A vault is "open" whenever its volume is mounted; the monitor's unmount callback is the lock.
        let monitor = VolumeMonitor(
            onMount: { url in if VolumeMonitor.path(vault.path, isOn: url) { mountedAt = Date() } },
            onUnmount: { url in
                print("  volume gone: \(url.path)")
                if VolumeMonitor.path(vault.path, isOn: url) { lockedAt = Date() }
            })
        defer { withExtendedLifetime(monitor) {} }

        do {
            _ = try? await runTool("/usr/bin/hdiutil", ["detach", volume.path]) // leftover from an earlier run
            try await runTool("/usr/bin/hdiutil", ["create", "-size", "20m", "-fs", "APFS", "-volname", "SShailerSpike", "-ov", image.path])
            try await runTool("/usr/bin/hdiutil", ["attach", "-nobrowse", "-mountpoint", volume.path, image.path])
        } catch {
            checks.check("disk image attached", false, "\(error)")
            finish("A7 EJECT-TEST", checks)
        }
        let mounted = await waitFor("mount notification") { mountedAt != nil }
        checks.check("mount notification", mounted, mountedAt == nil ? "" : "\(volume.path)")
        try? Data("vault".utf8).write(to: vault)

        // 1. Clean eject while the vault is open.
        var detachStarted = Date()
        Task.detached {
            _ = try? await runTool("/usr/bin/hdiutil", ["detach", volume.path])
            await MainActor.run { self.detachExited = Date() }
        }
        _ = await waitFor("lock after detach") { lockedAt != nil }
        _ = await waitFor("hdiutil exit") { self.detachExited != nil }
        let detachMilliseconds = lockedAt.map { Int($0.timeIntervalSince(detachStarted) * 1000) }
        checks.check("lock fires within 1 s of detach", detachMilliseconds.map { $0 <= 1000 } ?? false,
                     detachMilliseconds.map { "\($0) ms after `hdiutil detach` started; hdiutil itself exited after \(Int((detachExited ?? detachStarted).timeIntervalSince(detachStarted) * 1000)) ms" } ?? "")

        // 2. Forced eject with the vault file still open — the "drive pulled out" case.
        do {
            try await runTool("/usr/bin/hdiutil", ["attach", "-nobrowse", "-mountpoint", volume.path, image.path])
        } catch {
            checks.check("disk image re-attached", false, "\(error)")
            finish("A7 EJECT-TEST", checks)
        }
        let remounted = await waitFor("second mount notification") { mountedAt.map { $0 > detachStarted } ?? false }
        checks.check("re-attach after eject", remounted)
        let handle = try? FileHandle(forWritingTo: vault)
        lockedAt = nil
        detachStarted = Date()
        Task.detached { try? await runTool("/usr/bin/hdiutil", ["detach", "-force", volume.path]) }
        _ = await waitFor("lock after forced detach") { lockedAt != nil }
        let forceMilliseconds = lockedAt.map { Int($0.timeIntervalSince(detachStarted) * 1000) }
        checks.check("lock fires within 1 s of forced detach with the vault open", forceMilliseconds.map { $0 <= 1000 } ?? false,
                     forceMilliseconds.map { "\($0) ms" } ?? "")
        try? handle?.close()
        finish("A7 EJECT-TEST", checks)
    }

    // MARK: - A8 launch check (launches from Finder: `open SShailer.app --args --launch-check`)

    private func runLaunchCheck() async {
        var checks = Checks()
        let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "dev"
        terminal.feed(text: "SShailer \(version) launch check from \(Bundle.main.bundlePath)\r\n")
        try? await Task.sleep(for: .milliseconds(500))
        checks.check("running from an .app bundle", Bundle.main.bundleURL.pathExtension == "app", Bundle.main.bundlePath)
        checks.check("window is on screen", window.isVisible)
        let rendered = rendersContent()
        checks.check("terminal paints", rendered, rendered ? "offscreen bitmap has text pixels" : "offscreen bitmap is blank")
        traceRSS("launch check")
        finish("A8 LAUNCH CHECK", checks)
    }
}

traceRSS("process start")
let delegate = SpikeAppDelegate()
let app = NSApplication.shared
app.delegate = delegate
app.setActivationPolicy(.regular)
app.run()
