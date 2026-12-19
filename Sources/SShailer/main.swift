import AppKit
import SSHCore
import SwiftTerm
import TerminalKit

// A1 terminal spike: one AppKit window hosting a SwiftTerm TerminalView over a live SSH shell.
//   SShailer              interactive shell (connects with SPIKE_PORT SPIKE_USER SPIKE_KEY SPIKE_FINGERPRINT)
//   SShailer --self-test  types a command, checks echo + PTY size, resize, render, settled phys_footprint, exits 0/1
// Replaced by the real SwiftUI app in Phase 1.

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

/// `SPIKE_RSS_TRACE=1` prints RSS (KB) at each stage of the spike; the memory-budget breakdown for A8.
func traceRSS(_ stage: String) {
    guard ProcessInfo.processInfo.environment["SPIKE_RSS_TRACE"] != nil, let kb = currentRSSKB() else { return }
    let fp = Double(currentFootprintBytes() ?? 0) / 1_048_576
    print(String(format: "  rss %-28@ %7d KB (%.1f MB)  footprint %.1f MB", stage as NSString, kb, Double(kb) / 1024, fp))
}

@MainActor
final class SpikeAppDelegate: NSObject, NSApplicationDelegate {
    static let initialSize = NSSize(width: 1000, height: 640)
    let window = NSWindow(contentRect: NSRect(origin: .zero, size: SpikeAppDelegate.initialSize),
                          styleMask: [.titled, .closable, .resizable, .miniaturizable],
                          backing: .buffered, defer: false)
    let terminal = TerminalView(frame: NSRect(origin: .zero, size: SpikeAppDelegate.initialSize))
    let session = SSHTerminalSession()
    let selfTest = CommandLine.arguments.contains("--self-test")
    private var connection: SSHConnection?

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
        Task { await self.connect() }
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }

    private func connect() async {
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
            if selfTest { await self.runSelfTest() }
        } catch {
            print("connect failed: \(error)")
            if selfTest { exit(1) }
        }
    }

    // MARK: - Self-test (A1 acceptance: window renders, typing works, phys_footprint ≤ 80 MB)

    private func runSelfTest() async {
        var failures = 0
        func check(_ name: String, _ ok: Bool, _ detail: String = "") {
            print("\(ok ? "✔" : "✘") \(name)\(detail.isEmpty ? "" : " — \(detail)")")
            if !ok { failures += 1 }
        }
        func screen() -> String { terminal.visibleRowsText(0..<terminal.terminalDimensions.rows).joined(separator: "\n") }
        func waitFor(_ what: String, timeout: TimeInterval = 15, _ condition: () -> Bool) async -> Bool {
            let deadline = Date().addingTimeInterval(timeout)
            while Date() < deadline {
                if condition() { return true }
                try? await Task.sleep(for: .milliseconds(50))
            }
            print("  timeout waiting for \(what)")
            return false
        }

        // A login shell may discard typeahead that lands before its first prompt: wait for output first.
        let dims = terminal.terminalDimensions
        let prompted = await waitFor("first prompt") { !screen().trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }
        check("shell output reaches the screen (\(dims.cols)x\(dims.rows))", prompted)
        guard prompted else { finish(failures) }
        try? await Task.sleep(for: .milliseconds(200))

        // The command line goes in through the view's inputSender (the paste path), the Return key through
        // the view's keyDown (the path every physical key press takes).
        terminal.inputSender.send(data: ArraySlice("echo SPIKE_OK $((40+2)) size=$(stty size)".utf8))
        pressReturn()
        let expected = "SPIKE_OK 42 size=\(dims.rows) \(dims.cols)"
        let typed = await waitFor("echo output") { screen().contains(expected) }
        check("typing works", typed, "\"\(expected)\" on screen: \(typed)")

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
            check("phys_footprint ≤ 80 MB", bytes <= 80 * 1_048_576, String(format: "%.1f MB after %d s settled", mb, samples))
        } else {
            check("phys_footprint ≤ 80 MB", false, "task_info unavailable")
        }

        let rendered = rendersContent()
        check("window renders", rendered, rendered ? "offscreen bitmap has text pixels" : "offscreen bitmap is blank")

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
            check("resize reaches the PTY", reached, "\(before.cols)x\(before.rows) → \(now.cols)x\(now.rows)")
        } else {
            check("resize reaches the PTY", false)
        }
        traceRSS("after resize")
        finish(failures)
    }

    /// A real Return key event delivered to the view's keyDown.
    private func pressReturn() {
        let event = NSEvent.keyEvent(with: .keyDown, location: .zero, modifierFlags: [],
                                     timestamp: ProcessInfo.processInfo.systemUptime, windowNumber: window.windowNumber,
                                     context: nil, characters: "\r", charactersIgnoringModifiers: "\r",
                                     isARepeat: false, keyCode: 36)!
        terminal.keyDown(with: event)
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

    private func finish(_ failures: Int) -> Never {
        print(failures == 0 ? "A1 SELF-TEST PASSED" : "A1 SELF-TEST FAILED (\(failures))")
        exit(failures == 0 ? 0 : 1)
    }
}

traceRSS("process start")
let delegate = SpikeAppDelegate()
let app = NSApplication.shared
app.delegate = delegate
app.setActivationPolicy(.regular)
app.run()
