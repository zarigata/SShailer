import Foundation

/// Opt-in diagnostics for the engine. Set `SSHAILER_DEBUG=1` in the environment to trace to stderr.
/// Compiled in (it is a handful of bytes) so support sessions can ask for it.
enum Log {
    private static let enabled = ProcessInfo.processInfo.environment["SSHAILER_DEBUG"] != nil

    /// Appends a line to stderr when tracing is on. `message` is only evaluated when enabled.
    static func debug(_ message: @autoclosure () -> String) {
        guard enabled else { return }
        FileHandle.standardError.write(Data((message() + "\n").utf8))
    }
}
