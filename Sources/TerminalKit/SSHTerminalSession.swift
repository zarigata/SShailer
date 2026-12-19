import Foundation
import SSHCore
import SwiftTerm

/// One terminal tab: pumps an SSH shell channel into a SwiftTerm view and sends the view's
/// keystrokes back. Delegate callbacks arrive on the main actor; the read loop runs off it.
@MainActor
public final class SSHTerminalSession: NSObject, TerminalViewDelegate {
    /// OSC 0/2 title from the remote side.
    public var onTitleChange: ((String) -> Void)?
    /// Fires once when the shell ends: nil = clean EOF, otherwise the transport error.
    public var onDisconnect: ((SSHError?) -> Void)?

    private var channel: SSHChannel?
    private var writeChain: Task<Void, Never>?

    /// Starts reading `shell` into `terminal`. Must be called before the user can type.
    public func attach(_ shell: SSHChannel, to terminal: TerminalView) {
        channel = shell
        let feed = terminal.feedSender
        Task.detached(priority: .userInitiated) { [weak self] in
            var failure: SSHError?
            while true {
                do {
                    let data = try await shell.read()
                    if data.isEmpty { break }
                    feed.feed(byteArray: ArraySlice(data))
                } catch {
                    failure = error as? SSHError ?? .channelClosed
                    break
                }
            }
            await self?.ended(failure)
        }
    }

    /// Closes the shell channel. Safe to call more than once.
    public func close() async {
        let shell = channel
        channel = nil
        writeChain = nil
        await shell?.close()
    }

    // MARK: - TerminalViewDelegate

    public func send(source: TerminalView, data: ArraySlice<UInt8>) {
        let bytes = Data(data)
        enqueue { try await $0.write(bytes) }
    }

    public func sizeChanged(source: TerminalView, newCols: Int, newRows: Int) {
        enqueue { try await $0.resize(cols: newCols, rows: newRows) }
    }

    public func setTerminalTitle(source: TerminalView, title: String) {
        onTitleChange?(title)
    }

    public func hostCurrentDirectoryUpdate(source: TerminalView, directory: String?) {}
    public func scrolled(source: TerminalView, position: Double) {}
    public func rangeChanged(source: TerminalView, startY: Int, endY: Int) {}

    // MARK: - Helpers

    /// Writes and resizes share one chain so their order on the wire is the order the user produced them.
    private func enqueue(_ operation: @escaping @Sendable (SSHChannel) async throws -> Void) {
        guard let channel else { return }
        writeChain = Task { [previous = writeChain] in
            await previous?.value
            // A dead channel is reported by the read loop; nothing to do here.
            try? await operation(channel)
        }
    }

    private func ended(_ error: SSHError?) {
        guard channel != nil else { return } // closed by us
        channel = nil
        onDisconnect?(error)
    }
}
