import AppKit

/// Calls back when a volume appears or disappears. A vault that lives on a volume must lock when that
/// volume goes away, whether it is ejected cleanly, force-ejected, or the drive is pulled out.
public final class VolumeMonitor {
    /// Receives the volume's mount point, e.g. `/Volumes/SShailer`. Runs on the main actor.
    public typealias Handler = @MainActor @Sendable (URL) -> Void

    private var tokens: [NSObjectProtocol] = []

    public init(onMount: @escaping Handler = { _ in }, onUnmount: @escaping Handler = { _ in }) {
        let center = NSWorkspace.shared.notificationCenter
        // NSWorkspace delivers these on the main thread (operationQueue nil = synchronous on the posting thread),
        // and the posting thread for mount/unmount is main; assumeIsolated only tells the compiler.
        tokens = [
            center.addObserver(forName: NSWorkspace.didMountNotification, object: nil, queue: .main) { note in
                if let url = Self.mountPoint(note) { MainActor.assumeIsolated { onMount(url) } }
            },
            center.addObserver(forName: NSWorkspace.didUnmountNotification, object: nil, queue: .main) { note in
                if let url = Self.mountPoint(note) { MainActor.assumeIsolated { onUnmount(url) } }
            },
        ]
    }

    deinit {
        tokens.forEach { NSWorkspace.shared.notificationCenter.removeObserver($0) }
    }

    private static func mountPoint(_ note: Notification) -> URL? {
        note.userInfo?[NSWorkspace.volumeURLUserInfoKey] as? URL
    }

    /// True when `path` (a file or directory) is on the volume mounted at `volume`.
    public static func path(_ path: String, isOn volume: URL) -> Bool {
        path == volume.path || path.hasPrefix(volume.path + "/")
    }
}
