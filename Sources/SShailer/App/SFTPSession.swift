import AppKit
import Core
import Foundation
import Observation
import SSHCore

/// One SFTP window for a host: leases a pooled connection and shows one remote folder at a time.
/// Not a terminal tab, so it costs an SFTP channel only (a connected tab on the same host shares the connection).
@MainActor
@Observable
final class SFTPSession {
    let host: HostProfile
    private(set) var phase = SessionTab.Phase.idle
    /// Absolute remote path of the folder shown.
    private(set) var path = ""
    private(set) var entries: [SFTPEntry] = []
    var showHidden = false
    /// What the last action did (progress, result or error); nil = nothing to say.
    private(set) var status: String?
    private(set) var canGoBack = false
    private var home = ""
    private var history: [String] = []
    private var client: SFTPClient?
    private var lease: ConnectionPool.Key?
    private let secrets: HostAuth.Secrets
    private let pool: ConnectionPool
    private let prompts: PromptCenter
    private let knownHosts: KnownHostsStore

    init(host: HostProfile, secrets: HostAuth.Secrets = HostAuth.Secrets(), pool: ConnectionPool,
         prompts: PromptCenter, knownHosts: KnownHostsStore) {
        self.host = host
        self.secrets = secrets
        self.pool = pool
        self.prompts = prompts
        self.knownHosts = knownHosts
    }

    /// The listing as shown: folders first, hidden files only when asked for.
    var visibleEntries: [SFTPEntry] {
        (showHidden ? entries : entries.filter { !$0.filename.hasPrefix(".") }).sorted { a, b in
            if a.attributes.isDirectory != b.attributes.isDirectory { return a.attributes.isDirectory }
            return a.filename.localizedCaseInsensitiveCompare(b.filename) == .orderedAscending
        }
    }

    /// Connects and shows the home folder. Secrets come from the vault, then the Keychain.
    func start() async {
        guard client == nil, phase != .connecting else { return }
        phase = .connecting
        let key = ConnectionPool.Key(host: host.hostname, port: host.port, username: host.username)
        do {
            let connection = try await pool.acquire(key: key,
                                                   auth: HostAuth.methods(for: host, prompts: prompts,
                                                                          secrets: HostAuth.secrets(for: host, overriding: secrets)),
                                                   verifier: HostAuth.verifier(prompts: prompts, knownHosts: knownHosts),
                                                   options: SSHOptions())
            lease = key
            let sftp = try await connection.openSFTP()
            client = sftp
            home = try await sftp.realPath(".")
            phase = .connected
            await navigate(to: home, remember: false)
        } catch {
            close()
            phase = .ended(SessionTab.describe(error))
        }
    }

    /// Closes the SFTP channel and gives the connection back to the pool.
    func close() {
        let sftp = client, lease = lease
        client = nil
        self.lease = nil
        Task {
            await sftp?.close()
            if let lease { await pool.release(lease) }
        }
    }

    func refresh() async {
        guard let client else { return }
        do { entries = try await client.list(path) } catch { status = SessionTab.describe(error) }
    }

    /// Shows another folder. "." and "~" mean the home folder.
    func navigate(to target: String, remember: Bool = true) async {
        guard let client else { return }
        let target = target == "~" || target.hasPrefix("~/") ? home + target.dropFirst() : target == "." ? home : target
        do {
            let resolved = try await client.realPath(target)
            let listing = try await client.list(resolved)
            if remember, resolved != path {
                history.append(path)
                canGoBack = true
            }
            path = resolved
            entries = listing
            status = nil
        } catch { status = SessionTab.describe(error) }
    }

    func goBack() async {
        guard let previous = history.popLast() else { return }
        canGoBack = !history.isEmpty
        await navigate(to: previous, remember: false)
    }

    func goUp() async {
        guard path != "/" else { return }
        await navigate(to: (path as NSString).deletingLastPathComponent)
    }

    func goHome() async { await navigate(to: home) }

    /// Double-click: a folder opens, a file opens in its default app (a temporary copy; edits stay local).
    func enter(_ entry: SFTPEntry) async {
        let target = join(entry.filename)
        var attributes = entry.attributes
        // The listing shows a link's own attributes; where it points decides what opening means.
        if entry.attributes.isSymbolicLink, let followed = try? await client?.stat(target) { attributes = followed }
        if attributes.isDirectory { await navigate(to: target) } else { await open(entry) }
    }

    func mkdir(name: String) async {
        await perform("New folder") { try await $0.mkdir(self.join(name), mode: 0o755) }
    }

    func rename(_ entry: SFTPEntry, to name: String) async {
        await perform("Rename") { try await $0.rename(self.join(entry.filename), to: self.join(name)) }
    }

    func chmod(_ entry: SFTPEntry, mode: UInt32) async {
        await perform("Permissions") { try await $0.chmod(self.join(entry.filename), mode: mode) }
    }

    /// Deletes a file, or a folder with everything in it.
    func delete(_ entry: SFTPEntry) async {
        let target = join(entry.filename), isDirectory = entry.attributes.isDirectory
        await perform("Delete") { try await Self.remove(target, isDirectory: isDirectory, using: $0) }
    }

    func upload(_ url: URL) async {
        guard let client else { return }
        let name = url.lastPathComponent
        status = "Uploading \(name)…"
        do {
            try await client.upload(from: url, to: join(name)) { [weak self] done, total in
                Task { @MainActor in self?.status = Self.progress("Uploading", name, done, total) }
            }
            status = "Uploaded \(name)"
            await refresh()
        } catch { status = "Upload failed: \(SessionTab.describe(error))" }
    }

    func download(_ entry: SFTPEntry, to local: URL) async {
        guard let client else { return }
        status = "Downloading \(entry.filename)…"
        do {
            try await client.download(join(entry.filename), to: local) { [weak self] done, total in
                Task { @MainActor in self?.status = Self.progress("Downloading", entry.filename, done, total) }
            }
            status = "Downloaded \(entry.filename)"
        } catch { status = "Download failed: \(SessionTab.describe(error))" }
    }

    /// Downloads to a temporary folder and opens the copy with the default app.
    func open(_ entry: SFTPEntry) async {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("SShailer", isDirectory: true)
        try? FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        let local = folder.appendingPathComponent(entry.filename)
        try? FileManager.default.removeItem(at: local)
        await download(entry, to: local)
        if FileManager.default.fileExists(atPath: local.path) { NSWorkspace.shared.open(local) }
    }

    // MARK: - Helpers

    private func join(_ name: String) -> String { path == "/" ? "/\(name)" : "\(path)/\(name)" }

    private func perform(_ what: String, _ body: (SFTPClient) async throws -> Void) async {
        guard let client else { return }
        do {
            try await body(client)
            status = nil
            await refresh()
        } catch { status = "\(what) failed: \(SessionTab.describe(error))" }
    }

    private static func remove(_ target: String, isDirectory: Bool, using sftp: SFTPClient) async throws {
        if isDirectory {
            for child in try await sftp.list(target) {
                try await remove(target + "/" + child.filename, isDirectory: child.attributes.isDirectory, using: sftp)
            }
            try await sftp.rmdir(target)
        } else {
            try await sftp.remove(target)
        }
    }

    private static func progress(_ verb: String, _ name: String, _ done: UInt64, _ total: UInt64?) -> String {
        guard let total, total > 0 else { return "\(verb) \(name)… \(done / 1024) KB" }
        return "\(verb) \(name)… \(done * 100 / total)%"
    }
}
