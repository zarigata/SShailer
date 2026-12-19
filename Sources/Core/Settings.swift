import Foundation

/// A JSON document on disk, written atomically (see `AtomicFile`).
public final class JSONFile: Sendable {
    public let url: URL
    private let encoder = JSONEncoder()
    private let decoder = JSONDecoder()

    public init(url: URL) {
        self.url = url
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        decoder.dateDecodingStrategy = .iso8601
    }

    public func load<T: Decodable>(_ type: T.Type) -> T? {
        guard let data = try? Data(contentsOf: url) else { return nil }
        return try? decoder.decode(type, from: data)
    }

    public func save<T: Encodable>(_ value: T) throws {
        try AtomicFile.write(try encoder.encode(value), to: url)
    }
}

/// Atomic file write: temp file in the target directory → fsync → rename → fsync directory.
/// A crash or a pulled USB stick can never leave a half-written file behind.
public enum AtomicFile {
    public static func write(_ data: Data, to url: URL) throws {
        let directory = url.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let temporary = directory.appendingPathComponent(".\(url.lastPathComponent).\(getpid()).tmp")
        try data.write(to: temporary)
        let fd = open(temporary.path, O_RDONLY)
        guard fd >= 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
        fsync(fd)
        close(fd)
        guard rename(temporary.path, url.path) == 0 else {
            let code = errno
            try? FileManager.default.removeItem(at: temporary)
            throw POSIXError(POSIXErrorCode(rawValue: code) ?? .EIO)
        }
        let dirFD = open(directory.path, O_RDONLY)
        if dirFD >= 0 { fsync(dirFD); close(dirFD) }
    }
}

/// Where SShailer keeps its data: `~/Library/Application Support/SShailer`, or `$SSHAILER_DATA_DIR`
/// when set (spikes and tests use it to leave the user's data alone).
public enum AppData {
    /// The app's data directory, created on first use (0700: it holds nothing secret today, but will).
    public static var directory: URL {
        let url = ProcessInfo.processInfo.environment["SSHAILER_DATA_DIR"]
            .flatMap { $0.isEmpty ? nil : URL(fileURLWithPath: $0, isDirectory: true) }
            ?? FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
                .appendingPathComponent("SShailer", isDirectory: true)
        try? FileManager.default.createDirectory(at: url, withIntermediateDirectories: true,
                                                 attributes: [.posixPermissions: 0o700])
        return url
    }
}

/// User preferences. Persisted as JSON in the app data directory.
public struct AppSettings: Codable, Equatable, Sendable {
    public var reopenTabs: Bool
    public var defaultUsername: String
    public var knownHostsPath: String
    public var fontName: String
    public var fontSize: Double
    public var theme: String
    public var scrollbackLines: Int

    public init(reopenTabs: Bool = true,
                defaultUsername: String = NSUserName(),
                knownHostsPath: String = "~/.ssh/known_hosts",
                fontName: String = "Menlo",
                fontSize: Double = 12,
                theme: String = "SShailer Dark",
                scrollbackLines: Int = 500) {
        self.reopenTabs = reopenTabs
        self.defaultUsername = defaultUsername
        self.knownHostsPath = knownHostsPath
        self.fontName = fontName
        self.fontSize = fontSize
        self.theme = theme
        self.scrollbackLines = scrollbackLines
    }

    private enum CodingKeys: String, CodingKey {
        case reopenTabs, defaultUsername, knownHostsPath, fontName, fontSize, theme, scrollbackLines
    }

    /// Every key is optional on read, so a setting added later starts at its default.
    public init(from decoder: Decoder) throws {
        let defaults = AppSettings()
        let c = try decoder.container(keyedBy: CodingKeys.self)
        reopenTabs = try c.decodeIfPresent(Bool.self, forKey: .reopenTabs) ?? defaults.reopenTabs
        defaultUsername = try c.decodeIfPresent(String.self, forKey: .defaultUsername) ?? defaults.defaultUsername
        knownHostsPath = try c.decodeIfPresent(String.self, forKey: .knownHostsPath) ?? defaults.knownHostsPath
        fontName = try c.decodeIfPresent(String.self, forKey: .fontName) ?? defaults.fontName
        fontSize = try c.decodeIfPresent(Double.self, forKey: .fontSize) ?? defaults.fontSize
        theme = try c.decodeIfPresent(String.self, forKey: .theme) ?? defaults.theme
        scrollbackLines = try c.decodeIfPresent(Int.self, forKey: .scrollbackLines) ?? defaults.scrollbackLines
    }
}

@MainActor
@Observable
public final class SettingsStore {
    public var value: AppSettings {
        didSet { try? file.save(value) }
    }
    private let file: JSONFile

    public init(file: JSONFile = JSONFile(url: AppData.directory.appendingPathComponent("settings.json"))) {
        self.file = file
        value = file.load(AppSettings.self) ?? AppSettings()
    }
}
