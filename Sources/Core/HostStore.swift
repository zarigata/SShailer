import Foundation
import Observation

/// The saved hosts, kept in `hosts.json`. Deletions become tombstones for `tombstoneRetention` days
/// (the same rule the vault merge will use), then disappear.
@MainActor
@Observable
public final class HostStore {
    /// Live hosts, sorted by display name.
    public private(set) var hosts: [HostProfile] = []
    private var records: [HostProfile] = []
    private let file: JSONFile

    /// The on-disk shape of `hosts.json`.
    public struct Document: Codable {
        public var version = 1
        public var hosts: [HostProfile]
        public init(hosts: [HostProfile]) { self.hosts = hosts }
    }

    public init(file: JSONFile = JSONFile(url: AppData.directory.appendingPathComponent("hosts.json"))) {
        self.file = file
        records = file.load(Document.self)?.hosts ?? []
        purgeExpiredTombstones()
        hosts = Self.liveSorted(records)
    }

    public var isEmpty: Bool { hosts.isEmpty }

    public func host(with id: UUID) -> HostProfile? {
        hosts.first { $0.id == id }
    }

    /// Inserts or updates. A record that was deleted is resurrected.
    public func upsert(_ host: HostProfile) {
        var record = host
        record.updatedAt = .now
        record.deletedAt = nil
        if let index = records.firstIndex(where: { $0.id == record.id }) {
            records[index] = record
        } else {
            records.append(record)
        }
        refresh()
    }

    /// Marks the host deleted. Connected tabs stay open until the user closes them.
    public func delete(id: UUID) {
        guard let index = records.firstIndex(where: { $0.id == id }) else { return }
        records[index].deletedAt = .now
        records[index].updatedAt = .now
        refresh()
    }

    /// Live hosts whose name, hostname, username, group or tags contain every word of the query.
    public func search(_ query: String) -> [HostProfile] {
        let words = query.lowercased().split(separator: " ").map(String.init)
        guard !words.isEmpty else { return hosts }
        return hosts.filter { host in
            let haystack = ([host.name, host.hostname, host.username, host.group] + host.tags)
                .joined(separator: " ").lowercased()
            return words.allSatisfy { haystack.contains($0) }
        }
    }

    /// Live hosts grouped by `group`; ungrouped hosts come first under \"Hosts\".
    public var groups: [(name: String, hosts: [HostProfile])] {
        var buckets: [String: [HostProfile]] = [:]
        for host in hosts {
            buckets[host.group.isEmpty ? "Hosts" : host.group, default: []].append(host)
        }
        return buckets.keys.sorted { a, b in
            if a == "Hosts" { return true }
            if b == "Hosts" { return false }
            return a.localizedCaseInsensitiveCompare(b) == .orderedAscending
        }.map { ($0, buckets[$0]!) }
    }

    // MARK: - Helpers

    private func refresh() {
        hosts = Self.liveSorted(records)
        try? file.save(Document(hosts: records))
    }

    private func purgeExpiredTombstones() {
        let cutoff = Date.now.addingTimeInterval(-HostProfile.tombstoneRetention)
        records.removeAll { record in
            guard let deleted = record.deletedAt else { return false }
            return deleted < cutoff
        }
    }

    private static func liveSorted(_ records: [HostProfile]) -> [HostProfile] {
        records.filter { !$0.isDeleted }.sorted { $0.displayName.localizedCaseInsensitiveCompare($1.displayName) == .orderedAscending }
    }
}
