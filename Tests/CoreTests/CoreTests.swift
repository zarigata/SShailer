import Foundation
import Testing
@testable import Core

struct CoreTests {
    @Test func hostProfileRoundTripsThroughJSON() throws {
        var host = HostProfile(name: "web", hostname: "web.example.com", port: 2222, username: "alice",
                               auth: [.agent, .keyFile(path: "~/.ssh/id_ed25519"), .password], group: "Prod", tags: ["web"], notes: "n")
        host.deletedAt = Date(timeIntervalSince1970: 1_700_000_000)
        let data = try JSONEncoder().encode(host)
        let decoded = try JSONDecoder().decode(HostProfile.self, from: data)
        #expect(decoded == host)
    }

    @Test func quickConnectParsesUserHostPort() {
        let a = HostProfile(quickConnect: "bob@box:2222", defaultUsername: "me")
        #expect(a.username == "bob" && a.hostname == "box" && a.port == 2222)
        #expect(a.displayName == "bob@box" && a.endpoint == "bob@box:2222")
        let b = HostProfile(quickConnect: "example.com", defaultUsername: "me")
        #expect(b.username == "me" && b.hostname == "example.com" && b.port == 22)
        let c = HostProfile(quickConnect: "[2001:db8::1]:2200", defaultUsername: "me")
        #expect(c.hostname == "2001:db8::1" && c.port == 2200)
        #expect(HostProfile(quickConnect: "", defaultUsername: "me").hostname.isEmpty)
    }

    @Test func settingsDecodeWithDefaults() throws {
        let s = try JSONDecoder().decode(AppSettings.self, from: Data("{}".utf8))
        #expect(s.reopenTabs && s.fontSize == 12 && s.theme == "SShailer Dark" && s.knownHostsPath == "~/.ssh/known_hosts")
    }

    @MainActor
    @Test func hostStorePurgesOldTombstonesAndSortsLiveHosts() throws {
        let dir = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let file = dir.appending(path: "hosts.json")
        // Written the way the store writes (ISO dates), since that is the only format it reads back.
        func write(_ hosts: [HostProfile]) throws { try fileStore.save(HostStore.Document(hosts: hosts)) }
        let fileStore = JSONFile(url: file)

        let b = HostProfile(name: "beta", hostname: "b", port: 22, username: "u", auth: [])
        let a = HostProfile(name: "alpha", hostname: "a", port: 22, username: "u", auth: [])
        var gone = HostProfile(name: "gone", hostname: "g", port: 22, username: "u", auth: [])
        gone.deletedAt = Date().addingTimeInterval(-HostProfile.tombstoneRetention - 86400)
        try write([b, gone, a])

        let store = HostStore(file: fileStore)
        #expect(store.hosts.map(\.name) == ["alpha", "beta"])
        #expect(store.hosts.allSatisfy { $0.deletedAt == nil })
        #expect(store.search("alp").count == 1 && store.search("alp zz").isEmpty)
        store.delete(id: a.id)
        #expect(!store.hosts.contains { $0.id == a.id })
        let reloaded = HostStore(file: fileStore)
        #expect(reloaded.hosts.map(\.name) == ["beta"])  // tombstone survives on disk, hidden from the list
    }
}
