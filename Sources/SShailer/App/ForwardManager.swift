import Core
import Foundation
import Observation
import SSHCore

/// Keeps a listener up for every enabled forward rule of every saved host. The rules are the source
/// of truth: forwards run whether or not a terminal tab is open, and reconnect when the shared
/// connection dies.
@MainActor
@Observable
final class ForwardManager {
    struct Status: Identifiable {
        let rule: ForwardRule
        let host: String
        var detail: String
        var isActive: Bool
        var id: UUID { rule.id }
    }

    private(set) var statuses: [Status] = []
    private var runners: [UUID: Runner] = [:]
    private let pool: ConnectionPool
    private let prompts: PromptCenter
    private let knownHosts: KnownHostsStore

    init(pool: ConnectionPool, prompts: PromptCenter, knownHosts: KnownHostsStore) {
        self.pool = pool
        self.prompts = prompts
        self.knownHosts = knownHosts
        Task { await pool.observeInvalidation { [weak self] key in Task { @MainActor in self?.disconnected(key) } } }
    }

    var activeCount: Int { statuses.lazy.filter(\.isActive).count }

    /// Reconciles the runners with the saved hosts: stops the ones whose host changed or went away
    /// (or gave up), starts the missing ones, forgets statuses of rules that no longer exist.
    func apply(hosts: [HostProfile]) {
        let wanted = Dictionary(uniqueKeysWithValues: hosts.filter { $0.forwards.contains { $0.enabled } }.map { ($0.id, $0) })
        for (id, runner) in runners where wanted[id].map(runner.matches) != true || runner.finished {
            runner.stop()
            runners[id] = nil
        }
        for (id, host) in wanted where runners[id] == nil {
            let runner = Runner(host: host, pool: pool, prompts: prompts, knownHosts: knownHosts,
                                report: { [weak self] rule, detail, active in self?.report(rule, host: host, detail: detail, active: active) })
            runners[id] = runner
            runner.start()
        }
        let live = Set(wanted.values.flatMap { $0.forwards.filter(\.enabled).map(\.id) })
        statuses.removeAll { !live.contains($0.id) }
    }

    private func disconnected(_ key: ConnectionPool.Key) {
        runners.values.first { $0.owns(key) }?.connectionDied()
    }

    private func report(_ rule: ForwardRule, host: HostProfile, detail: String, active: Bool) {
        let status = Status(rule: rule, host: host.displayName, detail: detail, isActive: active)
        if let index = statuses.firstIndex(where: { $0.id == rule.id }) {
            statuses[index] = status
        } else {
            statuses.append(status)
        }
    }

    /// Serves the rules of one host on a leased connection; wakes to reconnect when the connection dies.
    @MainActor
    private final class Runner {
        private let host: HostProfile
        private let key: ConnectionPool.Key
        private let pool: ConnectionPool
        private let prompts: PromptCenter
        private let knownHosts: KnownHostsStore
        private let report: (ForwardRule, String, Bool) -> Void
        private var listeners: [UUID: PortForwardListener] = [:]
        private var task: Task<Void, Never>?
        private var stopped = false
        /// Set when `run` returns for good (authentication failed): the next `apply` starts a fresh runner.
        private(set) var finished = false
        private var holdsLease = false
        private var wakeUp = false
        private var waiter: CheckedContinuation<Void, Never>?

        init(host: HostProfile, pool: ConnectionPool, prompts: PromptCenter, knownHosts: KnownHostsStore,
             report: @escaping (ForwardRule, String, Bool) -> Void) {
            self.host = host
            key = ConnectionPool.Key(host: host.hostname, port: host.port, username: host.username)
            self.pool = pool
            self.prompts = prompts
            self.knownHosts = knownHosts
            self.report = report
        }

        /// Same connection settings and rules: the runner can keep running on the new record.
        func matches(_ host: HostProfile) -> Bool {
            host.name == self.host.name && host.hostname == self.host.hostname && host.port == self.host.port
                && host.username == self.host.username && host.auth == self.host.auth && host.forwards == self.host.forwards
        }

        func owns(_ key: ConnectionPool.Key) -> Bool { key == self.key }

        func start() {
            task = Task { await run() }
        }

        func stop() {
            stopped = true
            task?.cancel()
            wake()
        }

        func connectionDied() {
            holdsLease = false
            wake()
        }

        private func run() async {
            var delay: UInt64 = 1
            while !stopped {
                let connection: SSHConnection
                do {
                    connection = try await pool.acquire(key: key,
                                                       auth: HostAuth.methods(for: host, prompts: prompts,
                                                                            secrets: HostAuth.secrets(for: host, overriding: .init())),
                                                       verifier: HostAuth.verifier(prompts: prompts, knownHosts: knownHosts),
                                                       options: SSHOptions())
                } catch {
                    guard !stopped else { return }
                    reportAll(SessionTab.describe(error))
                    // The prompts were already offered during the handshake; looping would only spam them.
                    if case SSHError.authFailed = error { finished = true; return }
                    try? await Task.sleep(for: .seconds(delay))
                    delay = min(delay * 2, 30)
                    continue
                }
                holdsLease = true
                for rule in host.forwards where rule.enabled && !stopped {
                    let listener = PortForwardListener(bindHost: rule.bindHost, port: rule.localPort,
                                                       target: rule.kind == .local ? .fixed(host: rule.targetHost, port: rule.targetPort) : .socks5)
                    do {
                        try await listener.start(on: connection)
                        listeners[rule.id] = listener
                        report(rule, "listening on \(rule.bindHost):\(listener.actualPort)", true)
                    } catch {
                        report(rule, SessionTab.describe(error), false)
                    }
                }
                guard !stopped else {
                    stopListeners()
                    await releaseLease()
                    return
                }
                delay = 1
                await wait()
                stopListeners()
                await releaseLease()
                guard !stopped else { return }
                reportAll("reconnecting…")
            }
        }

        private func reportAll(_ detail: String) {
            guard !stopped else { return }
            for rule in host.forwards where rule.enabled { report(rule, detail, false) }
        }

        private func stopListeners() {
            listeners.values.forEach { $0.stop() }
            listeners = [:]
        }

        private func releaseLease() async {
            guard holdsLease else { return }
            holdsLease = false
            await pool.release(key)
        }

        /// Sleeps until `wake`; a wake that came while busy (the connection died during setup) is not lost.
        private func wait() async {
            if wakeUp {
                wakeUp = false
                return
            }
            await withCheckedContinuation { waiter = $0 }
            waiter = nil
        }

        private func wake() {
            if let waiter {
                waiter.resume()
            } else {
                wakeUp = true
            }
        }
    }
}
