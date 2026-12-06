import Foundation

/// M7: "Doctor" screen engine (SPEC OC-3).
///
/// Runs a battery of health checks and returns a structured report:
/// - runtime process state + admin API reachability
/// - installed runtime version vs app expectation (provenance)
/// - listener port binding sanity
/// - ACME certificate expiry (from the certs dir + Caddy storage)
/// - DDNS record freshness (last activity event vs poll interval)
/// - backend reachability (TCP dial to each upstream)
///
/// Checks are pure functions of injected inputs so they are unit-testable
/// without a live runtime; the app model supplies live data.
public struct Doctor: Sendable {

    public enum CheckStatus: String, Sendable, Equatable {
        case ok
        case warning
        case fail
    }

    public struct Check: Sendable, Equatable, Identifiable {
        public let id: String
        public let title: String
        public let status: CheckStatus
        public let detail: String
        /// Optional remediation hint shown under the check.
        public let hint: String?

        public init(id: String, title: String, status: CheckStatus,
                    detail: String, hint: String? = nil) {
            self.id = id
            self.title = title
            self.status = status
            self.detail = detail
            self.hint = hint
        }
    }

    public struct Report: Sendable, Equatable {
        public let checks: [Check]
        public let generatedAt: Date

        public var worstStatus: CheckStatus {
            if checks.contains(where: { $0.status == .fail }) { return .fail }
            if checks.contains(where: { $0.status == .warning }) { return .warning }
            return .ok
        }

        public init(checks: [Check], generatedAt: Date = Date()) {
            self.checks = checks
            self.generatedAt = generatedAt
        }
    }

    public init() {}

    // MARK: - Individual checks (pure; inputs injected)

    /// Runtime + admin API reachability.
    public func runtimeCheck(isInstalled: Bool, isRunning: Bool,
                             adminReachable: Bool) -> Check {
        if !isInstalled {
            return Check(id: "runtime", title: "Proxy runtime", status: .fail,
                         detail: "Runtime not installed.",
                         hint: "Use Enable Gateway on the Overview screen.")
        }
        if !isRunning {
            return Check(id: "runtime", title: "Proxy runtime", status: .fail,
                         detail: "Runtime is not running.",
                         hint: "Start it from the Overview screen.")
        }
        if !adminReachable {
            return Check(id: "runtime", title: "Proxy runtime", status: .warning,
                         detail: "Runtime process is up but the admin API is not answering.",
                         hint: "It may still be starting; re-run the doctor in a moment.")
        }
        return Check(id: "runtime", title: "Proxy runtime", status: .ok,
                     detail: "Running and admin API reachable.")
    }

    /// Installed runtime version vs the version this app was built against.
    public func versionCheck(installedVersion: String?, expectedVersion: String?) -> Check {
        guard let installed = installedVersion, !installed.isEmpty else {
            return Check(id: "version", title: "Runtime version", status: .warning,
                         detail: "No provenance record for the installed runtime.",
                         hint: "Re-enable the gateway to restore the embedded runtime.")
        }
        guard let expected = expectedVersion, !expected.isEmpty else {
            return Check(id: "version", title: "Runtime version", status: .ok,
                         detail: "Installed runtime \(installed).")
        }
        if installed == expected {
            return Check(id: "version", title: "Runtime version", status: .ok,
                         detail: "Runtime \(installed) matches the app's pinned version.")
        }
        return Check(id: "version", title: "Runtime version", status: .warning,
                     detail: "Installed runtime \(installed) differs from pinned \(expected).",
                     hint: "An update may be pending, or the runtime was replaced manually.")
    }

    /// Listener ports: are they in the valid range, and are any duplicated?
    public func listenerCheck(ports: [Int]) -> Check {
        guard !ports.isEmpty else {
            return Check(id: "listeners", title: "Listeners", status: .warning,
                         detail: "No listeners configured — the proxy has nothing to serve.",
                         hint: "Add a listener on the Listeners & Routes screen.")
        }
        let invalid = ports.filter { !(1...65535).contains($0) }
        if !invalid.isEmpty {
            return Check(id: "listeners", title: "Listeners", status: .fail,
                         detail: "Invalid port(s): \(invalid.map(String.init).joined(separator: ", ")).")
        }
        let duplicates = Dictionary(grouping: ports, by: { $0 }).filter { $0.value.count > 1 }.keys
        if !duplicates.isEmpty {
            return Check(id: "listeners", title: "Listeners", status: .fail,
                         detail: "Duplicate listener port(s): \(duplicates.map(String.init).joined(separator: ", ")).",
                         hint: "Each port can only be bound by one listener.")
        }
        return Check(id: "listeners", title: "Listeners", status: .ok,
                     detail: "\(ports.count) listener(s): \(ports.map(String.init).joined(separator: ", ")).")
    }

    /// ACME certificate expiry. `certExpiryDates` maps hostname → expiry.
    /// Certs expiring within `warningDays` are warnings; expired are fails.
    public func certificateCheck(certExpiryDates: [String: Date],
                                 warningDays: Int = 21,
                                 now: Date = Date()) -> Check {
        guard !certExpiryDates.isEmpty else {
            return Check(id: "certs", title: "Certificates", status: .warning,
                         detail: "No issued certificates found yet.",
                         hint: "Certs issue automatically once a vhost has a resolvable hostname and ACME is configured.")
        }
        let soon = now.addingTimeInterval(Double(warningDays) * 86400)
        var expired: [String] = []
        var expiringSoon: [String] = []
        var valid = 0
        for (host, expiry) in certExpiryDates {
            if expiry < now {
                expired.append(host)
            } else if expiry < soon {
                expiringSoon.append(host)
            } else {
                valid += 1
            }
        }
        if !expired.isEmpty {
            return Check(id: "certs", title: "Certificates", status: .fail,
                         detail: "Expired: \(expired.joined(separator: ", ")).",
                         hint: "Re-run the doctor after Caddy renews; check ACME email + DNS-01 config if this persists.")
        }
        if !expiringSoon.isEmpty {
            return Check(id: "certs", title: "Certificates", status: .warning,
                         detail: "Expiring within \(warningDays) days: \(expiringSoon.joined(separator: ", ")).",
                         hint: "Caddy renews automatically at <30 days; this is informational.")
        }
        return Check(id: "certs", title: "Certificates", status: .ok,
                     detail: "\(valid) certificate(s) valid beyond \(warningDays) days.")
    }

    /// DDNS verification result from actively comparing the DNS record against
    /// the current public IP. This disambiguates "nothing to update" (green —
    /// the record is already correct) from "no update observed" (which used to
    /// warn even when everything was fine).
    public enum DDNSVerification: Sendable, Equatable {
        /// The record was read and matches the current public IP.
        case verified(hostname: String, ip: String)
        /// The record exists but points at a different address.
        case mismatch(hostname: String, recordValue: String, currentIP: String)
        /// Verification could not be completed (no provider, API error, IP
        /// resolution failed). `reason` explains why; the check falls back to
        /// activity-feed freshness in this case.
        case unverifiable(reason: String)
    }

    /// DDNS health. Prefers ACTIVE verification (record vs current public IP):
    /// green when the record is verified correct — even if no update has ever
    /// been needed — and warns on a genuine mismatch. Falls back to the
    /// activity-feed freshness heuristic only when verification is unavailable.
    public func ddnsCheck(ddnsEnabled: Bool, lastDDNSUpdate: Date?,
                         pollIntervalSeconds: Int,
                         verification: DDNSVerification? = nil,
                         now: Date = Date()) -> Check {
        guard ddnsEnabled else {
            return Check(id: "ddns", title: "DDNS", status: .ok,
                         detail: "DDNS is disabled — the record is managed manually.")
        }
        switch verification {
        case .verified(let hostname, let ip):
            return Check(id: "ddns", title: "DDNS", status: .ok,
                         detail: "Record verified: \(hostname) → \(ip) matches the current public IP.")
        case .mismatch(let hostname, let recordValue, let currentIP):
            return Check(id: "ddns", title: "DDNS", status: .warning,
                         detail: "Record mismatch: \(hostname) → \(recordValue), but the current public IP is \(currentIP).",
                         hint: "The DDNS poller should correct this on its next run; check the Activity panel for errors.")
        case .unverifiable, .none:
            break // fall through to the activity-feed heuristic below
        }
        guard let last = lastDDNSUpdate else {
            return Check(id: "ddns", title: "DDNS", status: .warning,
                         detail: "DDNS enabled but the record could not be verified and no update has been observed yet.",
                         hint: "Check the DNS provider credentials and the Activity panel.")
        }
        // Allow 3× the poll interval before flagging staleness (tolerates a
        // few skipped polls without crying wolf).
        let staleAfter = Double(max(30, pollIntervalSeconds)) * 3
        let age = now.timeIntervalSince(last)
        if age > staleAfter {
            return Check(id: "ddns", title: "DDNS", status: .warning,
                         detail: "Last DDNS update was \(Int(age / 60)) min ago (expected ≤ \(Int(staleAfter / 60)) min).",
                         hint: "Check the DNS provider token in the keychain and the Activity panel for errors.")
        }
        return Check(id: "ddns", title: "DDNS", status: .ok,
                     detail: "Record fresh (updated \(Int(age))s ago).")
    }

    /// Backend reachability: TCP-dial each unique upstream and report.
    /// `reachable` is injected (the app does the actual dialing async).
    public func backendCheck(upstreams: [String],
                             reachable: [String: Bool]) -> Check {
        guard !upstreams.isEmpty else {
            return Check(id: "backends", title: "Backends", status: .ok,
                         detail: "No backends configured.")
        }
        let unreachable = upstreams.filter { reachable[$0] != true }
        if unreachable.isEmpty {
            return Check(id: "backends", title: "Backends", status: .ok,
                         detail: "All \(upstreams.count) backend(s) reachable.")
        }
        return Check(id: "backends", title: "Backends", status: .warning,
                     detail: "Unreachable: \(unreachable.joined(separator: ", ")).",
                     hint: "The service may be down, or the dial address is wrong. Requests to it will 502.")
    }

    /// Run the full battery from injected live inputs.
    public func run(installedVersion: String?, expectedVersion: String?,
                    isInstalled: Bool, isRunning: Bool, adminReachable: Bool,
                    ports: [Int], certExpiryDates: [String: Date],
                    ddnsEnabled: Bool, lastDDNSUpdate: Date?, pollIntervalSeconds: Int,
                    ddnsVerification: DDNSVerification? = nil,
                    upstreams: [String], reachable: [String: Bool],
                    portOwners: [PortOwner] = [], ourChildPID: Int32 = 0,
                    k8sRoutes: [K8sDriftInput] = [],
                    now: Date = Date()) -> Report {
        let checks = [
            runtimeCheck(isInstalled: isInstalled, isRunning: isRunning,
                         adminReachable: adminReachable),
            versionCheck(installedVersion: installedVersion, expectedVersion: expectedVersion),
            listenerCheck(ports: ports),
            caddyProcessCheck(portOwners: portOwners, ourChildPID: ourChildPID),
            certificateCheck(certExpiryDates: certExpiryDates, now: now),
            ddnsCheck(ddnsEnabled: ddnsEnabled, lastDDNSUpdate: lastDDNSUpdate,
                      pollIntervalSeconds: pollIntervalSeconds,
                      verification: ddnsVerification, now: now),
            backendCheck(upstreams: upstreams, reachable: reachable),
        ] + k8sRouteChecks(routes: k8sRoutes)
        return Report(checks: checks, generatedAt: now)
    }

    // MARK: - Kubernetes route drift (M8, SPEC VH-10)

    /// Live resolution result for one declared k8s back-end, injected by the
    /// caller (the app model resolves through K8sLiveResolver; the check
    /// itself stays pure).
    public enum K8sLiveResolution: Sendable, Equatable {
        /// The cluster currently resolves the HTTPRoute to this address.
        case resolved(String)
        /// Resolution failed (cluster unreachable, route missing, RBAC).
        case failed(String)
    }

    /// One declared k8s back-end's state for the drift check.
    public struct K8sDriftInput: Sendable, Equatable, Identifiable {
        public let namespace: String
        public let name: String
        /// The dial address currently rendered into Caddy (route.upstreams),
        /// or nil when the route has never resolved.
        public let configuredDial: String?
        /// What the cluster says right now.
        public let liveResolution: K8sLiveResolution

        public var id: String { "\(namespace)/\(name)" }

        public init(namespace: String, name: String,
                    configuredDial: String?, liveResolution: K8sLiveResolution) {
            self.namespace = namespace
            self.name = name
            self.configuredDial = configuredDial
            self.liveResolution = liveResolution
        }
    }

    /// Per-k8s-route drift checks. The check that would have caught the
    /// 2026-12-06 incident automatically: when the cluster's Gateway address
    /// moves (kiac restarts change the control-plane IP), the rendered config
    /// dials the OLD address and every request through the route 502s. This
    /// names both sides explicitly: "configured X, cluster now says Y".
    ///
    /// Statuses:
    /// - ok: configured dial matches the live resolution.
    /// - fail: drift (both addresses named), or never resolved at all.
    /// - warning: cluster unreachable — cannot verify; last-known-good may
    ///   still be serving, so this is not an alarm, just "couldn't check".
    public func k8sRouteChecks(routes: [K8sDriftInput]) -> [Check] {
        routes.map { route in
            let title = "k8s route \(route.id)"
            switch route.liveResolution {
            case .resolved(let live):
                guard let configured = route.configuredDial, !configured.isEmpty else {
                    return Check(id: "k8s-\(route.id)", title: title, status: .fail,
                                 detail: "Route \(route.id) is declared but has never resolved to an upstream (cluster now says \(live)).",
                                 hint: "The watcher should resolve it on its next poll; check the Activity panel for errors.")
                }
                if configured == live {
                    return Check(id: "k8s-\(route.id)", title: title, status: .ok,
                                 detail: "In sync: \(route.id) → \(live).")
                }
                return Check(id: "k8s-\(route.id)", title: title, status: .fail,
                             detail: "Drift: configured \(configured), cluster now says \(live). Requests are dialling the stale address.",
                             hint: "The watcher re-renders on its next poll; if this persists, the cluster may have restarted — verify the kubeconfig context and HTTPRoute.")
            case .failed(let why):
                let serving = route.configuredDial ?? "nothing"
                return Check(id: "k8s-\(route.id)", title: title, status: .warning,
                             detail: "Cluster unreachable (\(why)) — cannot verify; currently serving \(serving).",
                             hint: "This is the 2026-12-06 failure mode: the route keeps serving last-known-good, but if the cluster restarted the address may have moved. Retry when the API server is reachable.")
            }
        }
    }

    // MARK: - Caddy process detection (M7)

    /// One observed process bound to one of our configured listener ports.
    public struct PortOwner: Sendable, Equatable, Identifiable {
        public let pid: Int32
        /// Process name (e.g. "caddy").
        public let name: String
        /// Executable path, when resolvable.
        public let exePath: String?
        /// The listener port this process is bound to.
        public let port: Int

        public var id: Int32 { pid }
        public init(pid: Int32, name: String, exePath: String?, port: Int) {
            self.pid = pid
            self.name = name
            self.exePath = exePath
            self.port = port
        }
    }

    /// Detect multiple Caddy processes contending for our listener ports and
    /// report them. Detection is pure (injected scan); correction lives in
    /// `remediation(for:ourChildPID:)`.
    public func caddyProcessCheck(portOwners: [PortOwner], ourChildPID: Int32) -> Check {
        // Owners that are our own supervised child are fine.
        let foreign = portOwners.filter { $0.pid != ourChildPID }
        guard !foreign.isEmpty else {
            if portOwners.isEmpty {
                return Check(id: "caddy_processes", title: "Caddy processes", status: .ok,
                             detail: "No stray processes found on listener ports.")
            }
            return Check(id: "caddy_processes", title: "Caddy processes", status: .ok,
                         detail: "Only the managed gateway process is bound to listener ports.")
        }

        var lines: [String] = []
        for owner in foreign {
            let exe = owner.exePath.map { " (\($0))" } ?? ""
            lines.append("PID \(owner.pid) \"\(owner.name)\"\(exe) on port \(owner.port)")
        }
        return Check(id: "caddy_processes", title: "Caddy processes", status: .fail,
                     detail: "Found \(foreign.count) unexpected process(es) bound to listener ports:\n" +
                         lines.joined(separator: "\n"),
                     hint: "These contend for the ports (SO_REUSEPORT lets multiple binders share them). " +
                         "Use Fix to terminate them — the gateway will keep serving from its own process.")
    }

    /// Correction for a detected multi-process situation: PIDs safe to
    /// terminate (foreign owners of our listener ports). The caller performs
    /// the actual kill and re-runs the check. Never includes our own child.
    public func remediation(for portOwners: [PortOwner], ourChildPID: Int32) -> [PortOwner] {
        portOwners.filter { $0.pid != ourChildPID && $0.pid > 0 }
    }

    // MARK: - Live port-owner scanning

    /// Scan the machine for processes bound to the given listener ports.
    /// Uses `lsof` (present on every macOS); the command path is injectable
    /// for tests. Returns one PortOwner per unique PID (a process bound to
    /// two of our ports is reported once, against the first port scanned).
    public func scanPortOwners(ports: [Int], lsofPath: String = "/usr/sbin/lsof",
                               env: [String: String] = ProcessInfo.processInfo.environment) -> [PortOwner] {
        guard !ports.isEmpty else { return [] }
        // One lsof invocation per port keeps parsing trivial and avoids the
        // comma-list quoting pitfalls; ports are few (1–3 typical).
        var owners: [PortOwner] = []
        var seen = Set<Int32>()
        for port in ports {
            let process = Process()
            process.executableURL = URL(fileURLWithPath: lsofPath)
            process.arguments = ["-nP", "-iTCP:\(port)", "-sTCP:LISTEN", "-F", "pcn"]
            var e = env
            e["PATH"] = "/usr/sbin:/usr/bin:/bin:/sbin"
            process.environment = e
            let pipe = Pipe()
            process.standardOutput = pipe
            process.standardError = Pipe()
            do {
                try process.run()
            } catch {
                continue
            }
            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            process.waitUntilExit()
            guard let out = String(data: data, encoding: .utf8) else { continue }
            // -F output: p<pid>, c<name>, n<addr> lines, one record per process.
            var currentPID: Int32?
            var currentName = ""
            for line in out.split(separator: "\n", omittingEmptySubsequences: true) {
                guard line.count > 1 else { continue }
                let tag = line.first
                let value = String(line.dropFirst())
                switch tag {
                case "p":
                    currentPID = Int32(value)
                    currentName = ""
                case "c":
                    currentName = value
                default:
                    break
                }
                if tag == Character("n"), let pid = currentPID, !seen.contains(pid) {
                    seen.insert(pid)
                    owners.append(PortOwner(pid: pid, name: currentName.isEmpty ? "unknown" : currentName,
                                            exePath: Self.executablePath(pid: pid), port: port))
                }
            }
        }
        return owners
    }

    /// Resolve a PID's executable path (best effort; nil if unreadable).
    static func executablePath(pid: Int32) -> String? {
        var buf = [CChar](repeating: 0, count: 4096)
        let rc = proc_pidpath(pid, &buf, UInt32(buf.count))
        guard rc > 0 else { return nil }
        let end = buf.firstIndex(of: 0) ?? buf.endIndex
        let bytes = buf[buf.startIndex..<end].map { UInt8(bitPattern: $0) }
        return String(decoding: bytes, as: UTF8.self)
    }

    /// Terminate the given owners (SIGTERM, brief grace, SIGKILL). Safety:
    /// only kills PIDs whose executable path matches `binaryPath` when that
    /// path is supplied — never touches a recycled or foreign PID blindly.
    /// Returns the PIDs actually signalled.
    @discardableResult
    public func terminateOwners(_ owners: [PortOwner], binaryPath: String?,
                                graceSeconds: Double = 2) -> [Int32] {
        var signalled: [Int32] = []
        for owner in owners {
            if let binaryPath {
                // Only terminate processes that ARE the gateway runtime.
                guard let exe = owner.exePath, exe == binaryPath else { continue }
            }
            if kill(owner.pid, SIGTERM) != 0 { continue }
            signalled.append(owner.pid)
            let deadline = Date().addingTimeInterval(graceSeconds)
            while Date() < deadline && kill(owner.pid, 0) == 0 {
                usleep(50_000)
            }
            if kill(owner.pid, 0) == 0 {
                kill(owner.pid, SIGKILL)
            }
        }
        return signalled
    }
}