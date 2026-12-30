import SwiftUI
import MacGatewayCore
import Network
import os

/// M1 composition root. Owns:
/// - the gateway model (single per-machine config, SPEC §12.4)
/// - the ProxyRuntime actor (lifecycle, watchdog, logs)
/// - one-click enablement state (OC-1/OC-2)
@MainActor
@Observable
final class GatewayAppModel {
    // MARK: - Published state

    /// The gateway model. UI edits mutate this directly, then call
    /// applyConfig() which validates + pushes to the runtime.
    var config: GatewayConfig
    private(set) var runtimeState: ProxyRuntime.State = .stopped
    private(set) var logs: [LogLine] = []
    private(set) var problems: [String] = []
    private(set) var enablementPhase: EnablementPhase = .idle

    enum EnablementPhase: Equatable {
        case idle
        case installing
        case starting
        case ready
        case failed(String)
    }

    // MARK: - Dependencies

    let paths: GatewayPaths
    let store: GatewayStore
    let installer: RuntimeInstaller
    /// A-7: keychain-backed secret store (DNS tokens, OAuth client secrets).
    let secrets: any SecretStore
    /// Local admin port for the Caddy API (localhost-only, SPEC §3).
    let adminPort = 19090

    private var runtime: ProxyRuntime?
    private let engine: ConfigEngine
    /// M5: activity visibility feed (cert management, DNS, runtime, config).
    public let activity = ActivityLog(fileURL: GatewayPaths.live.activityLog)
    /// M5: runtime updater (UP-1..UP-6). Feed disabled by default (§12.5).
    public var updater: RuntimeUpdater
    /// CF-4: automatic rollback state machine (soak window + crash threshold).
    let rollback = RollbackCoordinator()
    private var soakTimer: Task<Void, Never>?
    /// The model as last successfully applied/started — the revert target
    /// for the NEXT edit. Kept in memory + mirrored to disk.
    private var currentRunningModel: GatewayConfig?
    /// Set when a rollback was auto-triggered, for UI display.
    private(set) var lastRollbackNotice: String?

    /// Convenience for lifecycle button gating.
    var isRuntimeRunning: Bool {
        if case .running = runtimeState { return true }
        return false
    }

    // MARK: - Shutdown reaping (orphan bug fix, 2026-12-05)

    /// Synchronous snapshot of the child PID for the AppDelegate's signal
    /// handler (no await available there). Refreshed on start AND whenever
    /// the runtime reports running (watchdog restarts change the PID).
    /// Written to BOTH the instance property and the atomic global the
    /// signal handler reads.
    private(set) var lastKnownChildPID: Int32 = 0

    private func refreshChildPID() {
        Task { @MainActor [weak self] in
            let pid = await self?.runtime?.processID ?? 0
            self?.lastKnownChildPID = pid
            gatewayChildPIDSnapshot = pid
        }
    }

    /// Runtime handle for graceful shutdown (AppDelegate).
    var runtimeForShutdown: ProxyRuntime? { runtime }

    // MARK: - DDNS (M6, SPEC §6)

    private var ddnsTask: Task<Void, Never>?

    /// Issue #15: the last public IP the DDNS coordinator resolved, for the
    /// menu bar's "external IP" readout. Updated on every poll that yields an
    /// IP (updated/unchanged); nil when DDNS is off, unresolvable, or hasn't
    /// polled yet.
    private(set) var lastDDNSIP: String?

    /// Start/refresh the DDNS poll loop from the current model. Called on
    /// apply and at launch. Stops when DDNS is disabled or unconfigured.
    func refreshDDNS() {
        ddnsTask?.cancel()
        ddnsTask = nil
        guard let ddns = config.ddns, ddns.enabled,
              let provider = config.dnsProvider,
              !ddns.hostname.isEmpty else { return }
        let coordinator = DDNSCoordinator(config: ddns, provider: provider, secrets: secrets)
        let interval = max(30, ddns.pollIntervalSeconds)
        ddnsTask = Task { [weak self] in
            while !Task.isCancelled {
                guard let self else { return }
                let outcome = await coordinator.pollOnce()
                await self.recordDDNSEvent(outcome, hostname: ddns.hostname)
                try? await Task.sleep(nanoseconds: UInt64(interval) * 1_000_000_000)
            }
        }
    }

    private func recordDDNSEvent(_ outcome: DDNSCoordinator.Outcome, hostname: String) async {
        // Track the resolved IP for the menu bar (issue #15) regardless of
        // whether the record changed — the menu shows the CURRENT public IP.
        switch outcome {
        case .updated(_, let to):
            lastDDNSIP = to
        case .unchanged(let ip):
            lastDDNSIP = ip
        case .ipUnresolvable, .error:
            break // keep the last known IP; don't clear on a transient miss
        }
        switch outcome {
        case .updated(let from, let to):
            await activity.record(category: .dns, severity: .info,
                                  message: "DDNS updated \(hostname): \(from) → \(to)")
        case .unchanged:
            break // silent on no-change (DD-3: don't spam)
        case .ipUnresolvable:
            await activity.record(category: .dns, severity: .warning,
                                  message: "DDNS: could not determine public IP")
        case .error(let msg):
            await activity.record(category: .dns, severity: .error,
                                  message: "DDNS error for \(hostname): \(msg)")
        }
    }

    func updateDDNS(_ ddns: DDNSConfig?) {
        config.ddns = ddns
        persistModel()
        refreshDDNS()
    }

    // MARK: - K8s route watcher (M8, SPEC VH-10)

    /// The watcher instance (last-known-good lives here). Rebuilt only when
    /// the set of declared k8s back-ends changes; the poll loop reads the
    /// current config each cycle so edits take effect without a restart.
    private var k8sWatcher: K8sRouteWatcher?
    private var k8sTask: Task<Void, Never>?
    /// Back-ends that have already produced an activity event, so we don't
    /// spam the log every 60s for a persistently-stale route (DD-3 discipline).
    private var k8sStaleAnnounced: Set<String> = []

    /// All routes across all listeners/vhosts that declare a k8s back-end.
    private func k8sBackends() -> [(backend: K8sBackend, portHint: Int)] {
        var out: [(K8sBackend, Int)] = []
        for listener in config.listeners where listener.redirect == nil {
            for vhost in listener.vhosts where vhost.isEnabled {
                for route in vhost.routes where route.isEnabled {
                    if let k8s = route.k8sBackend {
                        // portHint: the Gateway's HTTP listener port when the
                        // declaration omits one; 80 is the Gateway API default.
                        out.append((k8s, 80))
                    }
                }
            }
        }
        return out
    }

    /// Start/refresh the k8s poll loop. Called on apply and at launch. Stops
    /// when no route declares a k8s back-end.
    func refreshK8sWatcher() {
        k8sTask?.cancel()
        k8sTask = nil
        let backends = k8sBackends()
        guard !backends.isEmpty else { return }
        if k8sWatcher == nil {
            // K8sLiveResolver builds/caches a KubeClient per kubeconfig at
            // resolve time (key material never stored); the watcher keeps
            // last-known-good between polls.
            k8sWatcher = K8sRouteWatcher(resolver: K8sLiveResolver())
        }
        let interval: UInt64 = 60
        k8sTask = Task { [weak self] in
            while !Task.isCancelled {
                guard let self else { return }
                await self.pollK8sOnce()
                try? await Task.sleep(nanoseconds: interval * 1_000_000_000)
            }
        }
    }

    /// One poll cycle: resolve every declared back-end, update resolved
    /// upstreams in the model, re-render + apply on change.
    private func pollK8sOnce() async {
        guard let watcher = k8sWatcher else { return }
        let backends = k8sBackends()
        guard !backends.isEmpty else { return }

        var changed = false
        for entry in backends {
            let outcome = await watcher.pollOnce(entry.backend, portHint: entry.portHint)
            let id = "\(entry.backend.namespace)/\(entry.backend.name)"
            switch outcome {
            case .resolved(let address, changed: true), .resolved(let address, changed: false):
                k8sStaleAnnounced.remove(id)
                if applyResolvedUpstream(entry.backend, address: address) {
                    changed = true
                    await activity.record(category: .config,
                                          message: "k8s back-end \(id) resolved to \(address)")
                }
            case .unchanged(let address):
                // Reconcile the MODEL against the watcher's last-known-good.
                // The poll outcome only compares addresses against the
                // watcher's own memory — it says nothing about what the model
                // actually holds. If the model's upstream got reset out from
                // under the watcher (a rollback after a rejected apply, or a
                // re-declaration that clears upstreams), every poll keeps
                // returning .unchanged and the route sits on the 503
                // placeholder forever with no upstream.dial (user-reported
                // 2026-12-10). Re-sync whenever the model disagrees.
                if applyResolvedUpstream(entry.backend, address: address) {
                    changed = true
                    await activity.record(category: .config,
                                          message: "k8s back-end \(id) re-synced to \(address) (model had drifted)")
                }
            case .stale(let address, let why):
                // Keep serving `address`; announce once, not every cycle.
                if !k8sStaleAnnounced.contains(id) {
                    k8sStaleAnnounced.insert(id)
                    await activity.record(category: .config, severity: .warning,
                                          message: "k8s back-end \(id): resolve failed (\(why)) — keeping last-known-good \(address)")
                }
            case .error(let why):
                if !k8sStaleAnnounced.contains(id) {
                    k8sStaleAnnounced.insert(id)
                    await activity.record(category: .config, severity: .error,
                                          message: "k8s back-end \(id): never resolved (\(why))")
                }
            }
        }

        if changed {
            await applyConfig()
        }
    }

    /// Write a resolved address into the route's upstreams. Returns true when
    /// the model actually changed (re-render needed).
    @discardableResult
    private func applyResolvedUpstream(_ backend: K8sBackend, address: String) -> Bool {
        // Index-based mutation: Route is a value type nested in arrays, so
        // `for route in` yields a let binding.
        for (li, _) in config.listeners.enumerated() {
            for (vi, _) in config.listeners[li].vhosts.enumerated() {
                for (ri, _) in config.listeners[li].vhosts[vi].routes.enumerated() {
                    let route = config.listeners[li].vhosts[vi].routes[ri]
                    guard config.listeners[li].vhosts[vi].isEnabled,
                          route.isEnabled,
                          route.k8sBackend == backend else { continue }
                    if route.upstreams.count == 1, route.upstreams[0].dial == address {
                        return false // already current
                    }
                    config.listeners[li].vhosts[vi].routes[ri].upstreams = [Upstream(dial: address)]
                    return true
                }
            }
        }
        return false
    }

    // MARK: - K8s UI data sources (M8, SPEC VH-10)

    /// Contexts declared in a kubeconfig (for the context dropdown).
    func kubeContexts(path: String) -> [String] {
        let url = URL(fileURLWithPath: KubeConfig.expandTilde(path))
        guard let config = try? KubeConfig.load(from: url) else { return [] }
        return config.contexts.keys.sorted()
    }

    /// Namespaces in a cluster (deduped, sorted). Throws typed errors so the
    /// UI can explain WHY the dropdown is empty (bug fix 2026-12-06: silent
    /// [] hid a Local Network permission denial — the cluster IP lives on
    /// bridge100 and macOS blocks unapproved apps from it).
    func k8sNamespaces(kubeconfigPath: String, context: String?) async throws -> [String] {
        let client = try await liveClientOrThrow(kubeconfigPath: kubeconfigPath, context: context)
        let obj = try await client.get("/api/v1/namespaces")
        guard let items = obj["items"] as? [[String: Any]] else { return [] }
        let names = items.compactMap { item in
            (item["metadata"] as? [String: Any])?["name"] as? String
        }
        return Array(Set(names)).sorted()
    }

    /// HTTPRoute names in a namespace. Throws typed errors (see above).
    func k8sHTTPRoutes(kubeconfigPath: String, context: String?, namespace: String) async throws -> [String] {
        let client = try await liveClientOrThrow(kubeconfigPath: kubeconfigPath, context: context)
        let obj = try await client.get("/apis/gateway.networking.k8s.io/v1/namespaces/\(namespace)/httproutes")
        guard let items = obj["items"] as? [[String: Any]] else { return [] }
        let names = items.compactMap { item in
            (item["metadata"] as? [String: Any])?["name"] as? String
        }
        return names.sorted()
    }

    /// Same as k8sNamespaces but throws instead of returning [] — for callers
    /// that surface errors (kept separate to avoid breaking other callers).

    /// Live resolution of a declared back-end for the UI's resolution display.
    func k8sResolution(_ backend: K8sBackend, portHint: Int = 80) async -> String? {
        guard let client = await liveClient(kubeconfigPath: backend.kubeconfigPath, context: backend.context) else { return nil }
        let resolver = K8sRouteResolver(client: client)
        return try? await resolver.resolve(namespace: backend.namespace,
                                           name: backend.name,
                                           portHint: portHint)
    }

    /// Throwing variant of liveClient for UI callers that surface errors.
    private func liveClientOrThrow(kubeconfigPath: String, context: String?) async throws -> KubeClient {
        do {
            let config = try KubeConfig.load(from: URL(fileURLWithPath: KubeConfig.expandTilde(kubeconfigPath)))
            let target: KubeTarget
            if let context {
                target = try config.target(context: context)
            } else if let current = config.currentContext {
                target = try config.target(context: current)
            } else {
                throw NSError(domain: "Macaddy", code: 1,
                              userInfo: [NSLocalizedDescriptionKey: "kubeconfig has no context (set current-context or pick one)"])
            }
            let client = KubeClient(target: target)
            guard client.trustAnchorPresent else {
                throw NSError(domain: "Macaddy", code: 2,
                              userInfo: [NSLocalizedDescriptionKey: "kubeconfig has no certificate-authority-data — refusing to connect (TLS is fail-closed)"])
            }
            return client
        } catch let error as KubeConfigError {
            throw error
        }
    }

    /// KubeClientError -> human String (the enum isn't LocalizedError, so
    /// localizedDescription alone was useless — users saw bare "KubeClientError
    /// Error 1"). bug fix 2026-12-06.
    static func describe(_ error: Error) -> String {
        if let e = error as? KubeClientError {
            switch e {
            case .api(let status, let message):
                return "Kubernetes API returned HTTP \(status): \(message)"
            case .forbidden(let message):
                return "Kubernetes API denied access: \(message)"
            case .unreachable(let why):
                return "Kubernetes API unreachable: \(why)"
            case .noTrustAnchor:
                return "Kubeconfig has no certificate-authority-data — refusing to connect (TLS is fail-closed)."
            }
        }
        if let e = error as? K8sRouteResolverError {
            return e.description
        }
        return error.localizedDescription
    }

    /// Humanize a dropdown failure for the UI. The important case: macOS
    /// Local Network privacy denial surfaces as "The Internet connection
    /// appears to be offline" — which is misleading for a cluster on
    /// bridge100. Name the real cause when we can detect it.
    static func humanizeK8sError(_ error: Error) -> String {
        let text = describe(error)
        if text.contains("offline") || text.contains("cancelled") || text.contains("prohibited") {
            return "Connection blocked — macOS Local Network access is likely denied for Macaddy. Allow it in System Settings → Privacy & Security → Local Network (then relaunch). \(text)"
        }
        return text
    }

    /// Shared client construction (mirrors the watcher's resolver cache
    /// discipline: read kubeconfig at call time, never store key material).
    private func liveClient(kubeconfigPath: String, context: String?) async -> KubeClient? {
        do {
            let config = try KubeConfig.load(from: URL(fileURLWithPath: KubeConfig.expandTilde(kubeconfigPath)))
            let target: KubeTarget
            if let context {
                target = try config.target(context: context)
            } else if let current = config.currentContext {
                target = try config.target(context: current)
            } else {
                return nil
            }
            let client = KubeClient(target: target)
            return client.trustAnchorPresent ? client : nil
        } catch {
            return nil
        }
    }

    /// Set or clear a route's k8s back-end declaration (nil = bare-host mode).
    func setK8sBackend(_ backend: K8sBackend?, in listenerID: UUID, vhostID: UUID, routeID: UUID) {
        for (li, _) in config.listeners.enumerated() where config.listeners[li].id == listenerID {
            for (vi, _) in config.listeners[li].vhosts.enumerated() where config.listeners[li].vhosts[vi].id == vhostID {
                for (ri, _) in config.listeners[li].vhosts[vi].routes.enumerated() where config.listeners[li].vhosts[vi].routes[ri].id == routeID {
                    config.listeners[li].vhosts[vi].routes[ri].k8sBackend = backend
                    // Switching INTO k8s mode clears the manual dial: the
                    // watcher owns upstreams from here on. Switching back to
                    // host mode leaves upstreams for the user to re-enter.
                    if backend != nil {
                        config.listeners[li].vhosts[vi].routes[ri].upstreams = []
                    }
                    break
                }
            }
        }
        persistModel()
        Task { @MainActor [weak self] in await self?.applyConfig() }
    }

    // MARK: - Auto-start (LR-4 / OC-2)

    /// Start the proxy automatically at app launch when the runtime is
    /// installed and the user hasn't disabled auto-start.
    ///
    /// Issue #13: this is now driven from AppDelegate.applicationDidFinishLaunching
    /// (app launch), NOT from ContentView.onAppear (window render). A
    /// login-item launch that never brings a window to the front still starts
    /// the proxy. ContentView.onAppear keeps calling it as a harmless nudge
    /// (it no-ops when already running), but is no longer the trigger.
    func autoStartIfNeeded() async {
        guard installer.isInstalled else { return }
        let settings = (try? store.loadSettingsOrDefault()) ?? .default
        guard settings.autoStart else { return }
        if case .stopped = runtimeState {
            do {
                try await startRuntime()
            } catch {
                problems.append("Auto-start failed: \(error.localizedDescription)")
            }
        }
    }

    /// Resume the background loops (DDNS poll, k8s route watcher) at app
    /// launch. Issue #13: also moved off ContentView.onAppear so a headless
    /// login-item launch keeps the watcher/resolvers alive. Idempotent.
    func resumeBackgroundLoopsIfNeeded() {
        refreshDDNS()
        refreshK8sWatcher()
    }

    // MARK: - Login item (issue #13)

    /// Whether the app is registered as a macOS login item.
    private(set) var launchAtLogin: Bool = false
    /// Injected for tests; defaults to the real SMAppService implementation.
    private let loginItems: any LoginItemManaging

    /// Re-read the persisted launchAtLogin preference and sync it with the
    /// actual SMAppService registration state. Called at app launch so the
    /// UI toggle reflects reality (the user may have flipped it in System
    /// Settings, or a re-install may have dropped the registration).
    func refreshLoginItemState() {
        let settings = (try? store.loadSettingsOrDefault()) ?? .default
        launchAtLogin = settings.launchAtLogin
        // If the setting says on but registration is gone (reinstall, MDM
        // wipe), try to re-register; if it says off but we're registered,
        // unregister. Keeps settings.json and System Settings in agreement.
        let registered: Bool
        switch loginItems.status {
        case .notRegistered, .notFound, .notApproved:
            registered = false
        case .requiresApproval:
            registered = true
        }
        if settings.launchAtLogin && !registered {
            try? loginItems.register()
        } else if !settings.launchAtLogin && registered {
            try? loginItems.unregister()
        }
        launchAtLogin = settings.launchAtLogin
    }

    /// Toggle the login-item registration and persist the preference.
    /// Throws on registration failure so the UI can surface it.
    func setLaunchAtLogin(_ enabled: Bool) throws {
        if enabled {
            try loginItems.register()
        } else {
            try loginItems.unregister()
        }
        launchAtLogin = enabled
        var settings = (try? store.loadSettingsOrDefault()) ?? .default
        settings.launchAtLogin = enabled
        try store.saveSettings(settings)
        let message = enabled ? "Registered as login item (starts at login)"
                              : "Removed login item"
        problems.append(message)
        Task { @MainActor [weak self] in
            await self?.activity.record(category: .runtime, message: message)
        }
    }

    init(paths: GatewayPaths = .live, secrets: (any SecretStore)? = nil,
         loginItems: (any LoginItemManaging)? = nil) {
        self.paths = paths
        self.store = GatewayStore(paths: paths)
        self.installer = RuntimeInstaller(paths: paths)
        // Issue #13: login-item registration (SMAppService). Injectable for tests.
        self.loginItems = loginItems ?? SMAppServiceLoginItem()
        // A-7: secrets live in the login keychain; the model carries refs.
        // Injection point for tests/previews (InMemorySecretStore).
        let secretStore = secrets ?? KeychainSecretStore()
        self.secrets = secretStore
        self.engine = ConfigEngine(binaryURL: paths.caddyBinary, secrets: secretStore)
        self.updater = RuntimeUpdater(paths: paths)
        // DATA-LOSS FIX (2026-12-06): never silently fall back to the starter
        // model. Previously `(try? store.seedStarterModelIfNeeded()) ??
        // .starterModel` would seed-and-overwrite the real config on ANY load
        // error. Now: load strictly; if the file is corrupt, quarantine it and
        // try to recover the newest usable config/history snapshot; only a
        // genuinely absent file seeds starter.
        do {
            self.config = try store.seedStarterModelIfNeeded()
        } catch {
            let quarantined = (try? store.quarantineCorruptModel())
            let recovered = Self.newestRecoverableSnapshot(store: store)
            if let recovered {
                self.config = recovered
                Self.reportInitProblem("Config file was unreadable (quarantined as " +
                    "\(quarantined?.lastPathComponent ?? "?")); recovered the newest " +
                    "usable snapshot from config history.")
            } else {
                self.config = .starterModel
                Self.reportInitProblem("Config file was unreadable and no history " +
                    "snapshot could be recovered; started from the starter model. " +
                    "Your previous config is preserved in config/*.corrupt-*.json and " +
                    "config/history/.")
            }
        }
        // Settings (auto-start, update policy, log level). Assigned before any
        // method call so two-phase init is satisfied.
        self.logLevel = (try? store.loadSettingsOrDefault())?.logLevel ?? "INFO"
        migrateLegacySecretsIfNeeded()
        // Load persisted activity history so the Activity panel shows past
        // events (cert issues, DDNS updates) after a relaunch, not just new ones.
        Task { await activity.load() }
    }

    // MARK: - Settings (log level / debug toggle)

    /// Runtime log level: "INFO" (default) or "DEBUG". DEBUG surfaces the
    /// security plugin's ACL/session decision logs — the only way to see WHY
    /// a gated request was denied. Persisted in settings.json; applied on the
    /// next config apply/restart.
    private(set) var logLevel: String

    /// Toggle debug logging and persist. Returns true if a change was made.
    @discardableResult
    func setLogLevel(_ level: String) -> Bool {
        let normalized = level.uppercased() == "DEBUG" ? "DEBUG" : "INFO"
        guard normalized != logLevel else { return false }
        logLevel = normalized
        var settings = (try? store.loadSettingsOrDefault()) ?? .default
        settings.logLevel = normalized
        try? store.saveSettings(settings)
        // Apply LIVE via the admin API: fetch the running config, patch the
        // log level in place, and apply it back. No proxy restart, no cert
        // churn. If the runtime isn't running (or the patch is rejected) the
        // setting is still persisted and will take effect on the next start.
        Task { await applyLogLevelLive(normalized) }
        return true
    }

    /// Patch the running config's log level through the admin API.
    private func applyLogLevelLive(_ level: String) async {
        let client = CaddyAdminClient(port: adminPort)
        do {
            let data = try await client.currentConfig()
            guard var cfg = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
                reportProblem("Log level saved, but the running config could not be read to apply it live.")
                return
            }
            var logging = cfg["logging"] as? [String: Any] ?? [:]
            var logs = logging["logs"] as? [String: Any] ?? [:]
            var def = logs["default"] as? [String: Any] ?? [:]
            def["level"] = level
            logs["default"] = def
            logging["logs"] = logs
            cfg["logging"] = logging
            let patched = try JSONSerialization.data(withJSONObject: cfg)
            try await client.apply(patched)
            await activity.record(category: .runtime,
                                  message: "Log level set to \(level) (applied live)")
        } catch {
            reportProblem("Log level saved, but applying it live failed: \(error.localizedDescription). It will apply on the next start.")
        }
    }

    // MARK: - A-7: secrets migration (inline JSON → keychain)

    private func migrateLegacySecretsIfNeeded() {
        var migrated = false
        var provider = config.dnsProvider
        if var p = provider, p.tokenKeyRef == nil, !p.token.isEmpty {
            let key = "dns.\(p.kind.rawValue).token"
            try? secrets.set(p.token, forKey: key)
            p.token = ""
            p.tokenKeyRef = key
            provider = p
            migrated = true
        }
        if var p = provider, p.secretAccessKeyRef == nil,
           let sk = p.secretAccessKey, !sk.isEmpty {
            let key = "dns.\(p.kind.rawValue).secret_access_key"
            try? secrets.set(sk, forKey: key)
            p.secretAccessKey = nil
            p.secretAccessKeyRef = key
            provider = p
            migrated = true
        }
        if var p = provider, p.tokenAccessKeyIDRef == nil,
           let ak = p.accessKeyID, !ak.isEmpty {
            let key = "dns.\(p.kind.rawValue).access_key_id"
            try? secrets.set(ak, forKey: key)
            p.accessKeyID = nil
            p.tokenAccessKeyIDRef = key
            provider = p
            migrated = true
        }
        config.dnsProvider = provider

        if var auth = config.auth {
            for i in auth.providers.indices where auth.providers[i].clientSecretKeyRef == nil
                && !auth.providers[i].clientSecret.isEmpty {
                let key = "oidc.\(auth.providers[i].name).client_secret"
                try? secrets.set(auth.providers[i].clientSecret, forKey: key)
                auth.providers[i].clientSecret = ""
                auth.providers[i].clientSecretKeyRef = key
                migrated = true
            }
            config.auth = auth
        }

        if migrated {
            persistModel()
            problems.append("Migrated legacy inline secrets to the keychain.")
        }
    }

    // MARK: - One-click enablement (OC-1)

    /// One-click enablement (OC-1): unpack the runtime EMBEDDED in the app
    /// bundle into app storage, then start. Zero user steps, zero network.
    /// Integrity: the app's code signature over the bundle + SHA-256
    /// corruption guard at unpack (RuntimeInstaller.installEmbedded).
    func enableGateway() async {
        enablementPhase = .installing
        problems = []
        do {
            try paths.ensureDirectories()
            try await installer.installEmbedded()
            enablementPhase = .starting
            try await startRuntime()
            enablementPhase = .ready
        } catch {
            enablementPhase = .failed(error.localizedDescription)
            problems.append(error.localizedDescription)
        }
    }

    // MARK: - Lifecycle (LR-1..LR-6)

    func startRuntime() async throws {
        let rt = ProxyRuntime(
            binaryURL: paths.caddyBinary,
            adminPort: adminPort,
            configURL: paths.caddyConfig)
        rt.onStateChanged = { [weak self] state in
            Task { @MainActor in self?.handleRuntimeState(state) }
        }
        rt.onLogLine = { [weak self] line in
            Task { @MainActor in
                self?.appendLog(line)
                // M5: classify notable lines into the activity feed.
                await self?.activity.ingestCaddyLine(line)
            }
        }
        runtime = rt
        let json = try engine.render(config, adminPort: adminPort, storageRoot: paths.certsDir,
                                      accessLogURL: paths.accessLog, logLevel: logLevel)
        try await rt.start(configJSON: json)
        // Seed the rollback baseline: what we just started is what the next
        // bad edit should revert to (CF-4).
        currentRunningModel = config
        if let snap = snapshotCurrent("started") {
            await rollback.setRevertTarget(snap)
        }
        refreshChildPID()
        await activity.record(category: .runtime, message: "Proxy started (admin 127.0.0.1:" + String(adminPort, radix: 10) + ")")
        startSoakTimer()
    }

    /// CF-4 wiring: crash → ask the coordinator whether to revert; healthy
    /// → nudge soak promotion. Late-crash promotion is handled by the timer.
    private func handleRuntimeState(_ state: ProxyRuntime.State) {
        runtimeState = state
        Task { @MainActor in
            switch state {
            case .crashed(let reason):
                await activity.record(category: .runtime, severity: .error,
                                      message: "Proxy crashed: \(reason)")
                if let revertURL = await rollback.recordCrash() {
                    await performRollback(to: revertURL, reason: "crash threshold reached")
                }
            case .running:
                await rollback.recordHealthy()
                refreshChildPID() // watchdog restarts change the PID
            default:
                break
            }
        }
    }

    /// Periodic soak promotion check (CF-4): a pending config that survives
    /// its window crash-free becomes last-known-good.
    private func startSoakTimer() {
        soakTimer?.cancel()
        soakTimer = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 10_000_000_000) // 10s
                guard let self else { return }
                await self.rollback.promoteIfSoaked()
            }
        }
    }

    /// Apply a rollback: load the snapshot, push it, persist the model back
    /// to match what's running.
    private func performRollback(to snapshotURL: URL, reason: String) async {
        guard let data = try? Data(contentsOf: snapshotURL),
              let restored = try? JSONDecoder().decode(GatewayConfig.self, from: data) else {
            problems.append("Rollback failed: could not read snapshot \(snapshotURL.lastPathComponent)")
            return
        }
        config = restored
        currentRunningModel = restored
        persistModel()
        if let rt = runtime, await rt.isRunning {
            do {
                let json = try engine.render(config, adminPort: adminPort, storageRoot: paths.certsDir,
                                      accessLogURL: paths.accessLog, logLevel: logLevel)
                try await rt.reload(configJSON: json)
            } catch {
                problems.append("Rollback reload failed: \(error.localizedDescription)")
            }
        }
        lastRollbackNotice = "Reverted to previous working configuration (\(reason))."
        problems.append(lastRollbackNotice!)
        await activity.record(category: .config, severity: .warning,
                              message: "Rolled back to previous configuration (\(reason))")
    }

    /// CF-5: manual revert to a history snapshot.
    func rollbackTo(snapshotURL: URL) async {
        await rollback.revertManually(to: snapshotURL)
        await performRollback(to: snapshotURL, reason: "manual revert")
    }

    func stopRuntime() async {
        await runtime?.stop()
        lastKnownChildPID = 0
        gatewayChildPIDSnapshot = -1
        await activity.record(category: .runtime, message: "Proxy stopped")
    }

    func restartRuntime() async {
        guard let rt = runtime else { return }
        do {
            let json = try engine.render(config, adminPort: adminPort, storageRoot: paths.certsDir,
                                      accessLogURL: paths.accessLog, logLevel: logLevel)
            try await rt.restart(configJSON: json)
            do { try store.snapshotConfig(json, summary: "restarted") } catch {
                problems.append("History snapshot failed: \(error.localizedDescription)")
            }
            await activity.record(category: .runtime, message: "Proxy restarted")
        } catch {
            problems.append(error.localizedDescription)
            await activity.record(category: .runtime, severity: .error,
                                  message: "Restart failed: \(error.localizedDescription)")
        }
    }

    // MARK: - M5: runtime updates (UP-1..UP-6)

    /// Update the runtime from the configured feed. On failure, the updater
    /// has already restored the previous binary; we then verify health and
    /// record the outcome in the activity feed (UP-4 + visibility).
    func applyRuntimeUpdate(candidate: RuntimeUpdater.UpdateCandidate,
                            signingPublicKey: URL) async {
        await activity.record(category: .update,
                              message: "Updating runtime to \(candidate.version)…")
        do {
            let record = try await updater.performUpdate(
                candidate: candidate,
                signingPublicKey: signingPublicKey,
                minisignPath: RuntimeInstaller.minisignPath)
            await activity.record(category: .update,
                                  severity: candidate.securityRelevant ? .warning : .info,
                                  message: "Runtime updated to \(record.version)"
                                    + (candidate.securityRelevant ? " (SECURITY RELEASE)" : ""))
            // Restart onto the new binary and verify it comes up.
            do {
                try await startRuntime()
                await activity.record(category: .update,
                                      message: "Updated runtime is healthy and serving")
            } catch {
                try? updater.revertToPrevious()
                problems.append("Update failed health check — reverted: \(error.localizedDescription)")
                await activity.record(category: .update, severity: .error,
                                      message: "Updated runtime failed health check — reverted to previous binary")
                try? await startRuntime()
            }
        } catch {
            problems.append(error.localizedDescription)
            await activity.record(category: .update, severity: .error,
                                  message: "Update failed: \(error.localizedDescription)")
        }
    }

    /// Render → validate → atomic apply (CF-1/CF-2). Called on every UI edit.
    func applyConfig() async {
        problems.removeAll()
        // M8: (re)start or stop the k8s watcher to match the current model.
        refreshK8sWatcher()
        guard let rt = runtime, await rt.isRunning else {
            // Not running: persist + snapshot only; start will pick it up.
            persistModel()
            snapshotCurrent("edited")
            await activity.record(category: .config, message: "Config saved (proxy not running — will apply on start)")
            return
        }
        do {
            let json = try engine.render(config, adminPort: adminPort, storageRoot: paths.certsDir,
                                      accessLogURL: paths.accessLog, logLevel: logLevel)
            let outcome = try await engine.validate(json)
            guard outcome.valid else {
                problems.append(contentsOf: outcome.errors)
                await activity.record(category: .config, severity: .error,
                                      message: "Config rejected by validation: \(outcome.errors.first ?? "unknown")")
                return
            }
            // CF-4: BEFORE this edit lands, snapshot the currently-running
            // model and register it as the revert target. If the new config
            // crashes the runtime, we roll back to THIS.
            if let revertTarget = currentRunningModel,
               let data = try? JSONEncoder().encode(revertTarget),
               let snap = try? store.snapshotConfig(data, summary: "revert-target") {
                await rollback.setRevertTarget(snap)
            }
            do {
                try await rt.reload(configJSON: json)
            } catch {
                // Apply rejected at the API level → immediate revert decision.
                if let revertURL = await rollback.recordApplyFailure() {
                    await performRollback(to: revertURL, reason: "apply rejected")
                } else {
                    problems.append(error.localizedDescription)
                    await activity.record(category: .config, severity: .error,
                                          message: "Config apply rejected: \(error.localizedDescription)")
                }
                return
            }
            // Apply succeeded: this new config is the pending candidate; it
            // becomes known-good after a crash-free soak window.
            if let snap = snapshotCurrent("applied") {
                await rollback.beginApply(snapshot: snap)
            }
            currentRunningModel = config
            persistModel()
            await activity.record(category: .config, message: "Config applied (validated, atomic reload)")
        } catch let ConfigError.invalidListenerPort(port) {
            problems.append("Listener port \(port) is invalid.")
        } catch {
            problems.append(error.localizedDescription)
        }
    }

    /// Snapshot the CURRENT MODEL (not the Caddy JSON) so rollbacks can
    /// restore a editable GatewayConfig. Returns the snapshot URL.
    @discardableResult
    private func snapshotCurrent(_ summary: String) -> URL? {
        do {
            let data = try JSONEncoder().encode(config)
            return try store.snapshotConfig(data, summary: summary)
        } catch {
            problems.append("Snapshot failed: \(error.localizedDescription)")
            return nil
        }
    }

    private func persistModel() {
        do { try store.saveModel(config) } catch {
            problems.append("Failed to save config: \(error.localizedDescription)")
        }
    }

    // MARK: - Model edits (each triggers apply)

    func addListener(port: Int) {
        config.listeners.append(Listener(port: port))
        Task { await applyConfig() }
    }

    func removeListener(id: UUID) {
        config.listeners.removeAll { $0.id == id }
        Task { await applyConfig() }
    }

    /// Change a listener's bound port (e.g. move a redirect listener from
    /// :80 to :8080 when the router forwards 80 → 8080). Rejected with a
    /// problem message on invalid ports or duplicates with another listener.
    func setListenerPort(_ port: Int, listenerID: UUID) {
        guard (1...65535).contains(port) else {
            problems.append("Port \(port) is out of range (1–65535).")
            return
        }
        guard let idx = config.listeners.firstIndex(where: { $0.id == listenerID }) else { return }
        guard !config.listeners.enumerated().contains(where: { $0.offset != idx && $0.element.port == port }) else {
            problems.append("Port \(port) is already used by another listener.")
            return
        }
        config.listeners[idx].port = port
        Task { await applyConfig() }
    }

    // MARK: - Listener redirect (SPEC L-2)

    /// Set/clear a listener-level redirect. A redirect listener serves only
    /// the redirect response (vhosts/routes are ignored by the renderer).
    func setListenerRedirect(_ redirect: ListenerRedirect?, listenerID: UUID) {
        guard let idx = config.listeners.firstIndex(where: { $0.id == listenerID }) else { return }
        config.listeners[idx].redirect = redirect
        Task { await applyConfig() }
    }

    func addVHost(to listenerID: UUID, hosts: [String]) {
        guard let idx = config.listeners.firstIndex(where: { $0.id == listenerID }) else { return }
        config.listeners[idx].vhosts.append(VHost(hosts: hosts))
        Task { await applyConfig() }
    }

    /// Issue #24: remove a vhost from a listener. The UI asks for confirmation
    /// before calling this; the model operation itself is deliberately small.
    func removeVHost(id vhostID: UUID, in listenerID: UUID) {
        guard let li = config.listeners.firstIndex(where: { $0.id == listenerID }) else { return }
        config.listeners[li].vhosts.removeAll { $0.id == vhostID }
        Task { await applyConfig() }
    }

    func setVHostEnabled(_ enabled: Bool, id vhostID: UUID, in listenerID: UUID) {
        guard let li = config.listeners.firstIndex(where: { $0.id == listenerID }),
              let vi = config.listeners[li].vhosts.firstIndex(where: { $0.id == vhostID }) else { return }
        config.listeners[li].vhosts[vi].enabled = enabled
        Task { await applyConfig() }
    }

    func setRouteEnabled(_ enabled: Bool, routeID: UUID, in listenerID: UUID, vhostID: UUID) {
        guard let li = config.listeners.firstIndex(where: { $0.id == listenerID }),
              let vi = config.listeners[li].vhosts.firstIndex(where: { $0.id == vhostID }),
              let ri = config.listeners[li].vhosts[vi].routes.firstIndex(where: { $0.id == routeID }) else { return }
        config.listeners[li].vhosts[vi].routes[ri].enabled = enabled
        Task { await applyConfig() }
    }

    /// Move a route within its vhost. Array order is Caddy's match precedence;
    /// this is an explicit user edit, not an implicit renderer sort.
    func moveRoute(from source: Int, to destination: Int, in listenerID: UUID, vhostID: UUID) {
        guard let li = config.listeners.firstIndex(where: { $0.id == listenerID }),
              let vi = config.listeners[li].vhosts.firstIndex(where: { $0.id == vhostID }) else { return }
        let routes = config.listeners[li].vhosts[vi].routes
        guard routes.indices.contains(source), routes.indices.contains(destination), source != destination else { return }
        config.listeners[li].vhosts[vi].routes = Route.movedRoute(from: source, to: destination, in: routes)
        Task { await applyConfig() }
    }

    /// Move routes to an explicit destination index. This is the single-index
    /// form used by drag/drop and the arrow buttons; multi-row AppKit offsets
    /// are not needed by the SwiftUI editor.
    func moveRoute(toDestination destination: Int, routeID: UUID, in listenerID: UUID, vhostID: UUID) {
        guard let li = config.listeners.firstIndex(where: { $0.id == listenerID }),
              let vi = config.listeners[li].vhosts.firstIndex(where: { $0.id == vhostID }),
              let source = config.listeners[li].vhosts[vi].routes.firstIndex(where: { $0.id == routeID }) else { return }
        moveRoute(from: source, to: destination, in: listenerID, vhostID: vhostID)
    }

    /// Optional explicit normalization for newly created route lists. Existing
    /// routes are only reordered when the user invokes this action.
    func sortRoutesByPrecedence(in listenerID: UUID, vhostID: UUID) {
        guard let li = config.listeners.firstIndex(where: { $0.id == listenerID }),
              let vi = config.listeners[li].vhosts.firstIndex(where: { $0.id == vhostID }) else { return }
        config.listeners[li].vhosts[vi].routes = config.listeners[li].vhosts[vi].routes.enumerated().sorted {
            let left = Route.precedenceRank(for: $0.element)
            let right = Route.precedenceRank(for: $1.element)
            return left == right ? $0.offset < $1.offset : left > right
        }.map(\.element)
        Task { await applyConfig() }
    }

    /// Add a route. `dial` may be empty: a route with no upstream and no k8s
    /// declaration is an explicit "backend not configured yet" state (the
    /// feature sheet opens immediately so the user can pick a Kubernetes
    /// back-end or enter a host). Rendering such a route fails with the
    /// existing emptyUpstreams error until it is configured — visible, not
    /// silent. Returns the new route's id so the caller can open its editor.
    @discardableResult
    func addRoute(to vhostID: UUID, in listenerID: UUID, pathPrefix: String, dial: String) -> UUID? {
        guard let li = config.listeners.firstIndex(where: { $0.id == listenerID }),
              let vi = config.listeners[li].vhosts.firstIndex(where: { $0.id == vhostID }) else { return nil }
        let route = Route(pathPrefix: pathPrefix,
                          upstreams: dial.isEmpty ? [] : [Upstream(dial: dial)])
        // Issue #24: new routes are inserted most-specific-first so /v1/* is
        // reachable before /*. Existing routes retain their relative order.
        config.listeners[li].vhosts[vi].routes = Route().insertingByPrecedence(
            route, into: config.listeners[li].vhosts[vi].routes)
        persistModel()
        // Only apply when the route is immediately renderable. A dial-less
        // route is "backend not configured yet" — the feature sheet opens
        // next, and its apply (host edit or k8s declaration) carries it.
        if !dial.isEmpty {
            Task { await applyConfig() }
        }
        return route.id
    }

    func updateUpstream(_ upstream: Upstream, in listenerID: UUID, vhostID: UUID, routeID: UUID) {
        guard let li = config.listeners.firstIndex(where: { $0.id == listenerID }),
              let vi = config.listeners[li].vhosts.firstIndex(where: { $0.id == vhostID }),
              let ri = config.listeners[li].vhosts[vi].routes.firstIndex(where: { $0.id == routeID }) else { return }
        config.listeners[li].vhosts[vi].routes[ri].upstreams = [upstream]
        Task { await applyConfig() }
    }

    func removeRoute(routeID: UUID, in listenerID: UUID, vhostID: UUID) {
        guard let li = config.listeners.firstIndex(where: { $0.id == listenerID }),
              let vi = config.listeners[li].vhosts.firstIndex(where: { $0.id == vhostID }) else { return }
        config.listeners[li].vhosts[vi].routes.removeAll { $0.id == routeID }
        Task { await applyConfig() }
    }

    // MARK: M2 route feature edits (each triggers apply)

    func updateRouteFeatures(_ routeID: UUID, in listenerID: UUID, vhostID: UUID,
                             _ mutate: (inout Route) -> Void) {
        guard let li = config.listeners.firstIndex(where: { $0.id == listenerID }),
              let vi = config.listeners[li].vhosts.firstIndex(where: { $0.id == vhostID }),
              let ri = config.listeners[li].vhosts[vi].routes.firstIndex(where: { $0.id == routeID }) else { return }
        mutate(&config.listeners[li].vhosts[vi].routes[ri])
        Task { await applyConfig() }
    }

    // MARK: - M3 TLS settings (SPEC §5)

    func updateACME(_ acme: ACMEConfig) {
        config.acme = acme
        Task { await applyConfig() }
    }

    /// Issue #26: persist and apply the dedicated Prometheus listener settings.
    /// The UI drafts changes locally and calls this only when requested.
    func updatePrometheus(_ prometheus: PrometheusConfig) {
        config.prometheus = prometheus
        Task { await applyConfig() }
    }

    func updateDNSProvider(_ provider: DNSProviderConfig) {
        config.dnsProvider = provider
        Task { await applyConfig() }
    }

    /// A-7: store a DNS provider token in the keychain and switch the model
    /// to keychain mode (inline `token` cleared). Returns an error string on
    /// keychain failure, nil on success.
    @discardableResult
    func setDNSProviderToken(_ token: String) -> String? {
        var p = config.dnsProvider ?? DNSProviderConfig(kind: .cloudflare)
        let key = "dns.\(p.kind.rawValue).token"
        do {
            try secrets.set(token, forKey: key)
            p.token = ""
            p.tokenKeyRef = key
            config.dnsProvider = p
            persistModel()
            Task { await applyConfig() }
            return nil
        } catch {
            return error.localizedDescription
        }
    }

    /// A-7: store Route53 keypair in the keychain.
    @discardableResult
    func setRoute53Credentials(accessKeyID: String, secretAccessKey: String, region: String?) -> String? {
        var p = config.dnsProvider ?? DNSProviderConfig(kind: .route53)
        let akKey = "dns.route53.access_key_id"
        let skKey = "dns.route53.secret_access_key"
        do {
            try secrets.set(accessKeyID, forKey: akKey)
            try secrets.set(secretAccessKey, forKey: skKey)
            p = DNSProviderConfig.keychainModeRoute53(accessKeyIDKey: akKey,
                                                      secretAccessKeyKey: skKey,
                                                      region: region?.isEmpty == true ? nil : region)
            config.dnsProvider = p
            persistModel()
            Task { await applyConfig() }
            return nil
        } catch {
            return error.localizedDescription
        }
    }

    /// A-7: check whether a keychain secret exists (for UI state).
    func hasSecret(forKey key: String) -> Bool {
        (try? secrets.get(forKey: key)) != nil
    }

    /// Surface a problem message to the UI (problems is private(set)).
    func reportProblem(_ message: String) {
        problems.append(message)
    }

    func setListenerTLSMode(_ listenerID: UUID, mode: ListenerTLSMode) {
        guard let idx = config.listeners.firstIndex(where: { $0.id == listenerID }) else { return }
        config.listeners[idx].tlsMode = mode
        Task { await applyConfig() }
    }

    // MARK: - M4 authentication settings (SPEC §4.4)

    /// Ensure an auth settings object exists (called when the user opens the
    /// Authentication panel). Does NOT enable auth — isEnabled stays false
    /// until providers + portal wiring exist.
    func ensureAuthSettings() {
        if config.auth == nil {
            config.auth = AuthSettings()
        }
    }

    func addAuthProvider(_ provider: IdentityProvider) {
        var auth = config.auth ?? AuthSettings()
        // Avoid duplicate names.
        auth.providers.removeAll { $0.name == provider.name }
        auth.providers.append(provider)
        // Auto-enable on the portal for one-click feel.
        if !auth.portal.providerNames.contains(provider.name) {
            auth.portal.providerNames.append(provider.name)
        }
        config.auth = auth
        Task { await applyConfig() }
    }

    /// A-7: store an OAuth client secret in the keychain and switch the
    /// provider to keychain mode (inline `clientSecret` cleared).
    @discardableResult
    func setProviderClientSecret(_ secret: String, for providerName: String) -> String? {
        guard var auth = config.auth,
              let idx = auth.providers.firstIndex(where: { $0.name == providerName }) else {
            return "Provider '\(providerName)' not found."
        }
        let key = "oidc.\(providerName).client_secret"
        do {
            try secrets.set(secret, forKey: key)
            auth.providers[idx].clientSecret = ""
            auth.providers[idx].clientSecretKeyRef = key
            config.auth = auth
            persistModel()
            Task { await applyConfig() }
            return nil
        } catch {
            return error.localizedDescription
        }
    }

    /// A-7: key for an OAuth provider's client secret (for UI state checks).
    func providerSecretKey(_ providerName: String) -> String {
        "oidc.\(providerName).client_secret"
    }

    // MARK: - M7: Doctor + metrics (OC-3)

    private(set) var doctorReport: Doctor.Report?
    private(set) var metricsSnapshot: MetricsParser.Snapshot?
    private(set) var doctorRunning = false

    /// Run the full Doctor battery. Injects live state: runtime process,
    /// admin API, cert store, DDNS activity, and TCP-dials every upstream.
    func runDoctor() async {
        doctorRunning = true
        defer { doctorRunning = false }

        // Runtime + admin reachability.
        let isInstalled = installer.isInstalled
        let isRunning = isRuntimeRunning
        let client = CaddyAdminClient(port: adminPort)
        let adminReachable = await client.healthy()

        // Versions: installed provenance vs the app's expected pin.
        var installedVersion: String?
        if let data = try? Data(contentsOf: paths.provenance),
           let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] {
            installedVersion = obj["caddy"] as? String
        }
        let expectedVersion = Self.expectedCaddyVersion

        // Cert expiry from the app's cert store.
        // Only report on certs whose hostname is actually referenced by a
        // configured vhost. Caddy caches internal certs in the same store
        // (local/localhost, pki/authorities root+intermediate) that are NOT
        // ACME-issued for our vhosts and would otherwise trip the expiry
        // warning. Filtering by configured hosts matches the user's rule:
        // "we don't reference their subjects, so ignore them."
        let configuredHosts = Set(
            config.listeners.flatMap { $0.vhosts.flatMap { $0.hosts } }
        )
        let allCertExpiry = CertScanner().scanCerts(certsRoot: paths.certsDir)
        // If no vhost names a host (catch-all config), don't filter — report
        // everything rather than silently hiding real expiry problems.
        let certExpiry = configuredHosts.isEmpty
            ? allCertExpiry
            : allCertExpiry.filter { configuredHosts.contains($0.key) }

        // DDNS health: prefer ACTIVE verification (record vs current public IP)
        // over the activity-feed heuristic. "No update recorded" used to warn
        // even when the record already pointed at the right address; now we
        // resolve the public IP, read the DNS record, and compare. Green when
        // verified correct, warning on a genuine mismatch, and we only fall
        // back to the feed heuristic when verification is unavailable.
        let ddnsEnabled = config.ddns?.enabled == true
        let lastDDNS = await activity.events
            .filter { $0.category == .dns && $0.message.contains("updated") }
            .map(\.timestamp).max()
        var ddnsVerification: Doctor.DDNSVerification?
        if ddnsEnabled, let ddns = config.ddns, !ddns.hostname.isEmpty,
           let provider = config.dnsProvider {
            ddnsVerification = await Self.verifyDDNSRecord(
                hostname: ddns.hostname, recordType: ddns.recordType,
                provider: provider, secrets: secrets)
        } else if ddnsEnabled {
            ddnsVerification = .unverifiable(reason: "no DNS provider configured")
        } else {
            ddnsVerification = nil
        }

        // Backend reachability: TCP-dial each unique upstream dial address.
        var upstreams: [String] = []
        for listener in config.listeners where listener.redirect == nil {
            for vhost in listener.vhosts where vhost.isEnabled {
                for route in vhost.routes where route.isEnabled {
                    for up in route.upstreams where !upstreams.contains(up.dial) {
                        upstreams.append(up.dial)
                    }
                }
            }
        }
        var reachable: [String: Bool] = [:]
        for dial in upstreams {
            reachable[dial] = await Self.tcpReachable(dial)
        }

        // M8: k8s route drift — resolve each declared back-end live and
        // compare against the rendered dial. This is the check that would
        // have caught the 2026-12-06 incident: cluster restarted, Gateway
        // address moved, Caddy still dialling the old one.
        var k8sRoutes: [Doctor.K8sDriftInput] = []
        let backends = k8sBackends()
        if !backends.isEmpty {
            let liveResolver = K8sLiveResolver()
            for entry in backends {
                let configured: String? = {
                    for listener in config.listeners where listener.redirect == nil {
                        for vhost in listener.vhosts where vhost.isEnabled {
                            for route in vhost.routes where route.isEnabled {
                                guard route.k8sBackend == entry.backend,
                                      let first = route.upstreams.first else { continue }
                                return first.dial
                            }
                        }
                    }
                    return nil
                }()
                let resolution: Doctor.K8sLiveResolution
                do {
                    let address = try await liveResolver.resolve(entry.backend, portHint: entry.portHint)
                    resolution = .resolved(address)
                } catch {
                    resolution = .failed(error.localizedDescription)
                }
                k8sRoutes.append(Doctor.K8sDriftInput(
                    namespace: entry.backend.namespace, name: entry.backend.name,
                    configuredDial: configured, liveResolution: resolution))
            }
        }

        // Multi-Caddy detection: who is bound to our listener ports?
        let doctor = Doctor()
        let ports = config.listeners.map(\.port)
        let ourChildPID = await runtime?.processID ?? 0
        let portOwners = doctor.scanPortOwners(ports: ports)

        doctorReport = doctor.run(
            installedVersion: installedVersion, expectedVersion: expectedVersion,
            isInstalled: isInstalled, isRunning: isRunning,
            adminReachable: adminReachable,
            ports: ports,
            certExpiryDates: certExpiry,
            ddnsEnabled: ddnsEnabled, lastDDNSUpdate: lastDDNS,
            pollIntervalSeconds: config.ddns?.pollIntervalSeconds ?? 60,
            ddnsVerification: ddnsVerification,
            upstreams: upstreams, reachable: reachable,
            portOwners: portOwners, ourChildPID: ourChildPID,
            k8sRoutes: k8sRoutes)
    }

    /// Actively verify the DDNS record: resolve the current public IP and read
    /// the configured DNS record, then compare. This is what lets the Doctor
    /// report green when the record is already correct (nothing to update)
    /// instead of warning "no update observed". Returns `.unverifiable` when
    /// the IP can't be resolved or the record can't be read, so the caller can
    /// fall back to the activity-feed heuristic.
    private static func verifyDDNSRecord(hostname: String,
                                         recordType: DDNSConfig.RecordType,
                                         provider: DNSProviderConfig,
                                         secrets: any SecretStore) async -> Doctor.DDNSVerification {
        // Only record types we can read back are verifiable.
        guard recordType == .a || recordType == .aaaa else {
            return .unverifiable(reason: "record type \(recordType.rawValue) not verifiable")
        }
        guard let currentIP = await PublicIPResolver().resolve() else {
            return .unverifiable(reason: "could not resolve the current public IP")
        }
        let manager = DNSRecordManager(provider: provider, secrets: secrets)
        do {
            guard let record = try await manager.findRecord(hostname: hostname, type: recordType) else {
                return .unverifiable(reason: "record \(hostname) not found in the zone")
            }
            if record.content == currentIP {
                return .verified(hostname: hostname, ip: currentIP)
            }
            return .mismatch(hostname: hostname, recordValue: record.content, currentIP: currentIP)
        } catch {
            return .unverifiable(reason: error.localizedDescription)
        }
    }

    /// M7: correction for stray processes bound to our listener ports.
    /// Safety: only terminates processes whose executable path IS the
    /// gateway runtime binary (never foreign/recycled PIDs), never our own
    /// supervised child. Re-runs the doctor afterwards so the report
    /// reflects the fix. Returns a human-readable result line.
    @discardableResult
    func fixStrayProcesses() async -> String {
        let doctor = Doctor()
        let ports = config.listeners.map(\.port)
        let ourChildPID = await runtime?.processID ?? 0
        let owners = doctor.scanPortOwners(ports: ports)
        let strays = doctor.remediation(for: owners, ourChildPID: ourChildPID)
        guard !strays.isEmpty else {
            await runDoctor()
            return "No stray processes found."
        }
        let signalled = doctor.terminateOwners(strays, binaryPath: paths.caddyBinary.path)
        let killed = signalled.map { "PID \($0)" }.joined(separator: ", ")
        await runDoctor()
        if killed.isEmpty {
            return "Stray processes found (\(strays.count)) but none matched the gateway runtime binary — not terminated. Investigate manually."
        }
        return "Terminated stray gateway process(es): \(killed)."
    }

    /// The Caddy version this app build pins (mirrors runtime/build-caddy.sh).
    static let expectedCaddyVersion = "v2.11.9"

    /// Recovery helper (data-loss fix, 2026-12-06): newest config/history
    /// snapshot that decodes against the current model. Used when gateway.json
    /// is unreadable, so a corrupt file never forces a starter-model reset.
    /// Static so it can run during init before all stored properties are set.
    static func newestRecoverableSnapshot(store: GatewayStore) -> GatewayConfig? {
        guard let entries = try? store.historyEntries() else { return nil }
        for entry in entries {
            if let data = try? Data(contentsOf: entry.url),
               let cfg = try? JSONDecoder().decode(GatewayConfig.self, from: data) {
                return cfg
            }
        }
        return nil
    }

    /// Report an init-time problem before `problems`/UI is otherwise reachable.
    private static func reportInitProblem(_ message: String) {
        // Defer to the shared model once ContentView publishes it; otherwise
        // the message is lost but the config recovery already happened.
        Task { @MainActor in
            AppDelegate.sharedModel?.reportProblem(message)
        }
    }

    /// TCP-dial a host:port with a short timeout. Returns true on connect.
    static func tcpReachable(_ dial: String, timeout: TimeInterval = 2) async -> Bool {
        // dial may be "host:port" or "http://host:port" — strip scheme.
        var address = dial
        if let schemeRange = address.range(of: "://") {
            address = String(address[address.index(after: schemeRange.upperBound)...])
        }
        // Strip any path.
        if let slash = address.firstIndex(of: "/") {
            address = String(address[address.startIndex..<slash])
        }
        let parts = address.split(separator: ":", maxSplits: 1)
        guard parts.count == 2, let port = Int(parts[1]) else { return false }
        let host = String(parts[0])
        
        return await withCheckedContinuation { continuation in
            // Single check-and-set guard: NWConnection's state handler fires
            // MULTIPLE times (.ready → .cancelled after our cancel, .failed,
            // plus the timeout Task racing either). withCheckedContinuation
            // traps on a second resume — that was the Doctor UI crash
            // (EXC_BREAKPOINT in CheckedContinuation.resume, 2026-12-05).
            // Every resume path goes through finish(), which resumes at most
            // once.
            let resumed = OSAllocatedUnfairLock(initialState: false)
            @Sendable func finish(_ value: Bool) {
                let shouldResume = resumed.withLock { done -> Bool in
                    if done { return false }
                    done = true
                    return true
                }
                if shouldResume {
                    continuation.resume(returning: value)
                }
            }

            let conn = NWConnection(host: NWEndpoint.Host(host),
                                    port: NWEndpoint.Port(integerLiteral: UInt16(clamping: port)),
                                    using: .tcp)
            conn.stateUpdateHandler = { newState in
                switch newState {
                case .ready:
                    finish(true)
                    conn.cancel()
                case .failed, .cancelled:
                    finish(false)
                default:
                    break
                }
            }
            conn.start(queue: .global())
            // Timeout guard. Harmless if it fires after a resume: finish()
            // is a no-op then.
            Task {
                try? await Task.sleep(nanoseconds: UInt64(timeout * 1_000_000_000))
                conn.cancel()
                finish(false)
            }
        }
    }

    /// Scrape + parse Caddy's Prometheus metrics.
    func refreshMetrics() async {
        let client = CaddyAdminClient(port: adminPort)
        if let data = try? await client.metrics(),
           let text = String(data: data, encoding: .utf8) {
            metricsSnapshot = MetricsParser().parse(text)
        }
    }

    // MARK: - M7: access-log metrics (per vhost/route)

    /// Aggregated per-(vhost, route) buckets from the HTTP access log, plus
    /// global status-class totals. Refreshed by the Metrics panel.
    private(set) var accessBuckets: [AccessLogMetrics.Bucket] = []
    private(set) var globalStatusCounts: [String: Int] = [:]
    private(set) var accessMetricsLoading = false
    /// Recent individual access-log records (newest last), for the raw
    /// per-request viewer. Capped to keep memory bounded.
    private(set) var accessRecords: [AccessLogMetrics.Record] = []

    /// Metrics time range (user-selectable). `rawBytes` bounds the log tail
    /// read; `bucketSeconds` is the timeline aggregation granularity.
    enum Range: String, CaseIterable, Identifiable, Sendable {
        case m15, h1, h6, d1, d7
        var id: String { rawValue }
        var label: String {
            switch self {
            case .m15: return "15 min"
            case .h1: return "1 hour"
            case .h6: return "6 hours"
            case .d1: return "1 day"
            case .d7: return "7 days"
            }
        }
        var seconds: TimeInterval {
            switch self {
            case .m15: return 15 * 60
            case .h1: return 60 * 60
            case .h6: return 6 * 60 * 60
            case .d1: return 24 * 60 * 60
            case .d7: return 7 * 24 * 60 * 60
            }
        }
        /// Log tail window (bytes). Records are ~300–600 B; generous over-read.
        var rawBytes: UInt64 {
            switch self {
            case .m15: return 2_000_000
            case .h1: return 4_000_000
            case .h6: return 10_000_000
            case .d1: return 20_000_000
            case .d7: return 40_000_000
            }
        }
        /// Timeline granularity: one point per bucket.
        var bucketSeconds: Int {
            switch self {
            case .m15, .h1: return 60        // 1 minute
            case .h6: return 5 * 60          // 5 minutes
            case .d1: return 30 * 60         // 30 minutes
            case .d7: return 2 * 60 * 60     // 2 hours
            }
        }
        /// Human label for the bucket size (chart titles).
        var granularityLabel: String {
            switch self {
            case .m15, .h1: return "minute"
            case .h6: return "5 minutes"
            case .d1: return "30 minutes"
            case .d7: return "2 hours"
            }
        }
        /// Max parsed records before aggregation (safety cap).
        var maxLines: Int {
            switch self {
            case .m15, .h1: return 20_000
            case .h6: return 40_000
            case .d1, .d7: return 80_000
            }
        }
    }

    private(set) var metricsRange: Range = .h1

    /// Tail the access log (bounded by the selected range's byte window) and
    /// aggregate by vhost/route against the CURRENT model.
    func refreshAccessMetrics(range: Range? = nil) {
        if let range { metricsRange = range }
        let range = metricsRange
        accessMetricsLoading = true
        defer { accessMetricsLoading = false }
        let url = paths.accessLog
        guard let handle = try? FileHandle(forReadingFrom: url) else {
            accessBuckets = []
            globalStatusCounts = [:]
            accessTimeline = []
            accessRecords = []
            return
        }
        defer { try? handle.close() }
        // Seek to the range's byte window from the end.
        let size = (try? handle.seekToEnd()) ?? 0
        let bytes = range.rawBytes
        let start = size > bytes ? size - bytes : 0
        try? handle.seek(toOffset: start)
        let data = handle.readDataToEndOfFile()
        guard let text = String(data: data, encoding: .utf8) else { return }
        var lines = text.split(whereSeparator: \.isNewline).map(String.init)
        // Drop a potentially-truncated first line from the mid-file seek.
        if start > 0, lines.count > 1 { lines.removeFirst() }
        if lines.count > range.maxLines { lines = Array(lines.suffix(range.maxLines)) }

        let parser = AccessLogMetrics()
        let records = parser.parse(lines: lines)
        accessBuckets = parser.aggregate(records, config: config)
        globalStatusCounts = parser.globalStatusCounts(records)
        accessTimeline = Self.buildTimeline(records, range: range, now: Date())
        // Retain the most recent records (newest last) for the per-request
        // viewer. Capped so a wide time range can't blow up memory.
        accessRecords = Array(records.suffix(1000))
    }

    /// Status-class counts bucketed by the range's granularity, newest last,
    /// zero-filled so the chart's x-axis is continuous (no misleading gaps
    /// when a bucket has no traffic). Delegates to the testable core bucketing.
    private(set) var accessTimeline: [AccessLogMetrics.TimelinePoint] = []

    static func buildTimeline(_ records: [AccessLogMetrics.Record], range: Range,
                              now: Date = Date()) -> [AccessLogMetrics.TimelinePoint] {
        AccessLogMetrics().bucketedTimeline(
            records,
            bucketSeconds: range.bucketSeconds,
            windowSeconds: range.seconds,
            now: now)
    }

    func removeAuthProvider(_ id: UUID) {
        guard var auth = config.auth else { return }
        let removed = auth.providers.first { $0.id == id }
        auth.providers.removeAll { $0.id == id }
        if let removed {
            auth.portal.providerNames.removeAll { $0 == removed.name }
            // A-7: drop the keychain secret too, so stale entries don't pile up.
            if let key = removed.clientSecretKeyRef {
                try? secrets.delete(forKey: key)
            }
        }
        config.auth = auth
        Task { await applyConfig() }
    }

    func togglePortalProvider(_ name: String, enabled: Bool) {
        guard var auth = config.auth else { return }
        if enabled {
            if !auth.portal.providerNames.contains(name) {
                auth.portal.providerNames.append(name)
            }
        } else {
            auth.portal.providerNames.removeAll { $0 == name }
        }
        config.auth = auth
        Task { await applyConfig() }
    }

    func updateTokenLifetime(_ seconds: Int) {
        guard var auth = config.auth else { return }
        auth.portal.tokenLifetimeSeconds = max(60, seconds)
        config.auth = auth
        Task { await applyConfig() }
    }

    func updateAuthURLPath(_ path: String) {
        guard var auth = config.auth else { return }
        auth.policy.authURLPath = path.isEmpty ? "/login" : path
        config.auth = auth
        Task { await applyConfig() }
    }

    func updateRequiredRole(_ role: String?) {
        guard var auth = config.auth else { return }
        auth.policy.requiredRole = role
        config.auth = auth
        Task { await applyConfig() }
    }

    /// Per-route auth gate toggle (SPEC A-3). nil = inherit (gated when auth
    /// enabled); .none = opt out; .portal/.api = gated.
    func setRouteAuth(_ routeAuth: RouteAuth?, in listenerID: UUID, vhostID: UUID, routeID: UUID) {
        guard let li = config.listeners.firstIndex(where: { $0.id == listenerID }),
              let vi = config.listeners[li].vhosts.firstIndex(where: { $0.id == vhostID }),
              let ri = config.listeners[li].vhosts[vi].routes.firstIndex(where: { $0.id == routeID }) else { return }
        config.listeners[li].vhosts[vi].routes[ri].auth = routeAuth
        Task { await applyConfig() }
    }

    // MARK: - History (CF-5)

    /// Config history snapshots, newest first, with metadata.
    func history() -> [(url: URL, meta: GatewayStore.HistoryMeta)] {
        (try? store.historyEntries()) ?? []
    }

    // MARK: - Logs (LM-1 groundwork)

    private func appendLog(_ line: LogLine) {
        logs.append(line)
        if logs.count > 500 { logs.removeFirst(logs.count - 500) }
        // Persist the tail so history survives restarts (disk mirror of the
        // ring; capped at 5000 lines / ~4 MB).
        persistLogLine(line)
    }

    private func persistLogLine(_ line: LogLine) {
        let url = paths.runtimeLog
        let ts = line.timestamp.map {
            ISO8601DateFormatter().string(from: $0)
        } ?? ""
        let detail = line.errorDetail.map { " | error=\($0)" } ?? ""
        let entry = "\(ts)\t\(line.level)\t\(line.logger ?? "")\t\(line.message)\(detail)\n"
        guard let data = entry.data(using: .utf8) else { return }
        // Append; when the file grows past ~4 MB, trim to the last 5000 lines.
        if (try? url.resourceValues(forKeys: [.fileSizeKey]))?.fileSize ?? 0 > 4_000_000 {
            trimRuntimeLog()
        }
        if let handle = try? FileHandle(forWritingTo: url) {
            defer { try? handle.close() }
            _ = try? handle.seekToEnd()
            try? handle.write(contentsOf: data)
        } else {
            try? data.write(to: url)
        }
    }

    private func trimRuntimeLog() {
        guard let text = try? String(contentsOf: paths.runtimeLog, encoding: .utf8) else { return }
        var lines = text.split(separator: "\n", omittingEmptySubsequences: false)
        if lines.count > 5000 { lines = lines.suffix(5000) }
        try? lines.joined(separator: "\n").data(using: .utf8)?.write(to: paths.runtimeLog)
    }

    /// Reload persisted log history into the in-memory ring (called when the
    /// Logs panel appears, so logs survive app restarts).
    func reloadLogHistory() {
        guard let text = try? String(contentsOf: paths.runtimeLog, encoding: .utf8),
              !text.isEmpty else { return }
        let iso = ISO8601DateFormatter()
        var parsed: [LogLine] = []
        for raw in text.split(separator: "\n") {
            let parts = raw.split(separator: "\t", omittingEmptySubsequences: false)
            // Only accept well-formed tab-delimited records. Bare-JSON or
            // fragment lines (from the old one-line-per-call buffer bug that
            // split startup bursts) are corrupt, not real events — skipping
            // them keeps the history view clean instead of showing JSON blobs.
            guard parts.count >= 4 else { continue }
            let ts = iso.date(from: String(parts[0]))
            let level = String(parts[1])
            let logger = parts[2].isEmpty ? nil : String(parts[2])
            var message = String(parts[3])
            var errorDetail: String?
            if let sep = message.range(of: " | error=") {
                errorDetail = String(message[message.index(after: sep.upperBound)...])
                message = String(message[message.startIndex..<sep.lowerBound])
            }
            parsed.append(LogLine(timestamp: ts, level: level, logger: logger,
                                  message: message, errorDetail: errorDetail))
        }
        // Only replace if we have nothing live yet (avoid clobbering a running
        // session's stream with stale history).
        if logs.isEmpty {
            logs = Array(parsed.suffix(500))
        }
    }

    func clearLogs() {
        logs.removeAll()
        try? FileManager.default.removeItem(at: paths.runtimeLog)
    }

    // MARK: - Effective config viewer

    private(set) var effectiveConfigText: String?
    private(set) var effectiveConfigLoading = false
    private(set) var effectiveConfigError: String?

    /// Fetch the RUNNING config from Caddy's admin API (GET /config/) — the
    /// true effective configuration, including anything Caddy normalized.
    func refreshEffectiveConfig() async {
        effectiveConfigLoading = true
        effectiveConfigError = nil
        defer { effectiveConfigLoading = false }
        let client = CaddyAdminClient(port: adminPort)
        do {
            let data = try await client.currentConfig()
            if let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
               let pretty = try? JSONSerialization.data(withJSONObject: obj,
                                                         options: [.prettyPrinted, .sortedKeys]),
               let text = String(data: pretty, encoding: .utf8) {
                effectiveConfigText = text
            } else {
                effectiveConfigText = String(data: data, encoding: .utf8) ?? "(undecodable)"
            }
        } catch {
            effectiveConfigError = "Could not fetch config from the admin API: \(error.localizedDescription)"
            effectiveConfigText = nil
        }
    }
}