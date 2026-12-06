import Foundation

// MARK: - K8sRouteWatcher (SPEC VH-10)
//
// Polls each declared k8s back-end, compares against last-known-good, and
// reports what changed. Mirrors DDNSCoordinator's shape (pure logic type,
// app model owns the timer, one pollOnce() per cycle) with one critical
// addition motivated by the 2026-12-06 incident:
//
//   A lookup failure KEEPS last-known-good and reports .stale — it never
//   tears down a working route. The kiac control-plane IP moves across
//   restarts and the API server can be briefly unreachable mid-deploy; a
//   watcher that dropped upstreams on a failed poll would 502 every request
//   through the route during exactly those windows. Degrade, don't delete.
//
// Thread-safety: the watcher is an actor-adjacent struct guarded by a lock
// (Sendable via @unchecked on the storage class), because the app model may
// poll from a timer task while the UI reads last-known-good for display.

/// Resolves a declared back-end to a dial address. Protocol so the watcher is
/// testable without a cluster. Production conformance: K8sLiveResolver (builds
/// a KubeClient per kubeconfig at resolve time).
public protocol K8sResolving: Sendable {
    func resolve(_ backend: K8sBackend, portHint: Int) async throws -> String
}

extension K8sRouteResolver: K8sResolving {
    /// Test/diagnostic conformance: resolves via the injected client, using
    /// the declaration's namespace/name. The kubeconfig fields are ignored
    /// (the injected client IS the connection).
    public func resolve(_ backend: K8sBackend, portHint: Int) async throws -> String {
        try await resolve(namespace: backend.namespace, name: backend.name, portHint: portHint)
    }
}

/// Production resolver: builds (and caches) a KubeClient per
/// (kubeconfigPath, context), reading the kubeconfig AT RESOLVE TIME only —
/// client key material never outlives the resolve and is never stored (same
/// discipline as the Keychain refs). Cache entries are rebuilt when the
/// kubeconfig file's mtime changes, so `kubectl config` edits take effect
/// without restarting the app.
public struct K8sLiveResolver: K8sResolving {
    private let cache: K8sClientCache

    public init() {
        self.cache = K8sClientCache()
    }

    public func resolve(_ backend: K8sBackend, portHint: Int) async throws -> String {
        let context = backend.context
        let client = try await cache.client(kubeconfigPath: backend.kubeconfigPath, context: context)
        guard client.trustAnchorPresent else {
            throw KubeClientError.noTrustAnchor
        }
        let resolver = K8sRouteResolver(client: client)
        return try await resolver.resolve(namespace: backend.namespace,
                                          name: backend.name,
                                          portHint: portHint)
    }
}

/// Thread-safe cache of KubeClients keyed by (expanded path, context),
/// invalidated on kubeconfig mtime change.
final class K8sClientCache: @unchecked Sendable {
    private struct Entry {
        let client: KubeClient
        let mtime: Date
    }
    private let lock = NSLock()
    private var entries: [String: Entry] = [:]

    func client(kubeconfigPath: String, context: String?) throws -> KubeClient {
        let expanded = KubeConfig.expandTilde(kubeconfigPath)
        let url = URL(fileURLWithPath: expanded)
        let attrs = try FileManager.default.attributesOfItem(atPath: expanded)
        let mtime = (attrs[.modificationDate] as? Date) ?? .distantPast
        let key = "\(expanded)|\(context ?? "")"
        lock.lock()
        let existing = entries[key]
        lock.unlock()
        if let existing, existing.mtime == mtime {
            return existing.client
        }
        let config = try KubeConfig.load(from: url)
        let target: KubeTarget
        if let context {
            target = try config.target(context: context)
        } else if let current = config.currentContext {
            target = try config.target(context: current)
        } else {
            throw KubeConfigError.contextNotFound("(none — set current-context or pass one)")
        }
        let client = KubeClient(target: target)
        lock.lock()
        entries[key] = Entry(client: client, mtime: mtime)
        lock.unlock()
        return client
    }
}

/// One poll cycle's result, so the caller (app model) can log it and decide
/// whether to re-render.
public enum K8sWatchOutcome: Sendable, Equatable {
    /// Resolved to `address`; `changed` means it differs from last-known-good
    /// (or this is the first successful resolution) → re-render needed.
    case resolved(String, changed: Bool)
    /// Resolved to the same address as last-known-good → no re-render.
    case unchanged(String)
    /// Resolution failed but last-known-good exists: keep serving it.
    /// `why` is the failure reason for the activity log / Doctor.
    case stale(address: String, why: String)
    /// Resolution failed and there is no last-known-good to degrade to.
    case error(String)
}

/// Storage for the watcher's last-known-good map. A tiny class so the struct
/// can be Sendable while mutations are lock-guarded.
final class K8sWatcherStorage: @unchecked Sendable {
    private let lock = NSLock()
    private var good: [String: String] = [:]

    /// Key = "namespace/name" (the declaration identity; kubeconfig path and
    /// context are part of how we resolve, not what we remember).
    func get(_ key: String) -> String? {
        lock.lock(); defer { lock.unlock() }
        return good[key]
    }

    func set(_ key: String, _ address: String) {
        lock.lock(); defer { lock.unlock() }
        good[key] = address
    }

    func remove(_ key: String) {
        lock.lock(); defer { lock.unlock() }
        good[key] = nil
    }
}

/// Polls declared k8s back-ends and tracks last-known-good addresses.
public struct K8sRouteWatcher: Sendable {
    public let resolver: any K8sResolving
    private let storage = K8sWatcherStorage()

    public init(resolver: any K8sResolving) {
        self.resolver = resolver
    }

    /// One poll cycle for a single declared back-end.
    public func pollOnce(_ backend: K8sBackend, portHint: Int) async -> K8sWatchOutcome {
        let key = "\(backend.namespace)/\(backend.name)"
        do {
            let address = try await resolver.resolve(backend, portHint: portHint)
            let previous = storage.get(key)
            storage.set(key, address)
            if previous == address {
                return .unchanged(address)
            }
            return .resolved(address, changed: true)
        } catch {
            let why = error.localizedDescription
            if let good = storage.get(key) {
                // Degrade, don't delete: keep the working route serving.
                return .stale(address: good, why: why)
            }
            return .error(why)
        }
    }

    /// Poll every declared back-end. Returns (backend, outcome) pairs in the
    /// order given, so the caller can re-render only the routes that changed.
    public func pollAll(_ backends: [(backend: K8sBackend, portHint: Int)]) async
        -> [(backend: K8sBackend, outcome: K8sWatchOutcome)] {
        var results: [(backend: K8sBackend, outcome: K8sWatchOutcome)] = []
        for entry in backends {
            let outcome = await pollOnce(entry.backend, portHint: entry.portHint)
            results.append((entry.backend, outcome))
        }
        return results
    }

    /// The last-known-good address for a back-end (nil if never resolved).
    public func lastKnownGood(_ backend: K8sBackend) -> String? {
        storage.get("\(backend.namespace)/\(backend.name)")
    }

    /// Forget a back-end (e.g. the user removed the route).
    public func forget(_ backend: K8sBackend) {
        storage.remove("\(backend.namespace)/\(backend.name)")
    }
}