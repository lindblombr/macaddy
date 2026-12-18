import Testing
import Foundation
@testable import MacGatewayCore

@Suite("ConfigEngine render")
struct ConfigEngineRenderTests {
    let engine = ConfigEngine(binaryURL: URL(fileURLWithPath: "/usr/bin/true"))

    @Test("starter model renders with expected structure")
    func starterRender() throws {
        let config = GatewayConfig.starterModel
        let data = try engine.render(config, adminPort: 19090)
        let obj = try JSONSerialization.jsonObject(with: data) as! [String: Any]

        let admin = obj["admin"] as! [String: Any]
        #expect(admin["listen"] as? String == "127.0.0.1:19090")

        let apps = obj["apps"] as! [String: Any]
        let http = apps["http"] as! [String: Any]
        let servers = http["servers"] as! [String: Any]
        let srv = servers["srv0"] as! [String: Any]
        #expect(srv["listen"] as? [String] == [":8080"])

        let routes = srv["routes"] as! [[String: Any]]
        // Issue #22: vhost route + a trailing default-404 catch-all.
        #expect(routes.count == 2)
        // Issue #6: host and path live in ONE matcher set (Caddy ORs separate
        // objects; ANDs keys within one). Two objects would mean host OR path.
        let match = routes[0]["match"] as! [[String: Any]]
        #expect(match.count == 1)
        #expect(match[0]["host"] as? [String] == ["localhost"])
        #expect(match[0]["path"] as? [String] == ["/*"])
        let handle = routes[0]["handle"] as! [[String: Any]]
        #expect(handle[0]["handler"] as? String == "reverse_proxy")
        let ups = handle[0]["upstreams"] as! [[String: Any]]
        #expect(ups[0]["dial"] as? String == "127.0.0.1:8000")
    }

    @Test("multi-vhost listener: each vhost route carries its own host in ONE matcher set (issue #6)")
    func multiVhostMatcherSets() throws {
        // The registry.lab4t.xyz 404: two vhosts on one listener. The old
        // renderer emitted match:[{host},{path}] — two matcher SETS, which
        // Caddy ORs — so the first vhost's route (path /*) matched every host
        // and the second vhost was unreachable. Each route must now carry a
        // single set containing BOTH host and path (AND semantics).
        let routeA = Route(pathPrefix: "/*", upstreams: [Upstream(dial: "127.0.0.1:9001")])
        let routeB = Route(pathPrefix: "/*", upstreams: [Upstream(dial: "127.0.0.1:9002")])
        let config = GatewayConfig(listeners: [
            Listener(port: 8443, vhosts: [
                VHost(hosts: ["lab4t.xyz"], routes: [routeA]),
                VHost(hosts: ["registry.lab4t.xyz"], routes: [routeB]),
            ])
        ])
        let data = try engine.render(config, adminPort: 19090)
        let obj = try JSONSerialization.jsonObject(with: data) as! [String: Any]
        let srv = (((obj["apps"] as! [String: Any])["http"] as! [String: Any])["servers"] as! [String: Any])["srv0"] as! [String: Any]
        let routes = srv["routes"] as! [[String: Any]]

        // Collect the (host, dial) pairs from the vhost proxy routes.
        var hostToDial: [String: String] = [:]
        for r in routes {
            let match = r["match"] as? [[String: Any]] ?? []
            let handle = r["handle"] as? [[String: Any]] ?? []
            guard handle.first?["handler"] as? String == "reverse_proxy" else { continue }
            #expect(match.count == 1, "each vhost route must be ONE matcher set, got \(match.count)")
            guard let host = match[0]["host"] as? [String],
                  let ups = handle[0]["upstreams"] as? [[String: Any]] else { continue }
            hostToDial[host[0]] = ups[0]["dial"] as? String
        }
        #expect(hostToDial["lab4t.xyz"] == "127.0.0.1:9001")
        #expect(hostToDial["registry.lab4t.xyz"] == "127.0.0.1:9002")
    }

    @Test("render is deterministic (stable snapshots)")
    func deterministic() throws {
        let config = GatewayConfig.starterModel
        let a = try engine.render(config, adminPort: 19090)
        let b = try engine.render(config, adminPort: 19090)
        #expect(a == b)
    }

    @Test("invalid listener port throws")
    func badPort() {
        let config = GatewayConfig(listeners: [Listener(port: 0)])
        #expect(throws: ConfigError.self) {
            try engine.render(config, adminPort: 19090)
        }
    }

    @Test("route with no upstreams throws")
    func emptyUpstreams() {
        let config = GatewayConfig(listeners: [
            Listener(port: 8080, vhosts: [VHost(hosts: ["x"], routes: [Route(pathPrefix: "/*", upstreams: [])])])
        ])
        #expect(throws: ConfigError.self) {
            try engine.render(config, adminPort: 19090)
        }
    }

    @Test("listener with no routes throws")
    func noRoutes() {
        let config = GatewayConfig(listeners: [Listener(port: 8080, vhosts: [])])
        #expect(throws: ConfigError.self) {
            try engine.render(config, adminPort: 19090)
        }
    }
}

@Suite("ConfigEngine validation against real binary")
struct ConfigEngineValidateTests {
    /// Uses the locally built pinned artifact; skipped when absent (CI
    /// without the runtime build).
    static var binaryURL: URL? {
        let candidates = [
            "/Users/blindblom/work/mac-gateway/dist/caddy-v2.11.9-darwin-arm64",
        ]
        for c in candidates where FileManager.default.isExecutableFile(atPath: c) {
            return URL(fileURLWithPath: c)
        }
        return nil
    }

    @Test("valid config passes dry-run validation")
    func validPasses() async throws {
        guard let binary = Self.binaryURL else {
            Issue.record("SKIP: no local caddy artifact")
            return
        }
        let engine = ConfigEngine(binaryURL: binary)
        let data = try engine.render(.starterModel, adminPort: 19091)
        let outcome = try await engine.validate(data)
        #expect(outcome.valid)
        #expect(outcome.errors.isEmpty)
    }

    @Test("invalid config fails dry-run with parsed errors")
    func invalidFails() async throws {
        guard let binary = Self.binaryURL else {
            Issue.record("SKIP: no local caddy artifact")
            return
        }
        let engine = ConfigEngine(binaryURL: binary)
        // Port 99999 is out of range — verified in probe to produce a
        // structured JSON error on stderr.
        let bad: [String: Any] = [
            "admin": ["listen": "127.0.0.1:19092"],
            "apps": ["http": ["servers": ["x": ["listen": [":99999"], "routes": []]]]]
        ]
        let data = try JSONSerialization.data(withJSONObject: bad)
        let outcome = try await engine.validate(data)
        #expect(!outcome.valid)
        #expect(!outcome.errors.isEmpty)
        #expect(outcome.errors.joined(separator: " ").contains("99999"))
    }

    @Test("unknown handler fails dry-run")
    func unknownHandler() async throws {
        guard let binary = Self.binaryURL else {
            Issue.record("SKIP: no local caddy artifact")
            return
        }
        let engine = ConfigEngine(binaryURL: binary)
        let bad: [String: Any] = [
            "admin": ["listen": "127.0.0.1:19093"],
            "apps": ["http": ["servers": ["y": ["listen": [":18081"],
                     "routes": [["handle": [["handler": "nonexistent_handler"]]]]]]]]
        ]
        let data = try JSONSerialization.data(withJSONObject: bad)
        let outcome = try await engine.validate(data)
        #expect(!outcome.valid)
        #expect(outcome.errors.joined(separator: " ").contains("nonexistent_handler"))
    }
}

@Suite("LogLine parsing")
struct LogLineTests {
    @Test("caddy json line parses")
    func jsonLine() {
        let line = #"{"level":"info","ts":1796489496.4,"msg":"using config from file","file":"/x.json"}"#
        let parsed = LogLine.parse(line)
        #expect(parsed.level == "info")
        // Issue #4: context fields are captured at all levels now.
        #expect(parsed.message == "using config from file — file=/x.json")
        #expect(!parsed.raw)
        #expect(parsed.timestamp != nil)
    }

    @Test("non-json line becomes raw record")
    func rawLine() {
        let parsed = LogLine.parse("panic: something went wrong")
        #expect(parsed.raw)
        #expect(parsed.message == "panic: something went wrong")
    }

    @Test("warn/error lines capture extra context fields")
    func warnErrorContext() {
        // A Coraza WAF block: the useful detail (uri/client_ip) rides in extra
        // top-level fields and must surface in the message so the block is
        // actionable in the log viewer.
        let line = #"{"level":"error","ts":1796489496.4,"logger":"http.handlers.waf","msg":"WAF rule violation detected","hostname":"lab4t.xyz","uri":"/v1/models?id=1'UNION","client_ip":"1.2.3.4","unique_id":"abc123"}"#
        let parsed = LogLine.parse(line)
        #expect(parsed.level == "error")
        #expect(parsed.message.contains("WAF rule violation detected"))
        #expect(parsed.message.contains("uri=/v1/models?id=1'UNION"))
        #expect(parsed.message.contains("client_ip=1.2.3.4"))
    }

    @Test("info lines capture context fields too (issue #4)")
    func infoCapturesContext() {
        // The old contract kept info lines bare; that stripped reverse_proxy's
        // diagnostic fields (dial/upstream/duration) from runtime.log. Info
        // lines now capture top-level scalars like every other level.
        let line = #"{"level":"info","ts":1796489496.4,"msg":"using config from file","file":"/x.json"}"#
        let parsed = LogLine.parse(line)
        #expect(parsed.message == "using config from file — file=/x.json")
    }

    @Test("debug reverse_proxy roundtrip captures upstream diagnostics")
    func roundtripDiagnostics() {
        // The exact shape Caddy emits for "upstream roundtrip" (verified
        // against the pinned 2.11.9 binary): upstream, duration, and a nested
        // request dict whose string scalars must flatten as request.*.
        let line = #"{"level":"debug","ts":1796705996.6,"logger":"http.handlers.reverse_proxy","msg":"upstream roundtrip","upstream":"127.0.0.1:8675","duration":0.0033,"request":{"remote_ip":"127.0.0.1","proto":"HTTP/1.1","method":"GET","host":"registry.lab4t.xyz","uri":"/","headers":{"X-Forwarded-For":["127.0.0.1"]}}}"#
        let parsed = LogLine.parse(line)
        #expect(parsed.message.contains("upstream=127.0.0.1:8675"))
        #expect(parsed.message.contains("duration=0.0033"))
        #expect(parsed.message.contains("request.host=registry.lab4t.xyz"))
        #expect(parsed.message.contains("request.uri=/"))
        #expect(parsed.message.contains("request.method=GET"))
        // Nested arrays (headers) are skipped — lines stay bounded.
        #expect(!parsed.message.contains("X-Forwarded-For"))
    }

    @Test("debug selected upstream captures the dial")
    func selectedUpstreamDial() {
        let line = #"{"level":"debug","ts":1796705996.6,"logger":"http.handlers.reverse_proxy","msg":"selected upstream","dial":"127.0.0.1:8675","total_upstreams":1}"#
        let parsed = LogLine.parse(line)
        #expect(parsed.message.contains("dial=127.0.0.1:8675"))
        #expect(parsed.message.contains("total_upstreams=1"))
    }

    @Test("deeply nested dicts do not balloon the line")
    func nestedStructuresStayBounded() {
        // The "adjusted config" debug line carries the whole server tree;
        // one-level flattening must not recurse into nested dicts/arrays.
        let line = #"{"level":"debug","msg":"adjusted config","http":{"servers":{"srv0":{"listen":[":8443"],"routes":[{"handle":[{"handler":"reverse_proxy"}]}]}}}}"#
        let parsed = LogLine.parse(line)
        #expect(parsed.message.hasPrefix("adjusted config"))
        // Only first-level string/number scalars of "http" would appear;
        // "servers" is a dict -> skipped, so nothing from the tree leaks in.
        #expect(!parsed.message.contains("srv0"))
        #expect(!parsed.message.contains("8443"))
    }
}

@Suite("GatewayStore round-trip")
struct GatewayStoreTests {
    func tempPaths() -> GatewayPaths {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("mg-test-\(UUID().uuidString)")
        return GatewayPaths(root: dir)
    }

    @Test("model save/load round-trip preserves equality")
    func roundTrip() throws {
        let paths = tempPaths()
        let store = GatewayStore(paths: paths)
        let original = GatewayConfig(listeners: [
            Listener(port: 8443, vhosts: [VHost(hosts: ["a.test", "*.b.test"], routes: [
                Route(pathPrefix: "/api/*", upstreams: [Upstream(dial: "10.0.0.5:9000")])
            ])])
        ])
        try store.saveModel(original)
        let loaded = try store.loadModel()
        #expect(loaded == original)
    }

    @Test("seedStarterModelIfNeeded seeds once")
    func seedOnce() throws {
        let paths = tempPaths()
        let store = GatewayStore(paths: paths)
        let first = try store.seedStarterModelIfNeeded()
        // UUIDs are fresh per call; compare structure, not identity.
        #expect(first.listeners.count == 1)
        #expect(first.listeners[0].port == 8080)
        #expect(first.listeners[0].vhosts[0].routes[0].upstreams[0].dial == "127.0.0.1:8000")
        // Mutate on disk; seeding must not overwrite.
        var mutated = first
        mutated.listeners[0].port = 1234
        try store.saveModel(mutated)
        let second = try store.seedStarterModelIfNeeded()
        #expect(second.listeners[0].port == 1234)
    }

    @Test("history snapshot + listing")
    func history() throws {
        let paths = tempPaths()
        let store = GatewayStore(paths: paths)
        try store.snapshotConfig(Data("{}".utf8), summary: "first")
        try store.snapshotConfig(Data("{\"a\":1}".utf8), summary: "second")
        let entries = try store.historyEntries()
        #expect(entries.count == 2)
        #expect(Set(entries.map { $0.meta.summary }) == ["first", "second"])
    }

    @Test("settings defaults and persistence")
    func settings() throws {
        let paths = tempPaths()
        let store = GatewayStore(paths: paths)
        #expect(try store.loadSettingsOrDefault() == .default)
        var s = GatewayStore.Settings.default
        s.autoUpdateRuntime = true
        try store.saveSettings(s)
        #expect(try store.loadSettings() == s)
    }

    @Test("settings logLevel persists and defaults to INFO")
    func settingsLogLevel() throws {
        let paths = tempPaths()
        let store = GatewayStore(paths: paths)
        #expect(try store.loadSettingsOrDefault().logLevel == "INFO")
        var s = GatewayStore.Settings.default
        s.logLevel = "DEBUG"
        try store.saveSettings(s)
        let loaded = try store.loadSettings()
        #expect(loaded.logLevel == "DEBUG")
        #expect(loaded.isDebug)
    }

    @Test("settings decode back-compat: missing logLevel key defaults to INFO")
    func settingsBackCompat() throws {
        // A settings.json written before the logLevel field existed must still
        // decode (defaults to INFO), not throw.
        let legacy = #"{"autoStart":true,"autoUpdateRuntime":false}"#
        let decoded = try JSONDecoder().decode(
            GatewayStore.Settings.self, from: Data(legacy.utf8))
        #expect(decoded.logLevel == "INFO")
        #expect(!decoded.isDebug)
        #expect(decoded.autoStart)
    }

    @Test("settings: launchAtLogin persists and defaults to off (issue #13)")
    func settingsLaunchAtLogin() throws {
        let paths = tempPaths()
        let store = GatewayStore(paths: paths)
        // Opt-in: a fresh install must NOT register a login item on its own.
        #expect(try store.loadSettingsOrDefault().launchAtLogin == false)
        var s = GatewayStore.Settings.default
        s.launchAtLogin = true
        try store.saveSettings(s)
        #expect(try store.loadSettings().launchAtLogin == true)
    }

    @Test("settings decode back-compat: missing launchAtLogin key defaults to off")
    func settingsLaunchAtLoginBackCompat() throws {
        // settings.json written before issue #13 must still decode with the
        // login item OFF (opt-in), not throw and not silently enable.
        let legacy = #"{"autoStart":true,"autoUpdateRuntime":false,"logLevel":"INFO"}"#
        let decoded = try JSONDecoder().decode(
            GatewayStore.Settings.self, from: Data(legacy.utf8))
        #expect(decoded.launchAtLogin == false)
        #expect(decoded.autoStart)
    }
}

@Suite("LineBuffer: burst draining")
struct LineBufferTests {
    @Test("a burst containing multiple lines drains all of them")
    func burstDrains() {
        // Regression (2026-12-06): the old buffer extracted only ONE line per
        // call, stranding the rest of a burst until a later callback. Startup
        // bursts delivered many lines at once, so events arrived delayed/
        // out-of-order and the log stream intermittently broke into JSON blobs.
        let buf = LineBuffer()
        let burst = "line one\nline two\nline three\n".data(using: .utf8)!
        let lines = buf.append(burst)
        #expect(lines == ["line one", "line two", "line three"])
    }

    @Test("partial line is held until its newline arrives")
    func partialHeld() {
        let buf = LineBuffer()
        #expect(buf.append("half".data(using: .utf8)!) == [])
        let lines = buf.append(" and half\n".data(using: .utf8)!)
        #expect(lines == ["half and half"])
    }

    @Test("flush emits the partial tail; complete lines were already drained by append")
    func flushSplits() {
        let buf = LineBuffer()
        // append drains the complete lines (a, b) immediately; only the
        // unterminated tail (c) remains for flush.
        let drained = buf.append("a\nb\nc".data(using: .utf8)!)
        #expect(drained == ["a", "b"])
        let flushed = buf.flush()
        #expect(flushed == ["c"])
        #expect(buf.flush() == [])  // empty after flush
    }
}