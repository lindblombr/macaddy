import Testing
import Foundation
@testable import MacGatewayCore

@Suite("M7: access-log metrics aggregation")
struct AccessLogMetricsTests {
    let parser = AccessLogMetrics()

    /// A model with one listener :8443, vhost lab4t.xyz, routes /llm/* and /api/*.
    var config: GatewayConfig {
        GatewayConfig(listeners: [
            Listener(port: 8443, vhosts: [
                VHost(hosts: ["lab4t.xyz"], routes: [
                    Route(pathPrefix: "/llm/*", upstreams: [Upstream(dial: "bigmac.local:8000")]),
                    Route(pathPrefix: "/api/*", upstreams: [Upstream(dial: "127.0.0.1:9000")]),
                ]),
            ]),
        ])
    }

    func record(status: Int, host: String = "lab4t.xyz", uri: String = "/llm/v1/models",
                ts: Double = 1_800_000_000) -> AccessLogMetrics.Record {
        AccessLogMetrics.Record(timestamp: Date(timeIntervalSince1970: ts), status: status,
                                durationSeconds: 0.05, host: host, uri: uri,
                                method: "GET", remoteIP: "1.2.3.4")
    }

    @Test("parses a probe-verified access log record")
    func parseRecord() throws {
        let line = #"{"ts":1800000000.5,"status":200,"duration":0.012,"request":{"remote_ip":"9.9.9.9","method":"GET","host":"lab4t.xyz:8443","uri":"/llm/v1/models"}}"#
        let r = try #require(parser.parseLine(line))
        #expect(r.status == 200)
        #expect(r.host == "lab4t.xyz:8443")
        #expect(r.uri == "/llm/v1/models")
        #expect(r.statusClass == "2xx")
    }

    @Test("malformed lines are skipped")
    func malformed() {
        #expect(parser.parseLine("not json") == nil)
        #expect(parser.parseLine(#"{"ts":1}"#) == nil)
    }

    @Test("host normalization strips ports, keeps IPv6 literals")
    func normalizeHost() {
        #expect(AccessLogMetrics.normalizeHost("lab4t.xyz") == "lab4t.xyz")
        #expect(AccessLogMetrics.normalizeHost("lab4t.xyz:8443") == "lab4t.xyz")
        #expect(AccessLogMetrics.normalizeHost("[2001:db8::1]:443") == "2001:db8::1")
        #expect(AccessLogMetrics.normalizeHost("localhost") == "localhost")
    }

    @Test("route matching follows configured precedence and host matchers")
    func routeMatching() {
        let cfg = config
        #expect(AccessLogMetrics.matchRoute(host: "lab4t.xyz", uri: "/llm/v1/models", config: cfg)
                == "lab4t.xyz/llm/*")
        #expect(AccessLogMetrics.matchRoute(host: "lab4t.xyz", uri: "/api/things", config: cfg)
                == "lab4t.xyz/api/*")
        #expect(AccessLogMetrics.matchRoute(host: "lab4t.xyz", uri: "/llm/v1/models?q=1", config: cfg)
                == "lab4t.xyz/llm/*")
        #expect(AccessLogMetrics.matchRoute(host: "other.com", uri: "/llm/x", config: cfg)
                == "(unmatched)")
    }

    @Test("route matching honors explicit order and excludes disabled routes")
    func routeMatchingPrecedence() {
        var broad = Route(pathPrefix: "/*", upstreams: [Upstream(dial: "127.0.0.1:8000")])
        let specific = Route(pathPrefix: "/v1/*", upstreams: [Upstream(dial: "127.0.0.1:8001")])
        let disabled = Route(pathPrefix: "/disabled/*", upstreams: [Upstream(dial: "127.0.0.1:8002")])
        broad.enabled = true
        var disabledRoute = disabled
        disabledRoute.enabled = false
        let cfg = GatewayConfig(listeners: [Listener(port: 8443, vhosts: [VHost(hosts: ["lab4t.xyz"], routes: [broad, specific, disabledRoute])])])
        #expect(AccessLogMetrics.matchRoute(host: "lab4t.xyz", uri: "/v1/models", config: cfg) == "lab4t.xyz/*")
        #expect(AccessLogMetrics.matchRoute(host: "lab4t.xyz", uri: "/disabled/x", config: cfg) == "lab4t.xyz/*")
    }

    @Test("wildcard host matcher")
    func wildcardHost() {
        #expect(AccessLogMetrics.hostMatcher("*.lab4t.xyz", matches: "gw.lab4t.xyz"))
        #expect(AccessLogMetrics.hostMatcher("*.lab4t.xyz", matches: "lab4t.xyz"))
        #expect(!AccessLogMetrics.hostMatcher("*.lab4t.xyz", matches: "evil.lab4t.xyz.com"))
        #expect(AccessLogMetrics.hostMatcher("lab4t.xyz", matches: "lab4t.xyz"))
    }

    @Test("aggregation buckets by host+route with status classes")
    func aggregate() async throws {
        let records = [
            record(status: 200, uri: "/llm/v1/models"),
            record(status: 200, uri: "/llm/v1/models", ts: 1_800_000_060),
            record(status: 404, uri: "/llm/nope"),
            record(status: 502, uri: "/api/x"),
            record(status: 200, host: "other.com", uri: "/llm/x"),
        ]
        let buckets = parser.aggregate(records, config: config)
        // lab4t.xyz/llm/* has 3 (2x 200 + 1x 404); /api/* has 1; other.com unmatched 1.
        let llm = try #require(buckets.first { $0.host == "lab4t.xyz" && $0.route == "lab4t.xyz/llm/*" })
        #expect(llm.total == 3)
        #expect(llm.byClass["2xx"] == 2)
        #expect(llm.byClass["4xx"] == 1)
        let api = try #require(buckets.first { $0.route == "lab4t.xyz/api/*" })
        #expect(api.byClass["5xx"] == 1)
        let unmatched = try #require(buckets.first { $0.route == "(unmatched)" })
        #expect(unmatched.host == "other.com")
    }

    @Test("global status counts")
    func globalCounts() {
        let records = [record(status: 200), record(status: 200), record(status: 404), record(status: 500)]
        let counts = parser.globalStatusCounts(records)
        #expect(counts["2xx"] == 2)
        #expect(counts["4xx"] == 1)
        #expect(counts["5xx"] == 1)
    }

    // MARK: - bucketedTimeline (metrics time-range selector)

    let now = Date(timeIntervalSince1970: 1_800_000_000)

    func rec(status: Int, ago: TimeInterval) -> AccessLogMetrics.Record {
        AccessLogMetrics.Record(timestamp: now - ago, status: status,
                                durationSeconds: 0.01, host: "lab4t.xyz",
                                uri: "/llm/x", method: "GET", remoteIP: "1.2.3.4")
    }

    @Test("buckets align to interval boundaries and zero-fill gaps")
    func bucketAlignment() {
        // 15-minute window, 5-minute buckets → expect 3 points.
        let points = parser.bucketedTimeline([], bucketSeconds: 300,
                                            windowSeconds: 900, now: now)
        #expect(points.count == 3)
        // Each point has empty counts (zero-filled).
        for p in points { #expect(p.counts.isEmpty) }
        // Buckets are 300s apart.
        for i in 1..<points.count {
            #expect(points[i].bucket.timeIntervalSince(points[i-1].bucket) == 300)
        }
    }

    @Test("records land in the right bucket and count by status class")
    func bucketCounts() {
        let records = [
            rec(status: 200, ago: 60),    // recent
            rec(status: 200, ago: 100),   // same 5-min bucket as above
            rec(status: 404, ago: 400),   // older bucket
        ]
        let points = parser.bucketedTimeline(records, bucketSeconds: 300,
                                            windowSeconds: 900, now: now)
        let withTraffic = points.filter { !$0.counts.isEmpty }
        #expect(withTraffic.count == 2)
        // The recent bucket holds two 2xx; the older one a single 4xx.
        let recent = withTraffic.max { $0.bucket < $1.bucket }!
        #expect(recent.counts["2xx"] == 2)
        let older = withTraffic.min { $0.bucket < $1.bucket }!
        #expect(older.counts["4xx"] == 1)
    }

    @Test("records outside the window are ignored")
    func windowFilter() {
        let records = [rec(status: 200, ago: 5000)]  // way outside 900s window
        let points = parser.bucketedTimeline(records, bucketSeconds: 300,
                                            windowSeconds: 900, now: now)
        for p in points { #expect(p.counts.isEmpty) }
    }

    @Test("bucket count matches ceil(window/bucket)")
    func bucketCountMath() {
        // 1 day window, 2-hour buckets → 12 points.
        let points = parser.bucketedTimeline([], bucketSeconds: 7200,
                                            windowSeconds: 86400, now: now)
        #expect(points.count == 12)
    }
}

@Suite("M7: engine emits access logging")
struct AccessLogRenderTests {
    let engine = ConfigEngine(binaryURL: URL(fileURLWithPath: "/usr/bin/true"))

    @Test("render with accessLogURL adds per-server logger + app logging block")
    func renderWithAccessLog() async throws {
        var cfg = GatewayConfig.starterModel
        let logURL = URL(fileURLWithPath: "/tmp/mg-test-access.log")
        let data = try engine.render(cfg, adminPort: 19090, accessLogURL: logURL)
        let json = try JSONSerialization.jsonObject(with: data) as? [String: Any]

        // App-level logging block.
        let logging = try #require(json?["logging"] as? [String: Any])
        let logs = try #require(logging["logs"] as? [String: Any])
        let access = try #require(logs["access"] as? [String: Any])
        let writer = try #require(access["writer"] as? [String: Any])
        #expect(writer["filename"] as? String == "/tmp/mg-test-access.log")
        #expect((access["include"] as? [String])?.contains("http.log.access.access") == true)
        let def = try #require(logs["default"] as? [String: Any])
        #expect((def["exclude"] as? [String])?.contains("http.log.access.access") == true)

        // Every server references the logger.
        let servers = ((json?["apps"] as? [String: Any])?["http"] as? [String: Any])?["servers"] as? [String: Any]
        for (_, srv) in servers ?? [:] {
            let s = try #require(srv as? [String: Any])
            let l = try #require(s["logs"] as? [String: Any])
            #expect(l["default_logger_name"] as? String == "access")
        }
    }

    @Test("render without accessLogURL keeps the old shape (back-compat)")
    func renderWithoutAccessLog() async throws {
        let cfg = GatewayConfig.starterModel
        let data = try engine.render(cfg, adminPort: 19090)
        let json = try JSONSerialization.jsonObject(with: data) as? [String: Any]
        let logging = json?["logging"] as? [String: Any]
        let logs = logging?["logs"] as? [String: Any]
        #expect(logs?["access"] == nil)
    }
}

@Suite("M7: access-log render validates against real Caddy binary")
struct AccessLogValidateIT {
    static var binaryURL: URL? {
        let p = "/Users/blindblom/work/mac-gateway/dist/caddy-v2.11.9-darwin-arm64"
        return FileManager.default.isExecutableFile(atPath: p) ? URL(fileURLWithPath: p) : nil
    }

    @Test("access-log-enabled render validates")
    func validates() async throws {
        guard let binary = Self.binaryURL else { Issue.record("SKIP"); return }
        let engine = ConfigEngine(binaryURL: binary)
        var cfg = GatewayConfig.starterModel
        let logURL = URL(fileURLWithPath: "/tmp/mg-it-access.log")
        let data = try engine.render(cfg, adminPort: 19090, accessLogURL: logURL)
        let outcome = try await engine.validate(data)
        #expect(outcome.valid, "access-log render must validate: \(outcome.errors)")
    }
}