import Foundation

/// M7: access-log metrics aggregation.
///
/// Caddy's native /metrics has no per-vhost/route labels (probe-verified
/// 2026-12-05), so per-vhost/route visibility comes from the per-server JSON
/// access logs (probe-verified record shape: ts, status, duration,
/// request.{host,uri,method}, remote_ip). This type parses those records and
/// buckets them by vhost (host) and route (host + matched path prefix from
/// the gateway model) into status-class counts for the metrics charts.
public struct AccessLogMetrics: Sendable {

    /// One parsed access-log record.
    public struct Record: Sendable, Equatable {
        public let timestamp: Date
        public let status: Int
        public let durationSeconds: Double
        public let host: String
        public let uri: String
        public let method: String
        public let remoteIP: String

        public init(timestamp: Date, status: Int, durationSeconds: Double,
                    host: String, uri: String, method: String, remoteIP: String) {
            self.timestamp = timestamp
            self.status = status
            self.durationSeconds = durationSeconds
            self.host = host
            self.uri = uri
            self.method = method
            self.remoteIP = remoteIP
        }

        /// Status class bucket: "2xx", "3xx", "4xx", "5xx".
        public var statusClass: String {
            let hundred = status / 100
            return "\(hundred)xx"
        }
    }

    /// Per-(vhost, route) counters.
    public struct Bucket: Sendable, Equatable, Identifiable {
        public var id: String { "\(host)|\(route)" }
        public let host: String
        public let route: String
        public let total: Int
        public let byClass: [String: Int]
        /// Average response duration in seconds.
        public let avgDuration: Double
        /// Most recent request timestamp in this bucket.
        public let lastSeen: Date?

        public init(host: String, route: String, total: Int,
                    byClass: [String: Int], avgDuration: Double, lastSeen: Date?) {
            self.host = host
            self.route = route
            self.total = total
            self.byClass = byClass
            self.avgDuration = avgDuration
            self.lastSeen = lastSeen
        }
    }

    public init() {}

    // MARK: - Parsing

    /// Parse one JSON access-log line into a Record, or nil if malformed.
    public func parseLine(_ line: String) -> Record? {
        guard let data = line.data(using: .utf8),
              let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else {
            return nil
        }
        guard let ts = obj["ts"] as? Double,
              let status = obj["status"] as? Int,
              let duration = obj["duration"] as? Double,
              let request = obj["request"] as? [String: Any],
              let host = request["host"] as? String,
              let uri = request["uri"] as? String else {
            return nil
        }
        let method = (request["method"] as? String) ?? "?"
        let remoteIP = (request["remote_ip"] as? String)
            ?? (request["client_ip"] as? String) ?? "?"
        return Record(timestamp: Date(timeIntervalSince1970: ts), status: status,
                      durationSeconds: duration, host: host, uri: uri,
                      method: method, remoteIP: remoteIP)
    }

    /// Parse many lines (tail of the access log).
    public func parse(lines: [String]) -> [Record] {
        lines.compactMap(parseLine)
    }

    // MARK: - Aggregation

    /// Strip the port from a Host header value ("lab4t.xyz:8443" → "lab4t.xyz").
    static func normalizeHost(_ host: String) -> String {
        // Host may be "name" or "name:port". IPv6 literals are bracketed.
        if host.hasPrefix("[") {
            if let close = host.firstIndex(of: "]") {
                return String(host[host.index(after: host.startIndex)..<close])
            }
            return host
        }
        if let colon = host.lastIndex(of: ":") {
            // Only strip if the suffix is purely numeric (a port).
            let suffix = host[host.index(after: colon)...]
            if !suffix.isEmpty, suffix.allSatisfy(\.isNumber) {
                return String(host[host.startIndex..<colon])
            }
        }
        return host
    }

    /// Match a request URI against the model's routes to attribute it.
    /// Returns the matched route's display label, or "(unmatched)".
    /// Matching is longest-prefix-wins on pathPrefix, host-aware.
    static func matchRoute(host: String, uri: String,
                           config: GatewayConfig) -> String {
        let normHost = normalizeHost(host)
        // Strip query string for matching.
        let path = uri.hasPrefix("/") ? uri : "/"
        let pathOnly = path.split(separator: "?", maxSplits: 1).first.map(String.init) ?? path

        var bestMatch: String?
        var bestLen = -1

        for listener in config.listeners {
            for vhost in listener.vhosts {
                let hostMatches = vhost.hosts.isEmpty
                    || vhost.hosts.contains { hostMatcher($0, matches: normHost) }
                guard hostMatches else { continue }
                for route in vhost.routes {
                    let prefix = route.pathPrefix.isEmpty ? "/*" : route.pathPrefix
                    // Prefix match: "/llm/*" matches "/llm/..." and "/llm".
                    let base = prefix.hasSuffix("/*")
                        ? String(prefix.dropLast(2))
                        : prefix
                    if pathOnly == base || pathOnly.hasPrefix(base == "/" ? "/" : base + "/") || pathOnly.hasPrefix(base) {
                        if base.count > bestLen {
                            bestLen = base.count
                            let routeLabel = vhost.hosts.isEmpty
                                ? "*\(prefix)"
                                : "\(vhost.hosts.joined(separator: ","))\(prefix)"
                            bestMatch = routeLabel
                        }
                    }
                }
            }
        }
        return bestMatch ?? "(unmatched)"
    }

    /// Host matcher supporting wildcards ("*.example.com").
    static func hostMatcher(_ pattern: String, matches host: String) -> Bool {
        if pattern == host { return true }
        if pattern.hasPrefix("*.") {
            let suffix = String(pattern.dropFirst(2))
            return host == suffix || host.hasSuffix("." + suffix)
        }
        return false
    }

    /// Aggregate records into per-(host, route) buckets.
    public func aggregate(_ records: [Record], config: GatewayConfig) -> [Bucket] {
        struct Acc {
            var total = 0
            var byClass: [String: Int] = [:]
            var durationSum = 0.0
            var lastSeen: Date?
        }
        var buckets: [String: Acc] = [:]

        for r in records {
            let host = Self.normalizeHost(r.host)
            let route = Self.matchRoute(host: r.host, uri: r.uri, config: config)
            let key = "\(host)|\(route)"
            var acc = buckets[key] ?? Acc()
            acc.total += 1
            acc.byClass[r.statusClass, default: 0] += 1
            acc.durationSum += r.durationSeconds
            if acc.lastSeen == nil || r.timestamp > acc.lastSeen! {
                acc.lastSeen = r.timestamp
            }
            buckets[key] = acc
        }

        return buckets.map { key, acc in
            let parts = key.split(separator: "|", maxSplits: 1).map(String.init)
            return Bucket(host: parts[0], route: parts.count > 1 ? parts[1] : "*",
                          total: acc.total, byClass: acc.byClass,
                          avgDuration: acc.total > 0 ? acc.durationSum / Double(acc.total) : 0,
                          lastSeen: acc.lastSeen)
        }
        .sorted { $0.total > $1.total }
    }

    /// Global status-class totals across all records (for the overview bar).
    public func globalStatusCounts(_ records: [Record]) -> [String: Int] {
        var counts: [String: Int] = [:]
        for r in records { counts[r.statusClass, default: 0] += 1 }
        return counts
    }

    /// One timeline point: bucket-start time + per-status-class counts.
    public struct TimelinePoint: Sendable, Equatable {
        public let bucket: Date
        public let counts: [String: Int]
        public init(bucket: Date, counts: [String: Int]) {
            self.bucket = bucket
            self.counts = counts
        }
    }

    /// Bucket records by a fixed interval within [now - windowSeconds, now],
    /// zero-filled so the chart axis is continuous. Records outside the window
    /// are ignored. Used by the metrics panel (time-range selector).
    public func bucketedTimeline(_ records: [Record], bucketSeconds: Int,
                                 windowSeconds: TimeInterval,
                                 now: Date = Date()) -> [TimelinePoint] {
        let bucket = TimeInterval(max(1, bucketSeconds))
        let windowStart = now - windowSeconds
        var byBucket: [Date: [String: Int]] = [:]
        for r in records where r.timestamp >= windowStart {
            let t = r.timestamp.timeIntervalSinceReferenceDate
            let bucketStart = Date(timeIntervalSinceReferenceDate:
                (t / bucket).rounded(.down) * bucket)
            byBucket[bucketStart, default: [:]][r.statusClass, default: 0] += 1
        }
        var points: [TimelinePoint] = []
        let startT = (windowStart.timeIntervalSinceReferenceDate / bucket).rounded(.up) * bucket
        var t = startT
        let endT = now.timeIntervalSinceReferenceDate
        // Exclusive end: a bucket starting exactly at `now` has no elapsed
        // time inside the window (keeps count == window/bucket on boundaries).
        while t < endT {
            let date = Date(timeIntervalSinceReferenceDate: t)
            points.append(TimelinePoint(bucket: date, counts: byBucket[date] ?? [:]))
            t += bucket
        }
        return points
    }
}