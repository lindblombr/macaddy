import Foundation

/// M7: Prometheus text-exposition parser (SPEC §8 metrics visibility).
///
/// Caddy's /metrics endpoint returns the standard Prometheus text format:
///   # HELP name description
///   # TYPE name counter|gauge|histogram
///   name{label="v",...} value timestamp?
///
/// We parse the lines we care about into a typed snapshot plus keep the full
/// metric map for anything else the UI might surface later.
public struct MetricsParser: Sendable {

    public struct Snapshot: Sendable, Equatable {
        /// Whether the last config reload succeeded (caddy_config_last_reload_successful).
        public let lastReloadSuccessful: Bool?
        /// Unix timestamp of the last successful reload.
        public let lastReloadSuccessTimestamp: Double?
        /// HTTP requests by status class, e.g. "2xx" -> count (caddy_http_requests_total).
        public let requestsByStatusClass: [String: Double]
        /// Total requests across all statuses, if available.
        public let totalRequests: Double?
        /// Every parsed metric value keyed by "name" or "name{labels}".
        public let all: [String: Double]

        public init(lastReloadSuccessful: Bool?, lastReloadSuccessTimestamp: Double?,
                    requestsByStatusClass: [String: Double], totalRequests: Double?,
                    all: [String: Double]) {
            self.lastReloadSuccessful = lastReloadSuccessful
            self.lastReloadSuccessTimestamp = lastReloadSuccessTimestamp
            self.requestsByStatusClass = requestsByStatusClass
            self.totalRequests = totalRequests
            self.all = all
        }
    }

    public init() {}

    /// Parse Prometheus text exposition into a Snapshot. Tolerates comments,
    /// blank lines, histograms (# TYPE ... histogram with _bucket/_sum/_count),
    /// and missing optional metrics.
    public func parse(_ text: String) -> Snapshot {
        var all: [String: Double] = [:]
        var requestsByClass: [String: Double] = [:]
        var reloadSuccessful: Bool?
        var reloadTimestamp: Double?

        for rawLine in text.split(whereSeparator: \.isNewline) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if line.isEmpty || line.hasPrefix("#") { continue }

            // Split "name{labels} value" or "name value".
            guard let (metricPart, valuePart) = splitMetricAndValue(line) else { continue }
            guard let value = Double(valuePart.trimmingCharacters(in: .whitespaces)) else { continue }

            let (name, labels) = splitNameAndLabels(metricPart)
            let key = labels.isEmpty ? name : "\(name){\(labels)}"
            all[key] = value

            switch name {
            case "caddy_config_last_reload_successful":
                reloadSuccessful = value >= 1
            case "caddy_config_last_reload_success_timestamp_seconds":
                reloadTimestamp = value
            case "caddy_http_requests_total":
                // Label of interest: status="200" or code; bucket into class.
                let status = labelValue(labels, "status") ?? labelValue(labels, "code") ?? "?"
                let classKey = statusClass(status)
                requestsByClass[classKey, default: 0] += value
            default:
                break
            }
        }

        let total = requestsByClass.values.reduce(0, +)
        return Snapshot(lastReloadSuccessful: reloadSuccessful,
                        lastReloadSuccessTimestamp: reloadTimestamp,
                        requestsByStatusClass: requestsByClass,
                        totalRequests: requestsByClass.isEmpty ? nil : total,
                        all: all)
    }

    // MARK: - Helpers

    private func splitMetricAndValue(_ line: String) -> (String, String)? {
        // Value is the last whitespace-separated token; everything before is metric.
        guard let lastSpace = line.lastIndex(where: { $0 == " " || $0 == "\t" }) else { return nil }
        return (String(line[line.startIndex..<lastSpace]), String(line[line.index(after: lastSpace)...]))
    }

    private func splitNameAndLabels(_ part: String) -> (String, String) {
        guard let braceOpen = part.firstIndex(of: "{"),
              let braceClose = part.lastIndex(of: "}"),
              braceOpen < braceClose else {
            return (part, "")
        }
        let name = String(part[part.startIndex..<braceOpen])
        let labels = String(part[part.index(after: braceOpen)..<braceClose])
        return (name, labels)
    }

    /// Extract a label value from a label string like `a="1",b="2"`.
    private func labelValue(_ labels: String, _ key: String) -> String? {
        guard let range = labels.range(of: "\(key)=\"") else { return nil }
        let after = labels[range.upperBound...]
        guard let close = after.firstIndex(of: "\"") else { return nil }
        return String(after[after.startIndex..<close])
    }

    private func statusClass(_ status: String) -> String {
        guard let first = status.first, first.isNumber, status.count >= 1 else { return "other" }
        let hundred = status.prefix(1)
        return "\(hundred)xx"
    }
}