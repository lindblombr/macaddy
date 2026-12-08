import Foundation

/// One parsed log record from the proxy process (SPEC LM-1).
public struct LogLine: Sendable, Identifiable, Equatable {
    public let id = UUID()
    public let timestamp: Date?
    public let level: String
    public let logger: String?
    public let message: String
    /// Caddy's structured `error` field (the actual failure detail). When the
    /// classifier sees an error-level line without this, the message alone is
    /// often useless ("could not get certificate from issuer" — why?).
    public let errorDetail: String?
    /// True when the line was not Caddy JSON (raw stdout/stderr).
    public let raw: Bool

    public init(timestamp: Date?, level: String, logger: String?, message: String,
                errorDetail: String? = nil, raw: Bool = false) {
        self.timestamp = timestamp
        self.level = level
        self.logger = logger
        self.message = message
        self.errorDetail = errorDetail
        self.raw = raw
    }

    /// Parse a Caddy JSON log line; fall back to a raw record.
    public static func parse(_ line: String) -> LogLine {
        let trimmed = line.trimmingCharacters(in: .whitespaces)
        guard let data = trimmed.data(using: .utf8),
              let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              obj["msg"] != nil || obj["level"] != nil else {
            return LogLine(timestamp: nil, level: "raw", logger: nil, message: trimmed, raw: true)
        }
        let ts: Date?
        if let num = obj["ts"] as? Double {
            ts = Date(timeIntervalSince1970: num)
        } else {
            ts = nil
        }
        // Caddy puts the real failure reason in "error" (string) or nests it
        // under "error" as an object. Capture both shapes.
        var errorDetail: String?
        if let errStr = obj["error"] as? String {
            errorDetail = errStr
        } else if let errObj = obj["error"] as? [String: Any] {
            errorDetail = errObj.map { "\($0.key)=\($0.value)" }.joined(separator: ", ")
        }
        // Capture extra context fields at ALL levels (issue #4): the fields
        // that matter for debugging are often on debug/info lines — e.g.
        // reverse_proxy's "selected upstream" (dial=) and "upstream roundtrip"
        // (upstream=, duration=, request.host/uri/method). Without them,
        // runtime.log shows bare messages with zero diagnostic value.
        // Top-level string/number scalars are appended sorted; one-level dict
        // values flatten as prefix.key for string/number scalars only — nested
        // structures (the huge "adjusted config" tree, header maps, arrays)
        // are skipped so lines stay bounded.
        let level = (obj["level"] as? String) ?? "info"
        var message = (obj["msg"] as? String) ?? trimmed
        let knownKeys: Set<String> = ["ts", "level", "logger", "msg", "error"]
        var context: [String] = []
        for (key, value) in obj where !knownKeys.contains(key) {
            if let s = value as? String, !s.isEmpty {
                context.append("\(key)=\(s)")
            } else if let n = value as? Double {
                context.append("\(key)=\(n)")
            } else if let dict = value as? [String: Any] {
                for (k, v) in dict {
                    if let s = v as? String, !s.isEmpty {
                        context.append("\(key).\(k)=\(s)")
                    } else if let n = v as? Double {
                        context.append("\(key).\(k)=\(n)")
                    }
                }
            }
        }
        if !context.isEmpty {
            message += " — " + context.sorted().joined(separator: " ")
        }
        return LogLine(
            timestamp: ts,
            level: level,
            logger: obj["logger"] as? String,
            message: message,
            errorDetail: errorDetail
        )
    }
}

/// Thread-safe line assembler feeding the log stream (Process callbacks are
/// not actor-isolated; this is the one @unchecked Sendable in the package,
/// guarded by NSLock).
final class LineBuffer: @unchecked Sendable {
    private var buffer = Data()
    private let lock = NSLock()

    /// Append raw bytes; return ALL complete lines currently buffered.
    ///
    /// A pipe callback can deliver a burst containing many lines at once;
    /// extracting only one per call (the old shape) stranded the rest in the
    /// buffer until a later callback, so lines arrived delayed/out-of-order and
    /// the log stream intermittently broke. Drain every complete line now.
    func append(_ data: Data) -> [String] {
        lock.lock()
        buffer.append(data)
        var lines: [String] = []
        // Drain all complete (newline-terminated) lines, not just the first.
        while let range = buffer.range(of: Data([0x0a])) {
            let complete = buffer.subdata(in: buffer.startIndex..<range.lowerBound)
            buffer.removeSubrange(buffer.startIndex...range.lowerBound)
            if let s = String(data: complete, encoding: .utf8) {
                lines.append(s)
            }
        }
        lock.unlock()
        return lines
    }

    /// Flush any trailing partial line (process exited mid-line).
    ///
    /// Complete lines stranded in the buffer (e.g. from a burst that arrived
    /// just before exit) are still emitted individually; only the genuinely
    /// unterminated tail comes back as one partial record.
    func flush() -> [String] {
        lock.lock()
        defer { lock.unlock() }
        guard !buffer.isEmpty else { return [] }
        var lines: [String] = []
        while let range = buffer.range(of: Data([0x0a])) {
            let complete = buffer.subdata(in: buffer.startIndex..<range.lowerBound)
            buffer.removeSubrange(buffer.startIndex...range.lowerBound)
            if let s = String(data: complete, encoding: .utf8) {
                lines.append(s)
            }
        }
        // Remaining tail (no trailing newline) is a partial record.
        if let s = String(data: buffer, encoding: .utf8), !s.isEmpty {
            lines.append(s)
        }
        buffer.removeAll()
        return lines
    }
}