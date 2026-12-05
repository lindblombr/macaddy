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
        return LogLine(
            timestamp: ts,
            level: (obj["level"] as? String) ?? "info",
            logger: obj["logger"] as? String,
            message: (obj["msg"] as? String) ?? trimmed,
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

    /// Append raw bytes; return any complete lines.
    func append(_ data: Data) -> [String] {
        lock.lock()
        buffer.append(data)
        var lines: [String] = []
        if let range = buffer.range(of: Data([0x0a])) {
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
    func flush() -> [String] {
        lock.lock()
        defer { lock.unlock() }
        guard !buffer.isEmpty, let s = String(data: buffer, encoding: .utf8) else {
            buffer.removeAll()
            return []
        }
        buffer.removeAll()
        return [s]
    }
}