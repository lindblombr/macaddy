import Foundation

/// M5: Activity visibility (user requirement 2026-12-05) — "I want to know
/// things are happening" for certificate management, DNS record updates, and
/// runtime lifecycle.
///
/// Two feeds merge into one stream:
/// 1. Caddy's JSON log lines, categorized (tls/acme → .certificate,
///    dns-related → .dns, lifecycle → .runtime).
/// 2. App-generated events (.config applies, .rollback, .update, .runtime).
///
/// Persisted as JSONL (append-only) with a ring buffer in memory. M6's DDNS
/// client will emit .dns events through the same channel.
public struct ActivityEvent: Codable, Sendable, Identifiable, Equatable {
    public enum Category: String, Codable, Sendable, CaseIterable {
        case certificate
        case dns
        case runtime
        case config
        case update
        case system
    }

    public enum Severity: String, Codable, Sendable, CaseIterable {
        case info, warning, error
    }

    public var id: UUID
    public var timestamp: Date
    public var category: Category
    public var severity: Severity
    public var message: String

    public init(id: UUID = UUID(), timestamp: Date = Date(), category: Category,
                severity: Severity = .info, message: String) {
        self.id = id
        self.timestamp = timestamp
        self.category = category
        self.severity = severity
        self.message = message
    }
}

/// Categorize a Caddy log line into an activity event, or nil when the line
/// is routine noise not worth surfacing (access logs, maxprocs chatter…).
/// Rules derived from observed Caddy 2.11 log output (probe sessions).
public enum ActivityClassifier {
    public static func classify(_ line: LogLine) -> ActivityEvent? {
        let msg = line.message.lowercased()
        let logger = (line.logger ?? "").lowercased()
        let severity: ActivityEvent.Severity
        switch line.level {
        case "error", "fatal", "panic": severity = .error
        case "warn", "warning": severity = .warning
        default: severity = .info
        }

        // Compose the displayed message: Caddy's `msg` alone is often a bare
        // verdict ("could not get certificate from issuer"); the `error`
        // field carries the actual reason. Append it when present.
        func displayMessage() -> String {
            guard let detail = line.errorDetail, !detail.isEmpty else { return line.message }
            return "\(line.message): \(detail)"
        }

        // Certificate management: anything tls/acme/cert related.
        if logger.hasPrefix("tls") || msg.contains("certificate") || msg.contains("acme")
            || msg.contains("renewal") || msg.contains("ocsp") {
            return ActivityEvent(category: .certificate, severity: severity,
                                 message: displayMessage())
        }
        // DNS record updates (DDNS client + DNS-01 challenge plumbing).
        if msg.contains("dns") && (msg.contains("record") || msg.contains("challenge")
                                    || msg.contains("provider") || msg.contains("update")) {
            return ActivityEvent(category: .dns, severity: severity, message: displayMessage())
        }
        // Runtime lifecycle worth surfacing.
        if msg.contains("shutting down") || msg.contains("server running")
            || msg.contains("provision") || msg.contains("exit") || severity == .error {
            return ActivityEvent(category: .runtime, severity: severity,
                                 message: displayMessage())
        }
        return nil
    }
}

/// Append-only activity store with in-memory ring buffer + JSONL persistence.
public actor ActivityLog {
    public static let memoryCap = 1000
    public static let diskCap = 5000

    public private(set) var events: [ActivityEvent] = []
    private let fileURL: URL
    private let encoder = JSONEncoder()
    private let decoder = JSONDecoder()

    public init(fileURL: URL) {
        self.fileURL = fileURL
    }

    /// Load persisted events (tail of the JSONL file) into memory.
    public func load() {
        guard let data = try? Data(contentsOf: fileURL) else { return }
        var loaded: [ActivityEvent] = []
        for line in data.split(separator: 0x0a) {
            if let event = try? decoder.decode(ActivityEvent.self, from: line) {
                loaded.append(event)
            }
        }
        events = Array(loaded.suffix(Self.memoryCap))
    }

    /// Record an event: memory ring + append to disk. Trims disk file when
    /// over cap (rewrites once per 100 excess appends — cheap for this scale).
    public func record(_ event: ActivityEvent) {
        events.append(event)
        if events.count > Self.memoryCap {
            events.removeFirst(events.count - Self.memoryCap)
        }
        appendToDisk(event)
    }

    public func record(category: ActivityEvent.Category, severity: ActivityEvent.Severity = .info,
                       message: String) {
        record(ActivityEvent(category: category, severity: severity, message: message))
    }

    /// Ingest a Caddy log line; categorizes and stores only notable events.
    public func ingestCaddyLine(_ line: LogLine) {
        guard let event = ActivityClassifier.classify(line) else { return }
        record(event)
    }

    private var pendingDiskWrites = 0

    private func appendToDisk(_ event: ActivityEvent) {
        encoder.outputFormatting = []
        guard let data = try? encoder.encode(event), var line = String(data: data, encoding: .utf8) else { return }
        line += "\n"
        let fm = FileManager.default
        try? fm.createDirectory(at: fileURL.deletingLastPathComponent(), withIntermediateDirectories: true)
        if let handle = try? FileHandle(forWritingTo: fileURL) {
            handle.seekToEndOfFile()
            handle.write(line.data(using: .utf8)!)
            try? handle.close()
        } else {
            try? line.data(using: .utf8)!.write(to: fileURL)
        }
        pendingDiskWrites += 1
        if pendingDiskWrites >= 100 {
            pendingDiskWrites = 0
            trimDiskIfNeeded()
        }
    }

    private func trimDiskIfNeeded() {
        guard let data = try? Data(contentsOf: fileURL) else { return }
        let text = String(data: data, encoding: .utf8) ?? ""
        let lines = text.split(separator: "\n", omittingEmptySubsequences: false)
            .filter { !$0.isEmpty }
        guard lines.count > Self.diskCap else { return }
        let kept = lines.suffix(Self.diskCap).joined(separator: "\n") + "\n"
        try? kept.data(using: .utf8)?.write(to: fileURL)
    }
}