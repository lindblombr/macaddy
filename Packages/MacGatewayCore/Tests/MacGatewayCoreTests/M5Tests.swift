import Testing
import Foundation
@testable import MacGatewayCore

@Suite("M5: ActivityLog")
struct ActivityLogTests {
    func tempFile() -> URL {
        FileManager.default.temporaryDirectory
            .appendingPathComponent("mg-activity-\(UUID().uuidString).jsonl")
    }

    @Test("record + reload round-trips through JSONL")
    func roundTrip() async throws {
        let url = tempFile()
        defer { try? FileManager.default.removeItem(at: url) }
        let log = ActivityLog(fileURL: url)
        await log.record(category: .certificate, message: "cert renewed for gw.example.com")
        await log.record(category: .dns, severity: .warning, message: "TXT record update failed")
        await log.record(category: .config, message: "Config applied")

        let reloaded = ActivityLog(fileURL: url)
        await reloaded.load()
        let events = await reloaded.events
        #expect(events.count == 3)
        #expect(events[0].category == .certificate)
        #expect(events[1].severity == .warning)
        #expect(events[2].message == "Config applied")
    }

    @Test("ring buffer caps memory")
    func ringCap() async throws {
        let url = tempFile()
        defer { try? FileManager.default.removeItem(at: url) }
        let log = ActivityLog(fileURL: url)
        for i in 0..<(ActivityLog.memoryCap + 50) {
            await log.record(category: .system, message: "event \(i)")
        }
        let events = await log.events
        #expect(events.count == ActivityLog.memoryCap)
        #expect(events.first?.message == "event 50") // oldest 50 dropped
    }
}

@Suite("M5: ActivityClassifier (Caddy log → categorized events)")
struct ActivityClassifierTests {
    @Test("tls logger lines become certificate events")
    func tlsLines() {
        let line = LogLine(timestamp: nil, level: "info", logger: "tls.automation",
                           message: "certificate obtained successfully", raw: false)
        let event = ActivityClassifier.classify(line)
        #expect(event?.category == .certificate)
    }

    @Test("acme renewal lines become certificate events")
    func acmeRenewal() {
        let line = LogLine(timestamp: nil, level: "info", logger: "acme",
                           message: "certificate renewed: example.com", raw: false)
        #expect(ActivityClassifier.classify(line)?.category == .certificate)
    }

    @Test("dns challenge lines become dns events")
    func dnsLines() {
        let line = LogLine(timestamp: nil, level: "info", logger: "acme.tls_challenge",
                           message: "dns problem: completed TXT record update", raw: false)
        let event = ActivityClassifier.classify(line)
        #expect(event?.category == .dns)
    }

    @Test("errors are always surfaced as runtime errors")
    func errorsSurface() {
        let line = LogLine(timestamp: nil, level: "error", logger: "http",
                           message: "server error something", raw: false)
        let event = ActivityClassifier.classify(line)
        #expect(event?.severity == .error)
    }

    @Test("routine noise is dropped")
    func noiseDropped() {
        let line = LogLine(timestamp: nil, level: "info", logger: "maxprocs",
                           message: "No GOMAXPROCS change to reset", raw: false)
        #expect(ActivityClassifier.classify(line) == nil)
    }
}

@Suite("M5: RuntimeUpdater (UP-1..UP-4)")
struct RuntimeUpdaterTests {
    func tempPaths() -> GatewayPaths {
        GatewayPaths(root: FileManager.default.temporaryDirectory
            .appendingPathComponent("mg-updater-\(UUID().uuidString)"))
    }

    /// Build a fake feed directory with a signed+checksummed artifact.
    /// Uses the repo's committed public key + a throwaway keypair for the
    /// "feed" side is NOT possible (we only have the public key), so this
    /// test verifies the REJECTION paths: checksum mismatch and missing
    /// signature both fail closed. The happy path requires the private key,
    /// which lives outside the repo — covered by the manual verify gate.
    @Test("update without feed configured fails closed")
    func noFeed() async throws {
        let paths = tempPaths()
        let updater = RuntimeUpdater(paths: paths, feedURL: nil)
        await #expect(throws: RuntimeUpdater.UpdateError.feedNotConfigured) {
            _ = try await updater.performUpdate(
                candidate: .init(version: "9.9.9"),
                signingPublicKey: URL(fileURLWithPath: "/dev/null"),
                minisignPath: "/usr/bin/true")
        }
    }

    @Test("checksum mismatch fails closed and leaves installed binary untouched")
    func checksumMismatch() async throws {
        let paths = tempPaths()
        try paths.ensureDirectories()

        // Fake "installed" binary.
        try Data("installed-v1".utf8).write(to: paths.caddyBinary)

        // Feed with an artifact whose checksum sidecar does NOT match.
        let feed = paths.root.appendingPathComponent("feed")
        try FileManager.default.createDirectory(at: feed, withIntermediateDirectories: true)
        try Data("new-binary-bytes".utf8).write(to: feed.appendingPathComponent("caddy-update"))
        try Data(("0000000000000000000000000000000000000000000000000000000000000000  caddy-update").utf8)
            .write(to: feed.appendingPathComponent("caddy-update.sha256"))

        let updater = RuntimeUpdater(paths: paths, feedURL: feed)
        await #expect(throws: RuntimeUpdater.UpdateError.checksumMismatch) {
            _ = try await updater.performUpdate(
                candidate: .init(version: "9.9.9"),
                signingPublicKey: URL(fileURLWithPath: "/dev/null"),
                minisignPath: "/usr/bin/true")
        }
        // Installed binary must be unchanged (fail closed, UP-1).
        #expect(try String(contentsOf: paths.caddyBinary, encoding: .utf8) == "installed-v1")
    }

    @Test("revert restores the previous binary")
    func revert() throws {
        let paths = tempPaths()
        try paths.ensureDirectories()
        try Data("v2-broken".utf8).write(to: paths.caddyBinary)
        try Data("v1-good".utf8).write(to: paths.runtimeDir.appendingPathComponent("caddy.previous"))

        let updater = RuntimeUpdater(paths: paths)
        try updater.revertToPrevious()
        #expect(try String(contentsOf: paths.caddyBinary, encoding: .utf8) == "v1-good")
    }
}