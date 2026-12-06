import Testing
import Foundation
@testable import MacGatewayCore

@Suite("M7: metrics parser")
struct MetricsParserTests {
    let parser = MetricsParser()

    @Test("parses reload success + timestamp from Caddy-style exposition")
    func parsesReload() {
        let text = """
        # HELP caddy_config_last_reload_successful Whether the last reload succeeded.
        # TYPE caddy_config_last_reload_successful gauge
        caddy_config_last_reload_successful 1
        # HELP caddy_config_last_reload_success_timestamp_seconds Timestamp.
        # TYPE caddy_config_last_reload_success_timestamp_seconds gauge
        caddy_config_last_reload_success_timestamp_seconds 1.796503516532678e+09
        """
        let snap = parser.parse(text)
        #expect(snap.lastReloadSuccessful == true)
        #expect(snap.lastReloadSuccessTimestamp == 1.796503516532678e+09)
    }

    @Test("parses failed reload")
    func parsesFailedReload() {
        let text = "caddy_config_last_reload_successful 0\n"
        let snap = parser.parse(text)
        #expect(snap.lastReloadSuccessful == false)
    }

    @Test("buckets http requests by status class")
    func bucketsRequests() {
        let text = """
        caddy_http_requests_total{status="200",method="GET"} 10
        caddy_http_requests_total{status="200",method="POST"} 5
        caddy_http_requests_total{status="404",method="GET"} 2
        caddy_http_requests_total{status="500",method="GET"} 1
        """
        let snap = parser.parse(text)
        #expect(snap.requestsByStatusClass["2xx"] == 15)
        #expect(snap.requestsByStatusClass["4xx"] == 2)
        #expect(snap.requestsByStatusClass["5xx"] == 1)
        #expect(snap.totalRequests == 18)
    }

    @Test("tolerates empty and comment-only input")
    func emptyInput() {
        let snap = parser.parse("# only a comment\n\n")
        #expect(snap.lastReloadSuccessful == nil)
        #expect(snap.totalRequests == nil)
        #expect(snap.all.isEmpty)
    }

    @Test("keeps all metrics in the raw map")
    func rawMap() {
        let text = "caddy_admin_http_requests_total{code=\"200\",method=\"GET\"} 42\n"
        let snap = parser.parse(text)
        #expect(snap.all["caddy_admin_http_requests_total{code=\"200\",method=\"GET\"}"] == 42)
    }
}

@Suite("M7: cert scanner")
struct CertScannerTests {
    let scanner = CertScanner()

    /// Path to the checked-in test certificate fixture (CN=test.example, 90d).
    var fixtureURL: URL {
        // Tests run with CWD = package root; fixture is under Tests/.../Fixtures.
        URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .appendingPathComponent("Fixtures/test-cert.pem")
    }

    @Test("parses expiry from the PEM fixture")
    func parsesFixtureExpiry() throws {
        let expiry = try #require(scanner.parseExpiry(from: fixtureURL))
        // Fixture was generated 90 days out; sanity-check it's in the future
        // and within ~91 days of now.
        let now = Date()
        #expect(expiry > now)
        #expect(expiry.timeIntervalSinceNow < 91 * 86400)
    }

    @Test("scanCerts over a dir containing the fixture finds it")
    func scanFindsFixture() throws {
        let fm = FileManager.default
        let tmp = fm.temporaryDirectory
            .appendingPathComponent("certscan-\(UUID().uuidString)", isDirectory: true)
        try fm.createDirectory(at: tmp, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: tmp) }

        // Caddy layout: <root>/sites/<hostname>/<hostname>.crt
        let siteDir = tmp.appendingPathComponent("sites/test.example", isDirectory: true)
        try fm.createDirectory(at: siteDir, withIntermediateDirectories: true)
        try fm.copyItem(at: fixtureURL, to: siteDir.appendingPathComponent("test.example.crt"))

        let result = scanner.scanCerts(certsRoot: tmp)
        let expiry = try #require(result["test.example"])
        #expect(expiry > Date())
    }

    @Test("scanCerts over an empty dir returns empty")
    func scanEmptyDir() throws {
        let fm = FileManager.default
        let tmp = fm.temporaryDirectory
            .appendingPathComponent("certscan-empty-\(UUID().uuidString)", isDirectory: true)
        try fm.createDirectory(at: tmp, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: tmp) }
        #expect(scanner.scanCerts(certsRoot: tmp).isEmpty)
    }

    @Test("scanCerts skips private keys")
    func scanSkipsKeys() throws {
        let fm = FileManager.default
        let tmp = fm.temporaryDirectory
            .appendingPathComponent("certscan-keys-\(UUID().uuidString)", isDirectory: true)
        try fm.createDirectory(at: tmp, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: tmp) }
        try "fake key data".write(to: tmp.appendingPathComponent("account.key"),
                                  atomically: true, encoding: .utf8)
        #expect(scanner.scanCerts(certsRoot: tmp).isEmpty)
    }
}

@Suite("M7: doctor")
struct DoctorTests {
    let doctor = Doctor()
    let now = Date(timeIntervalSince1970: 1_800_000_000)

    @Test("all-healthy inputs produce all-ok report")
    func allHealthy() {
        let report = doctor.run(
            installedVersion: "v2.11.9", expectedVersion: "v2.11.9",
            isInstalled: true, isRunning: true, adminReachable: true,
            ports: [443],
            certExpiryDates: ["gw.lab4t.xyz": now.addingTimeInterval(30 * 86400)],
            ddnsEnabled: false, lastDDNSUpdate: nil, pollIntervalSeconds: 60,
            upstreams: ["127.0.0.1:8080"], reachable: ["127.0.0.1:8080": true],
            now: now)
        #expect(report.worstStatus == .ok)
        #expect(report.checks.allSatisfy { $0.status == .ok })
    }

    @Test("not running → runtime fail")
    func notRunning() {
        let check = doctor.runtimeCheck(isInstalled: true, isRunning: false, adminReachable: false)
        #expect(check.status == .fail)
    }

    @Test("not installed → runtime fail with hint")
    func notInstalled() {
        let check = doctor.runtimeCheck(isInstalled: false, isRunning: false, adminReachable: false)
        #expect(check.status == .fail)
        #expect(check.hint != nil)
    }

    @Test("version mismatch → warning")
    func versionMismatch() {
        let check = doctor.versionCheck(installedVersion: "v2.11.9", expectedVersion: "v2.12.0")
        #expect(check.status == .warning)
    }

    @Test("no provenance → warning")
    func noProvenance() {
        let check = doctor.versionCheck(installedVersion: nil, expectedVersion: "v2.11.9")
        #expect(check.status == .warning)
    }

    @Test("no listeners → warning")
    func noListeners() {
        let check = doctor.listenerCheck(ports: [])
        #expect(check.status == .warning)
    }

    @Test("duplicate ports → fail")
    func duplicatePorts() {
        let check = doctor.listenerCheck(ports: [443, 443])
        #expect(check.status == .fail)
    }

    @Test("invalid port → fail")
    func invalidPort() {
        let check = doctor.listenerCheck(ports: [0, 70000])
        #expect(check.status == .fail)
    }

    @Test("expired cert → fail")
    func expiredCert() {
        let check = doctor.certificateCheck(
            certExpiryDates: ["old.example": now.addingTimeInterval(-86400)], now: now)
        #expect(check.status == .fail)
    }

    @Test("cert expiring within 21 days → warning")
    func expiringSoon() {
        let check = doctor.certificateCheck(
            certExpiryDates: ["soon.example": now.addingTimeInterval(10 * 86400)], now: now)
        #expect(check.status == .warning)
    }

    @Test("no certs → warning (not yet issued)")
    func noCerts() {
        let check = doctor.certificateCheck(certExpiryDates: [:], now: now)
        #expect(check.status == .warning)
    }

    @Test("DDNS disabled → ok")
    func ddnsDisabled() {
        let check = doctor.ddnsCheck(ddnsEnabled: false, lastDDNSUpdate: nil,
                                     pollIntervalSeconds: 60, now: now)
        #expect(check.status == .ok)
    }

    @Test("DDNS stale → warning")
    func ddnsStale() {
        let check = doctor.ddnsCheck(ddnsEnabled: true,
                                     lastDDNSUpdate: now.addingTimeInterval(-600),
                                     pollIntervalSeconds: 60, now: now)
        #expect(check.status == .warning)
    }

    @Test("DDNS fresh → ok")
    func ddnsFresh() {
        let check = doctor.ddnsCheck(ddnsEnabled: true,
                                     lastDDNSUpdate: now.addingTimeInterval(-30),
                                     pollIntervalSeconds: 60, now: now)
        #expect(check.status == .ok)
    }

    @Test("DDNS verified correct → ok even with no update ever recorded")
    func ddnsVerifiedNoUpdates() {
        // The user's case: the record already points at the right address, so
        // no update is ever needed. Active verification must report green,
        // not the old "no update observed" warning.
        let check = doctor.ddnsCheck(
            ddnsEnabled: true, lastDDNSUpdate: nil, pollIntervalSeconds: 60,
            verification: .verified(hostname: "lab4t.xyz", ip: "1.2.3.4"), now: now)
        #expect(check.status == .ok)
        #expect(check.detail.contains("verified"))
    }

    @Test("DDNS verified with a stale feed still ok (verification wins)")
    func ddnsVerifiedBeatsStaleFeed() {
        // Even if the activity feed looks stale, a verified-correct record is
        // authoritative — the poller may simply have had nothing to do.
        let check = doctor.ddnsCheck(
            ddnsEnabled: true, lastDDNSUpdate: now.addingTimeInterval(-600),
            pollIntervalSeconds: 60,
            verification: .verified(hostname: "lab4t.xyz", ip: "1.2.3.4"), now: now)
        #expect(check.status == .ok)
    }

    @Test("DDNS mismatch → warning naming both values")
    func ddnsMismatch() {
        let check = doctor.ddnsCheck(
            ddnsEnabled: true, lastDDNSUpdate: nil, pollIntervalSeconds: 60,
            verification: .mismatch(hostname: "lab4t.xyz", recordValue: "1.1.1.1",
                                    currentIP: "2.2.2.2"), now: now)
        #expect(check.status == .warning)
        #expect(check.detail.contains("1.1.1.1"))
        #expect(check.detail.contains("2.2.2.2"))
    }

    @Test("DDNS unverifiable falls back to the feed heuristic")
    func ddnsUnverifiableFallback() {
        // No verification + no update observed → warning (can't confirm).
        let check = doctor.ddnsCheck(
            ddnsEnabled: true, lastDDNSUpdate: nil, pollIntervalSeconds: 60,
            verification: .unverifiable(reason: "no provider"), now: now)
        #expect(check.status == .warning)
        // Unverifiable + a fresh update → ok (feed heuristic applies).
        let check2 = doctor.ddnsCheck(
            ddnsEnabled: true, lastDDNSUpdate: now.addingTimeInterval(-30),
            pollIntervalSeconds: 60,
            verification: .unverifiable(reason: "api down"), now: now)
        #expect(check2.status == .ok)
    }

    @Test("unreachable backend → warning")
    func unreachableBackend() {
        let check = doctor.backendCheck(
            upstreams: ["127.0.0.1:8080", "127.0.0.1:9090"],
            reachable: ["127.0.0.1:8080": true, "127.0.0.1:9090": false])
        #expect(check.status == .warning)
        #expect(check.detail.contains("9090"))
    }

    @Test("worstStatus reflects the worst check")
    func worstStatus() {
        let report = Doctor.Report(checks: [
            Doctor.Check(id: "a", title: "A", status: .ok, detail: ""),
            Doctor.Check(id: "b", title: "B", status: .warning, detail: ""),
            Doctor.Check(id: "c", title: "C", status: .fail, detail: ""),
        ])
        #expect(report.worstStatus == .fail)
    }
}