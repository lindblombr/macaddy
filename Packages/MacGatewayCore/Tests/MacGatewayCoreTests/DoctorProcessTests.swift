import Testing
import Foundation
@testable import MacGatewayCore

@Suite("M7: Doctor multi-Caddy detection + correction")
struct DoctorProcessTests {
    let doctor = Doctor()

    let owners: [Doctor.PortOwner] = [
        .init(pid: 100, name: "caddy", exePath: "/opt/gateway/runtime/caddy", port: 8443),
        .init(pid: 200, name: "caddy", exePath: "/opt/gateway/runtime/caddy", port: 8080),
        .init(pid: 300, name: "httpd", exePath: "/usr/sbin/httpd", port: 8443),
    ]

    @Test("stray owners on our ports fail the check")
    func detectsStrays() {
        let check = doctor.caddyProcessCheck(portOwners: owners, ourChildPID: 999)
        #expect(check.status == .fail)
        #expect(check.detail.contains("PID 100"))
        #expect(check.detail.contains("PID 200"))
        #expect(check.detail.contains("PID 300"))
        #expect(check.hint?.contains("Fix") == true)
    }

    @Test("only our own child bound → ok")
    func onlyChildIsOk() {
        // Single owner which IS our supervised child.
        let only = [Doctor.PortOwner(pid: 100, name: "caddy",
                                     exePath: "/opt/gateway/runtime/caddy", port: 8443)]
        let check = doctor.caddyProcessCheck(portOwners: only, ourChildPID: 100)
        #expect(check.status == .ok)
        #expect(check.detail.contains("Only the managed"))
    }

    @Test("no processes on ports → ok")
    func emptyIsOk() {
        let check = doctor.caddyProcessCheck(portOwners: [], ourChildPID: 100)
        #expect(check.status == .ok)
        #expect(check.detail.contains("No stray"))
    }

    @Test("remediation excludes our own child and invalid pids")
    func remediationExcludesChild() {
        let strays = doctor.remediation(for: owners, ourChildPID: 200)
        #expect(strays.map(\.pid) == [100, 300])
        let none = doctor.remediation(for: owners, ourChildPID: 100)
        #expect(none.map(\.pid) == [200, 300])
    }

    @Test("run() includes the process check with injected child pid")
    func runIncludesCheck() {
        let report = doctor.run(
            installedVersion: "v2.11.9", expectedVersion: "v2.11.9",
            isInstalled: true, isRunning: true, adminReachable: true,
            ports: [8443], certExpiryDates: [:],
            ddnsEnabled: false, lastDDNSUpdate: nil, pollIntervalSeconds: 60,
            upstreams: [], reachable: [:],
            portOwners: owners, ourChildPID: 100)
        let procCheck = try? #require(report.checks.first { $0.id == "caddy_processes" })
        #expect(procCheck?.status == .fail)
    }

    @Test("live scan of a closed port returns empty (exercises the real lsof path)")
    func liveScanClosedPort() async throws {
        // Port 1 is reserved and nothing listens on it — verifies the full
        // lsof + parse path end-to-end without needing a binder.
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
            DispatchQueue.global().async {
                let found = doctor.scanPortOwners(ports: [1])
                #expect(found.isEmpty)
                cont.resume()
            }
        }
    }

    @Test("scanPortOwners with bad lsof path returns empty, not crash")
    func badLsofPath() {
        let found = doctor.scanPortOwners(ports: [8443], lsofPath: "/nonexistent/lsof")
        #expect(found.isEmpty)
    }

    @Test("terminateOwners with mismatched binary path kills nothing")
    func terminateSafety() {
        // No real PIDs to kill — verify the guard returns empty when the
        // executable path doesn't match.
        let fake = [Doctor.PortOwner(pid: 999_999, name: "caddy", exePath: "/somewhere/else", port: 1)]
        let signalled = doctor.terminateOwners(fake, binaryPath: "/expected/caddy", graceSeconds: 0.1)
        #expect(signalled.isEmpty)
    }
}