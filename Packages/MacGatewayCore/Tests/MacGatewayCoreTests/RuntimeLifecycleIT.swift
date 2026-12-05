import Testing
import Foundation
import Darwin
@testable import MacGatewayCore

/// M1 acceptance: the full chain against the REAL pinned Caddy binary.
/// Skipped when the local artifact is absent (CI without runtime build).
@Suite("M1 runtime lifecycle (integration)", .serialized)
struct RuntimeLifecycleIT {
    static let artifactPath = "/Users/blindblom/work/mac-gateway/dist/caddy-v2.11.9-darwin-arm64"
    static let publicKeyPath = "/Users/blindblom/work/mac-gateway/runtime/signing-key.pub"
    static let listerPort = 18280
    static let adminPort = 19299
    static let backendPort = 18200

    static var artifactURL: URL? {
        guard FileManager.default.isExecutableFile(atPath: artifactPath) else { return nil }
        return URL(fileURLWithPath: artifactPath)
    }

    func tempPaths() -> GatewayPaths {
        GatewayPaths(root: FileManager.default.temporaryDirectory
            .appendingPathComponent("mg-it-\(UUID().uuidString)"))
    }

    /// Stand up a trivial HTTP backend; returns its PID for cleanup.
    func startBackend(directory: URL) throws -> Int32 {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
        proc.arguments = ["-m", "http.server", "\(Self.backendPort)", "--directory", directory.path]
        proc.standardOutput = FileHandle.nullDevice
        proc.standardError = FileHandle.nullDevice
        try proc.run()
        // Wait for the port to accept a connection.
        let deadline = Date().addingTimeInterval(5)
        while Date() < deadline {
            let fd = socket(AF_INET, SOCK_STREAM, 0)
            if fd >= 0 {
                var addr = sockaddr_in()
                addr.sin_family = sa_family_t(AF_INET)
                addr.sin_port = UInt16(Self.backendPort).bigEndian
                addr.sin_addr.s_addr = inet_addr("127.0.0.1")
                let result = withUnsafePointer(to: &addr) { ptr in
                    ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                        connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                    }
                }
                close(fd)
                if result == 0 { return proc.processIdentifier }
            }
            Thread.sleep(forTimeInterval: 0.2)
        }
        throw NSError(domain: "IT", code: 1, userInfo: [NSLocalizedDescriptionKey: "backend never came up"])
    }

    @Test("install → start → serve → reload → reject-bad → stop")
    func fullChain() async throws {
        guard let artifact = Self.artifactURL else {
            Issue.record("SKIP: no local caddy artifact")
            return
        }
        let paths = tempPaths()
        try paths.ensureDirectories()

        // 1. Verified install (UP-1: checksum + signature; fails closed).
        let installer = RuntimeInstaller(paths: paths)
        try await installer.installVerified(
            artifactURL: artifact,
            signingPublicKey: URL(fileURLWithPath: Self.publicKeyPath))
        #expect(installer.isInstalled)
        #expect(FileManager.default.isExecutableFile(atPath: paths.caddyBinary.path))

        // 2. Backend to serve.
        let backendDir = paths.root.appendingPathComponent("www")
        try FileManager.default.createDirectory(at: backendDir, withIntermediateDirectories: true)
        try "hello from mac-gateway M1".data(using: .utf8)!.write(
            to: backendDir.appendingPathComponent("index.html"))
        let backendPID = try startBackend(directory: backendDir)
        defer { kill(backendPID, SIGKILL) }

        // 3. Start the runtime with the starter-like config pointed at our backend.
        var config = GatewayConfig(listeners: [
            Listener(port: Self.listerPort, vhosts: [
                VHost(hosts: [], routes: [
                    Route(pathPrefix: "/*", upstreams: [Upstream(dial: "127.0.0.1:\(Self.backendPort)")])
                ])
            ])
        ])
        let engine = ConfigEngine(binaryURL: paths.caddyBinary)
        let initialJSON = try engine.render(config, adminPort: Self.adminPort)
        let validation = try await engine.validate(initialJSON)
        #expect(validation.valid, "starter config must validate: \(validation.errors)")

        let runtime = ProxyRuntime(binaryURL: paths.caddyBinary,
                                   adminPort: Self.adminPort,
                                   configURL: paths.caddyConfig,
                                   pidFileURL: paths.caddyPID)
        try await runtime.start(configJSON: initialJSON)

        // 4. Serve: the listener proxies to the backend.
        var request = URLRequest(url: URL(string: "http://127.0.0.1:\(Self.listerPort)/index.html")!)
        request.timeoutInterval = 5
        let (data, response) = try await URLSession.shared.data(for: request)
        #expect((response as? HTTPURLResponse)?.statusCode == 200)
        #expect(String(data: data, encoding: .utf8)?.contains("hello from mac-gateway M1") == true)

        // 5. Live reload to a DEAD upstream: runtime survives, requests 502.
        config.listeners[0].vhosts[0].routes[0].upstreams = [Upstream(dial: "127.0.0.1:1")]
        let deadJSON = try engine.render(config, adminPort: Self.adminPort)
        try await runtime.reload(configJSON: deadJSON)
        request = URLRequest(url: URL(string: "http://127.0.0.1:\(Self.listerPort)/index.html")!)
        let (_, deadResponse) = try await URLSession.shared.data(for: request)
        #expect((deadResponse as? HTTPURLResponse)?.statusCode == 502)

        // 6. Admin API rejects an invalid config atomically (CF-1 at the API
        //    level): the running config is untouched.
        let client = CaddyAdminClient(port: Self.adminPort)
        let bad: [String: Any] = [
            "admin": ["listen": "127.0.0.1:\(Self.adminPort)"],
            "apps": ["http": ["servers": ["z": ["listen": [":99999"], "routes": []]]]]
        ]
        await #expect(throws: CaddyAdminClient.AdminError.self) {
            try await client.apply(try JSONSerialization.data(withJSONObject: bad))
        }
        // Still serving the dead-upstream config (not crashed, not changed).
        request = URLRequest(url: URL(string: "http://127.0.0.1:\(Self.listerPort)/index.html")!)
        let (_, stillResponse) = try await URLSession.shared.data(for: request)
        #expect((stillResponse as? HTTPURLResponse)?.statusCode == 502)

        // 7. Stop cleanly.
        await runtime.stop()
        // Admin API must be gone.
        #expect(await !client.healthy())
    }

    @Test("corrupt artifact fails closed (UP-1)")
    func corruptArtifactRejected() async throws {
        guard let artifact = Self.artifactURL else {
            Issue.record("SKIP: no local caddy artifact")
            return
        }
        let paths = tempPaths()
        let installer = RuntimeInstaller(paths: paths)

        // Copy the artifact and flip a byte → checksum mismatch.
        let tmpDir = paths.root.appendingPathComponent("corrupt")
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        let corrupt = tmpDir.appendingPathComponent("caddy-corrupt")
        try FileManager.default.copyItem(at: artifact, to: corrupt)
        var handle = try FileHandle(forWritingTo: corrupt)
        try handle.seek(toOffset: 1000)
        try handle.write(contentsOf: Data([0x00]))
        try handle.close()
        // Sidecar checksum from the original artifact.
        let shaSrc = URL(fileURLWithPath: Self.artifactPath + ".sha256")

        await #expect(throws: RuntimeInstaller.InstallError.checksumMismatch) {
            try await installer.installVerified(
                artifactURL: corrupt,
                signingPublicKey: URL(fileURLWithPath: Self.publicKeyPath),
                checksumURL: shaSrc)
        }
        #expect(!installer.isInstalled)
    }

    /// OC-1 embedded path: fabricate a real .app layout (as
    /// scripts/stage-runtime.sh produces), load it via Bundle(path:), and
    /// run the actual installEmbedded against it.
    @Test("embedded install unpacks staged runtime (OC-1)")
    func embeddedInstall() async throws {
        guard let artifact = Self.artifactURL else {
            Issue.record("SKIP: no local caddy artifact")
            return
        }
        let paths = tempPaths()
        let installer = RuntimeInstaller(paths: paths)

        // Fabricate the bundle layout stage-runtime.sh produces.
        let fakeApp = paths.root.appendingPathComponent("FakeApp.app")
        let res = fakeApp.appendingPathComponent("Contents/Resources/runtime")
        try FileManager.default.createDirectory(at: res, withIntermediateDirectories: true)
        try FileManager.default.copyItem(at: artifact, to: res.appendingPathComponent("caddy"))
        try FileManager.default.copyItem(
            at: URL(fileURLWithPath: Self.artifactPath + ".sha256"),
            to: res.appendingPathComponent("caddy.sha256"))
        try FileManager.default.copyItem(
            at: artifact.deletingLastPathComponent().appendingPathComponent("provenance.json"),
            to: res.appendingPathComponent("provenance.json"))

        let bundle = Bundle(path: fakeApp.path)
        #expect(bundle != nil)

        // The real code path: unpack embedded → app storage.
        try await installer.installEmbedded(bundle: bundle!)
        #expect(installer.isInstalled)
        #expect(FileManager.default.isExecutableFile(atPath: paths.caddyBinary.path))

        // Corrupt the embedded copy → the unpack guard must reject.
        var h = try FileHandle(forWritingTo: res.appendingPathComponent("caddy"))
        try h.seek(toOffset: 500)
        try h.write(contentsOf: Data([0xff]))
        try h.close()
        // Fresh install target so the guard, not isInstalled, decides.
        let paths2 = tempPaths()
        let installer2 = RuntimeInstaller(paths: paths2)
        await #expect(throws: RuntimeInstaller.InstallError.checksumMismatch) {
            try await installer2.installEmbedded(bundle: bundle!)
        }
        #expect(!installer2.isInstalled)
    }
}