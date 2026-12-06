import Testing
import Foundation
import Security
@testable import MacGatewayCore

// MARK: - M8: Kubernetes route backends (SPEC VH-10)

/// Fixture kubeconfig in the shape kubectl writes: static client-cert auth,
/// one context. Cert/key data are dummy base64 (never real material).
let kubeFixture = """
apiVersion: v1
kind: Config
current-context: kiac-dev
clusters:
    - cluster:
        server: https://192.168.64.9:6443
        certificate-authority-data: Q0EtQ0VSVC1ET05PVC1OT1QtU0VDUkVU
      name: kiac-dev
users:
    - user:
        client-certificate-data: Q0xJRU5ULUNFUlQtRE9OT1QtTk9ULVNFQ1JFVA==
        client-key-data: Q0xJRU5ULUtLZXktRE9OT1QtTk9ULVNFQ1JFVA==
      name: kiac-dev
contexts:
    - context:
        cluster: kiac-dev
        user: kiac-dev
      name: kiac-dev
"""

@Suite("M8: kubeconfig parser")
struct KubeConfigTests {

    @Test("Parses contexts, clusters, users from a static-cert kubeconfig")
    func parsesStaticCertConfig() throws {
        let url = URL(fileURLWithPath: NSTemporaryDirectory())
            .appendingPathComponent("m8-kubeconfig-\(UUID().uuidString).yaml")
        try kubeFixture.write(to: url, atomically: true, encoding: .utf8)
        defer { try? FileManager.default.removeItem(at: url) }

        let kc = try KubeConfig.load(from: url)
        #expect(kc.currentContext == "kiac-dev")
        #expect(kc.contexts["kiac-dev"]?.cluster == "kiac-dev")
        #expect(kc.contexts["kiac-dev"]?.user == "kiac-dev")
        #expect(kc.clusters["kiac-dev"]?.server == "https://192.168.64.9:6443")
        #expect(kc.clusters["kiac-dev"]?.certificateAuthorityData != nil)
        #expect(kc.users["kiac-dev"]?.clientCertificateData != nil)
        #expect(kc.users["kiac-dev"]?.clientKeyData != nil)
    }

    @Test("Context resolution binds cluster+user into one target")
    func contextResolution() throws {
        let kc = try KubeConfig.parse(kubeFixture)
        let target = try kc.target(context: "kiac-dev")
        #expect(target.server == "https://192.168.64.9:6443")
        #expect(target.certificateAuthorityData != nil)
        #expect(target.clientCertificateData != nil)
        #expect(target.clientKeyData != nil)
    }

    @Test("Unknown context fails with a typed error naming it")
    func unknownContext() throws {
        let kc = try KubeConfig.parse(kubeFixture)
        #expect(throws: KubeConfigError.contextNotFound("nope")) {
            _ = try kc.target(context: "nope")
        }
    }

    @Test("Exec-auth users are rejected loudly (out of scope v1)")
    func execAuthRejected() throws {
        let yaml = """
        apiVersion: v1
        kind: Config
        clusters:
            - cluster:
                server: https://example.com
              name: c
        users:
            - user:
                exec:
                  apiVersion: client.authentication.k8s.io/v1beta1
                  command: aws
              name: u
        contexts:
            - context:
                cluster: c
                user: u
              name: ctx
        current-context: ctx
        """
        #expect(throws: KubeConfigError.unsupportedAuth("u")) {
            _ = try KubeConfig.parse(yaml)
        }
    }

    @Test("Token-file auth is rejected loudly (out of scope v1)")
    func tokenFileRejected() throws {
        let yaml = """
        apiVersion: v1
        kind: Config
        clusters:
            - cluster:
                server: https://example.com
              name: c
        users:
            - user:
                tokenFile: /some/token
              name: u
        contexts:
            - context:
                cluster: c
                user: u
              name: ctx
        current-context: ctx
        """
        #expect(throws: KubeConfigError.unsupportedAuth("u")) {
            _ = try KubeConfig.parse(yaml)
        }
    }

    @Test("Missing server fails with a typed error")
    func missingServer() throws {
        let yaml = """
        apiVersion: v1
        kind: Config
        clusters:
            - cluster: {}
              name: c
        users:
        - name: u
          user:
            client-certificate-data: XQ==
            client-key-data: XQ==
        contexts:
        - name: ctx
          context:
            cluster: c
            user: u
        current-context: ctx
        """
        #expect(throws: KubeConfigError.missingServer("c")) {
            _ = try KubeConfig.parse(yaml).target(context: "ctx")
        }
    }

    @Test("~ in kubeconfig paths expands to the home directory")
    func tildeExpansion() throws {
        #expect(KubeConfig.expandTilde("~/.kube/config") ==
                NSHomeDirectory() + "/.kube/config")
        #expect(KubeConfig.expandTilde("/absolute/path") == "/absolute/path")
    }

    @Test("The real ~/.kube/config parses (live sanity, skipped if absent)")
    func realKubeconfigParses() throws {
        let path = NSHomeDirectory() + "/.kube/config"
        guard FileManager.default.fileExists(atPath: path) else { return }
        let kc = try KubeConfig.load(from: URL(fileURLWithPath: path))
        #expect(!kc.contexts.isEmpty)
        let ctx = kc.currentContext ?? kc.contexts.keys.sorted().first!
        // Must not throw: the live config is static-cert (verified 2026-12-06).
        _ = try kc.target(context: ctx)
    }
}

// MARK: - Task 2: KubeClient (client-cert URLSession, fail-closed TLS)

/// Self-signed CA + server + client certs generated in-test via Security
/// framework-free approach: we shell out to nothing — instead we generate a
/// minimal RSA self-signed pair using SecIdentity? Too heavy for a unit test.
/// Pragmatic choice: exercise the client against a plain HTTP stub for the
/// request/error paths, and cover the TLS identity construction as pure
/// functions (PEM→SecIdentity) tested separately. The live-cluster E2E
/// (plan Task 10) covers the real TLS path.
import Network

@Suite("M8: KubeClient", .serialized)
struct KubeClientTests {

    /// URLProtocol-based stub: canned (status, body) per path, recorded requests.
    /// No sockets, no flake — deterministic for CI.
    final class StubProtocol: URLProtocol, @unchecked Sendable {
        nonisolated(unsafe) static var routes: [String: (Int, Data)] = [:]
        nonisolated(unsafe) static var recorded: [String] = []
        nonisolated(unsafe) static let lock = NSLock()

        override class func canInit(with request: URLRequest) -> Bool { true }
        override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

        override func startLoading() {
            let path = request.url?.path ?? "/"
            Self.lock.lock(); Self.recorded.append(path); Self.lock.unlock()
            let (status, body) = Self.routes[path] ?? (404, Data(#"{"message":"not found"}"#.utf8))
            let http = HTTPURLResponse(url: request.url!, statusCode: status,
                                       httpVersion: "HTTP/1.1",
                                       headerFields: ["Content-Type": "application/json"])!
            client?.urlProtocol(self, didReceive: http, cacheStoragePolicy: .notAllowed)
            client?.urlProtocol(self, didLoad: body)
            client?.urlProtocolDidFinishLoading(self)
        }

        override func stopLoading() {}
    }

    private func stubbed(_ routes: [String: (Int, Data)],
                         _ body: (KubeClient) async throws -> Void) async rethrows {
        StubProtocol.routes = routes
        StubProtocol.recorded = []
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [StubProtocol.self]
        let session = URLSession(configuration: config)
        let client = KubeClient(serverURL: URL(string: "https://apiserver.test")!, session: session)
        try await body(client)
    }

    @Test("GET returns decoded JSON on 200")
    func getDecodes() async throws {
        try await stubbed(["/api/v1/namespaces/default":
                               (200, Data(#"{"kind":"Namespace","metadata":{"name":"default"}}"#.utf8))]) {
            client in
            let obj = try await client.get("/api/v1/namespaces/default")
            #expect(obj["kind"] as? String == "Namespace")
        }
        #expect(StubProtocol.recorded.first == "/api/v1/namespaces/default")
    }

    @Test("404 throws a typed API error carrying the server message")
    func notFound() async throws {
        try await stubbed(["/apis/gateway.networking.k8s.io/v1/namespaces/default/httproutes/lab4t-web":
                               (404, Data(#"{"message":"httproutes.gateway.networking.k8s.io \"lab4t-web\" not found"}"#.utf8))]) {
            client in
            do {
                _ = try await client.get("/apis/gateway.networking.k8s.io/v1/namespaces/default/httproutes/lab4t-web")
                #expect(Bool(false), "expected an error")
            } catch let KubeClientError.api(status, message) {
                #expect(status == 404)
                #expect(message.contains("not found"))
            }
        }
    }

    @Test("403 throws a typed auth error")
    func forbidden() async throws {
        try await stubbed(["/api/v1/namespaces/default":
                               (403, Data(#"{"message":"namespaces \"default\" is forbidden"}"#.utf8))]) {
            client in
            do {
                _ = try await client.get("/api/v1/namespaces/default")
                #expect(Bool(false), "expected an error")
            } catch let KubeClientError.forbidden(message) {
                #expect(message.contains("forbidden"))
            }
        }
    }

    @Test("PEM→SecIdentity construction fails cleanly on garbage (no crash)")
    func identityFromGarbage() {
        #expect(KubeClient.identity(certificatePEM: Data("not a cert".utf8),
                                     keyPEM: Data("not a key".utf8)) == nil)
        #expect(KubeClient.identity(certificatePEM: Data(), keyPEM: Data()) == nil)
    }

    @Test("PEM cert+key pair forms a real SecIdentity (runtime-verified path)")
    func identityFromRealPair() throws {
        // Generate a throwaway self-signed pair with openssl. Skipped when
        // openssl is unavailable (the unit path is still covered by the
        // garbage test; the live-cluster E2E covers the real TLS path).
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/openssl")
        let dir = NSTemporaryDirectory() + "m8-identity-\(UUID().uuidString)"
        try FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(atPath: dir) }
        proc.arguments = ["req", "-x509", "-newkey", "rsa:2048", "-nodes",
                          "-keyout", dir + "/key.pem", "-out", dir + "/cert.pem",
                          "-days", "1", "-subj", "/CN=m8-test"]
        proc.standardOutput = Pipe(); proc.standardError = Pipe()
        try proc.run()
        proc.waitUntilExit()
        guard proc.terminationStatus == 0 else {
            // openssl missing — skip without failing
            return
        }
        let cert = try Data(contentsOf: URL(fileURLWithPath: dir + "/cert.pem"))
        let key = try Data(contentsOf: URL(fileURLWithPath: dir + "/key.pem"))
        let identity = KubeClient.identity(certificatePEM: cert, keyPEM: key)
        #expect(identity != nil, "real PEM pair must form a SecIdentity")
        if let identity {
            var outKey: SecKey?
            let status = SecIdentityCopyPrivateKey(identity, &outKey)
            #expect(status == errSecSuccess && outKey != nil)
        }
    }
}


// MARK: - Task 3: Route.k8sBackend model + render integration

@Suite("M8: k8s route model", .serialized)
struct K8sRouteModelTests {

    @Test("M1-era route JSON (no k8sBackend key) decodes unchanged")
    func m1BackCompat() throws {
        let json = #"{"id":"0D7A9C6E-1111-2222-3333-444455556666","pathPrefix":"/*","upstreams":[{"id":"0D7A9C6E-7777-8888-9999-AAAABBBBCCCC","dial":"192.168.64.5:8080"}]}"#
        let route = try JSONDecoder().decode(Route.self, from: Data(json.utf8))
        #expect(route.k8sBackend == nil)
        #expect(route.upstreams.count == 1)
    }

    @Test("k8sBackend round-trips through JSON")
    func roundTrip() throws {
        var route = Route(pathPrefix: "/lab4t/*", upstreams: [])
        route.k8sBackend = K8sBackend(
            kubeconfigPath: "~/.kube/config",
            context: "kiac-dev",
            namespace: "default",
            name: "lab4t-web")
        let data = try JSONEncoder().encode(route)
        let decoded = try JSONDecoder().decode(Route.self, from: data)
        #expect(decoded.k8sBackend?.context == "kiac-dev")
        #expect(decoded.k8sBackend?.namespace == "default")
        #expect(decoded.k8sBackend?.name == "lab4t-web")
        #expect(decoded.k8sBackend?.kubeconfigPath == "~/.kube/config")
    }

    @Test("k8sBackend is optional — absent key decodes to nil")
    func optionalAbsent() throws {
        let json = #"{"id":"0D7A9C6E-1111-2222-3333-444455556666","pathPrefix":"/x/*","upstreams":[]}"#
        let route = try JSONDecoder().decode(Route.self, from: Data(json.utf8))
        #expect(route.k8sBackend == nil)
    }

    @Test("Render: k8s route with resolved upstreams dials the resolved address")
    func renderResolved() throws {
        var route = Route(pathPrefix: "/lab4t/*",
                          upstreams: [Upstream(dial: "192.168.64.5:8080")])
        route.k8sBackend = K8sBackend(kubeconfigPath: "~/.kube/config",
                                      context: "kiac-dev",
                                      namespace: "default",
                                      name: "lab4t-web")
        let entries = try ConfigEngine.renderRoute(route, vhostHosts: ["lab4t.xyz"])
        #expect(!entries.isEmpty)
        let json = try JSONSerialization.data(withJSONObject: entries)
        let text = String(data: json, encoding: .utf8)!
        #expect(text.contains("192.168.64.5:8080"))
    }

    @Test("Render: k8s route with NO resolved upstreams is a config error (fail loud)")
    func renderUnresolved() throws {
        var route = Route(pathPrefix: "/lab4t/*", upstreams: [])
        route.k8sBackend = K8sBackend(kubeconfigPath: "~/.kube/config",
                                      context: "kiac-dev",
                                      namespace: "default",
                                      name: "lab4t-web")
        // The empty-upstreams guard in render() fires before renderRoute;
        // renderRoute itself must also refuse to emit a proxy with no dial.
        #expect(throws: (any Error).self) {
            _ = try ConfigEngine.renderRoute(route, vhostHosts: ["lab4t.xyz"])
        }
    }
}
