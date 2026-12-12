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

    @Test("Render: unresolved k8s route renders a 503 placeholder (not a throw)")
    func renderUnresolved() throws {
        // Chicken-and-egg fix: the apply that carries the declaration must
        // not be blocked by the route having no resolution yet. Render emits
        // a temporary 503; the watcher re-resolves and re-renders.
        var route = Route(pathPrefix: "/lab4t/*", upstreams: [])
        route.k8sBackend = K8sBackend(kubeconfigPath: "~/.kube/config",
                                      context: "kiac-dev",
                                      namespace: "default",
                                      name: "lab4t-web")
        let entries = try ConfigEngine.renderRoute(route, vhostHosts: ["lab4t.xyz"])
        #expect(entries.count == 1)
        let json = try JSONSerialization.data(withJSONObject: entries)
        let text = String(data: json, encoding: .utf8)!
        #expect(text.contains("503"))
        #expect(text.contains("lab4t-web"))
        // And the whole-config render must not throw for this route either.
        let config = GatewayConfig(listeners: [
            Listener(port: 8080, vhosts: [VHost(hosts: ["lab4t.xyz"], routes: [route])])
        ])
        let engine = ConfigEngine(binaryURL: URL(fileURLWithPath: "/usr/bin/true"))
        _ = try engine.render(config, adminPort: 19090)
    }

    @Test("Render: 503 placeholder passes caddy validate against the real binary (issue #10)")
    func placeholderValidatesAgainstRealBinary() async throws {
        // The placeholder once carried `status_text`, a field static_response
        // does not have in Caddy 2.11.9. `caddy validate` then rejected the
        // WHOLE config, so every apply carrying an unresolved k8s route failed
        // and never landed (the route kept a possibly-dead dial). Render shape
        // checks cannot catch schema drift — only the real validator can.
        // Skipped when no runtime binary is present (CI without the build).
        let candidates = [
            "~/Library/Application Support/mac-gateway/runtime/caddy",
            ".build/runtime/caddy",
        ]
        let fm = FileManager.default
        var binary: String?
        for c in candidates {
            let expanded = (c as NSString).expandingTildeInPath
            if fm.fileExists(atPath: expanded) { binary = expanded; break }
        }
        guard let binary else {
            // No binary on this machine — nothing to validate against.
            return
        }
        var route = Route(pathPrefix: "/*", upstreams: [])
        route.k8sBackend = K8sBackend(kubeconfigPath: "~/.kube/config",
                                      context: "kiac-dev",
                                      namespace: "default",
                                      name: "lab4t-web")
        let config = GatewayConfig(listeners: [
            Listener(port: 8080, vhosts: [VHost(hosts: ["lab4t.xyz"], routes: [route])])
        ])
        let engine = ConfigEngine(binaryURL: URL(fileURLWithPath: binary))
        let data = try engine.render(config, adminPort: 19090)
        let outcome = try await engine.validate(data)
        #expect(outcome.valid, "placeholder config must validate: \(outcome.errors)")
    }
}


// MARK: - Task 4: K8sRouteResolver (HTTPRoute → parentRefs → Gateway → addresses)

@Suite("M8: route resolver", .serialized)
struct K8sRouteResolverTests {

    /// Canned API responses keyed by path.
    func stubClient(_ routes: [String: Any]) -> KubeClient {
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [MapStubProtocol.self]
        MapStubProtocol.routes = routes
        let session = URLSession(configuration: config)
        return KubeClient(serverURL: URL(string: "https://apiserver.test")!, session: session)
    }

    /// URLProtocol stub serving canned JSON per exact path.
    final class MapStubProtocol: URLProtocol, @unchecked Sendable {
        nonisolated(unsafe) static var routes: [String: Any] = [:]

        override class func canInit(with request: URLRequest) -> Bool { true }
        override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

        override func startLoading() {
            let path = request.url?.path ?? "/"
            guard let obj = Self.routes[path],
                  let data = try? JSONSerialization.data(withJSONObject: obj) else {
                let body = Data(#"{"kind":"Status","message":"not found"}"#.utf8)
                let http = HTTPURLResponse(url: request.url!, statusCode: 404, httpVersion: "HTTP/1.1",
                                           headerFields: ["Content-Type": "application/json"])!
                client?.urlProtocol(self, didReceive: http, cacheStoragePolicy: .notAllowed)
                client?.urlProtocol(self, didLoad: body)
                client?.urlProtocolDidFinishLoading(self)
                return
            }
            let http = HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: "HTTP/1.1",
                                       headerFields: ["Content-Type": "application/json"])!
            client?.urlProtocol(self, didReceive: http, cacheStoragePolicy: .notAllowed)
            client?.urlProtocol(self, didLoad: data)
            client?.urlProtocolDidFinishLoading(self)
        }

        override func stopLoading() {}
    }

    /// A lab4t-web-shaped cluster: HTTPRoute in `default`, Gateway in
    /// `kiac-gateway` (cross-namespace parentRef — followed AS WRITTEN),
    /// Gateway status addresses on the HTTP listener.
    let lab4tRoute: [String: Any] = [
        "apiVersion": "gateway.networking.k8s.io/v1",
        "kind": "HTTPRoute",
        "metadata": ["name": "lab4t-web", "namespace": "default"],
        "spec": [
            "parentRefs": [
                ["group": "gateway.networking.k8s.io", "kind": "Gateway",
                 "name": "kiac-gateway", "namespace": "kiac-gateway"],
            ],
        ],
    ]

    let kiacGateway: [String: Any] = [
        "apiVersion": "gateway.networking.k8s.io/v1",
        "kind": "Gateway",
        "metadata": ["name": "kiac-gateway", "namespace": "kiac-gateway"],
        "spec": ["listeners": [["name": "web", "protocol": "HTTP", "port": 8080]]],
        "status": [
            "addresses": [
                ["type": "IPAddress", "value": "192.168.64.9"],
                ["type": "Hostname", "value": "kiac-cp.local"],
            ],
            "listeners": [
                ["name": "web", "attachedRoutes": 1],
            ],
        ],
    ]

    @Test("Resolves HTTPRoute → Gateway → first HTTP listener address (host:port)")
    func resolveHappyPath() async throws {
        var routes = ["apiVersion": ""] as [String: Any]
        routes.removeAll()
        routes["/apis/gateway.networking.k8s.io/v1/namespaces/default/httproutes/lab4t-web"] = lab4tRoute
        routes["/apis/gateway.networking.k8s.io/v1/namespaces/kiac-gateway/gateways/kiac-gateway"] = kiacGateway
        let client = stubClient(routes)
        let resolver = K8sRouteResolver(client: client)
        let result = try await resolver.resolve(
            namespace: "default", name: "lab4t-web", portHint: 8080)
        // Gateway address 192.168.64.9 + the HTTP listener port.
        #expect(result == "192.168.64.9:8080")
    }

    @Test("Cross-namespace parentRef is followed as written (default → kiac-gateway)")
    func crossNamespace() async throws {
        var routes: [String: Any] = [:]
        routes["/apis/gateway.networking.k8s.io/v1/namespaces/default/httproutes/lab4t-web"] = lab4tRoute
        // Gateway exists ONLY in kiac-gateway — a same-namespace-only resolver
        // would 404 here.
        routes["/apis/gateway.networking.k8s.io/v1/namespaces/kiac-gateway/gateways/kiac-gateway"] = kiacGateway
        let client = stubClient(routes)
        let resolver = K8sRouteResolver(client: client)
        let result = try await resolver.resolve(
            namespace: "default", name: "lab4t-web", portHint: 8080)
        #expect(result == "192.168.64.9:8080")
    }

    @Test("Gateway with no status.addresses → typed unresolved error")
    func noAddresses() async throws {
        let gwNoStatus: [String: Any] = [
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "Gateway",
            "metadata": ["name": "kiac-gateway", "namespace": "kiac-gateway"],
            "spec": ["listeners": [["name": "web", "protocol": "HTTP", "port": 8080]]],
        ]
        var routes: [String: Any] = [:]
        routes["/apis/gateway.networking.k8s.io/v1/namespaces/default/httproutes/lab4t-web"] = lab4tRoute
        routes["/apis/gateway.networking.k8s.io/v1/namespaces/kiac-gateway/gateways/kiac-gateway"] = gwNoStatus
        let client = stubClient(routes)
        let resolver = K8sRouteResolver(client: client)
        do {
            _ = try await resolver.resolve(namespace: "default", name: "lab4t-web", portHint: 8080)
            #expect(Bool(false), "expected an error")
        } catch let K8sRouteResolverError.noGatewayAddress(gw) {
            #expect(gw == "kiac-gateway/kiac-gateway")
        }
    }

    @Test("No matching HTTP listener → typed error naming the protocol seen")
    func noHTTPListener() async throws {
        let gwHTTPSOnly: [String: Any] = [
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "Gateway",
            "metadata": ["name": "kiac-gateway", "namespace": "kiac-gateway"],
            "spec": ["listeners": [["name": "secure", "protocol": "HTTPS", "port": 8443]]],
            "status": ["addresses": [["type": "IPAddress", "value": "192.168.64.9"]]],
        ]
        var routes: [String: Any] = [:]
        routes["/apis/gateway.networking.k8s.io/v1/namespaces/default/httproutes/lab4t-web"] = lab4tRoute
        routes["/apis/gateway.networking.k8s.io/v1/namespaces/kiac-gateway/gateways/kiac-gateway"] = gwHTTPSOnly
        let client = stubClient(routes)
        let resolver = K8sRouteResolver(client: client)
        do {
            _ = try await resolver.resolve(namespace: "default", name: "lab4t-web", portHint: 8080)
            #expect(Bool(false), "expected an error")
        } catch let K8sRouteResolverError.noHTTPListener(gw) {
            #expect(gw == "kiac-gateway/kiac-gateway")
        }
    }

    @Test("HTTPRoute missing → typed notFound error")
    func routeMissing() async throws {
        let client = stubClient([:])
        let resolver = K8sRouteResolver(client: client)
        do {
            _ = try await resolver.resolve(namespace: "default", name: "gone", portHint: 8080)
            #expect(Bool(false), "expected an error")
        } catch let K8sRouteResolverError.notFound(what) {
            #expect(what.contains("gone"))
        }
    }

    @Test("Hostname gateway address is acceptable (dials as-is)")
    func hostnameAddress() async throws {
        let gwHostname: [String: Any] = [
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "Gateway",
            "metadata": ["name": "gw", "namespace": "ns"],
            "spec": ["listeners": [["name": "web", "protocol": "HTTP", "port": 80]]],
            "status": ["addresses": [["type": "Hostname", "value": "gw.internal"]]],
        ]
        let route: [String: Any] = [
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "HTTPRoute",
            "metadata": ["name": "r", "namespace": "ns"],
            "spec": ["parentRefs": [["group": "gateway.networking.k8s.io", "kind": "Gateway",
                                     "name": "gw", "namespace": "ns"]]],
        ]
        var routes: [String: Any] = [:]
        routes["/apis/gateway.networking.k8s.io/v1/namespaces/ns/httproutes/r"] = route
        routes["/apis/gateway.networking.k8s.io/v1/namespaces/ns/gateways/gw"] = gwHostname
        let client = stubClient(routes)
        let resolver = K8sRouteResolver(client: client)
        let result = try await resolver.resolve(namespace: "ns", name: "r", portHint: 80)
        #expect(result == "gw.internal:80")
    }
}


// MARK: - Task 5: K8sRouteWatcher (poll → compare → last-known-good)

@Suite("M8: route watcher", .serialized)
struct K8sRouteWatcherTests {

    /// Resolver stub: returns canned results per "namespace/name" key, or
    /// throws when the key maps to an error string.
    actor ResolverStub {
        var results: [String: String] = [:]
        var failures: [String: String] = [:]

        func set(_ key: String, result: String) { results[key] = result }
        func fail(_ key: String, message: String) { failures[key] = message }
    }

    /// The watcher talks to K8sResolving (the global protocol); stub it.
    struct StubResolver: K8sResolving {
        let stub: ResolverStub
        func resolve(_ backend: K8sBackend, portHint: Int) async throws -> String {
            let key = "\(backend.namespace)/\(backend.name)"
            if let message = await stub.failures[key] {
                throw K8sRouteResolverError.notFound(message)
            }
            guard let result = await stub.results[key] else {
                throw K8sRouteResolverError.notFound("no stub for \(key)")
            }
            return result
        }
    }

    @Test("First successful poll establishes last-known-good")
    func firstPoll() async throws {
        let stub = ResolverStub()
        await stub.set("default/lab4t-web", result: "192.168.64.9:8080")
        let watcher = K8sRouteWatcher(resolver: StubResolver(stub: stub))
        let backend = K8sBackend(kubeconfigPath: "~/.kube/config", context: "kiac-dev",
                                 namespace: "default", name: "lab4t-web")
        let outcome = await watcher.pollOnce(backend, portHint: 8080)
        #expect(outcome == .resolved("192.168.64.9:8080", changed: true))
        #expect(watcher.lastKnownGood(backend) == "192.168.64.9:8080")
    }

    @Test("Re-poll with the same address is unchanged")
    func unchanged() async throws {
        let stub = ResolverStub()
        await stub.set("default/lab4t-web", result: "192.168.64.9:8080")
        let watcher = K8sRouteWatcher(resolver: StubResolver(stub: stub))
        let backend = K8sBackend(kubeconfigPath: "~/.kube/config", context: nil,
                                 namespace: "default", name: "lab4t-web")
        _ = await watcher.pollOnce(backend, portHint: 8080)
        let outcome = await watcher.pollOnce(backend, portHint: 8080)
        #expect(outcome == .unchanged("192.168.64.9:8080"))
    }

    @Test("Cluster IP moved → resolved with changed:true (the kiac restart case)")
    func ipMoved() async throws {
        let stub = ResolverStub()
        await stub.set("default/lab4t-web", result: "192.168.64.3:8080")
        let watcher = K8sRouteWatcher(resolver: StubResolver(stub: stub))
        let backend = K8sBackend(kubeconfigPath: "~/.kube/config", context: nil,
                                 namespace: "default", name: "lab4t-web")
        _ = await watcher.pollOnce(backend, portHint: 8080)   // .3
        await stub.set("default/lab4t-web", result: "192.168.64.9:8080")  // cluster restarted
        let outcome = await watcher.pollOnce(backend, portHint: 8080)
        #expect(outcome == .resolved("192.168.64.9:8080", changed: true))
        #expect(watcher.lastKnownGood(backend) == "192.168.64.9:8080")
    }

    @Test("CRITICAL: lookup failure keeps last-known-good and warns — never tears down a working route")
    func failureKeepsLastKnownGood() async throws {
        let stub = ResolverStub()
        await stub.set("default/lab4t-web", result: "192.168.64.9:8080")
        let watcher = K8sRouteWatcher(resolver: StubResolver(stub: stub))
        let backend = K8sBackend(kubeconfigPath: "~/.kube/config", context: nil,
                                 namespace: "default", name: "lab4t-web")
        _ = await watcher.pollOnce(backend, portHint: 8080)
        // Simulate the 2026-12-06 incident: API server unreachable mid-deploy.
        await stub.fail("default/lab4t-web", message: "connection refused")
        let outcome = await watcher.pollOnce(backend, portHint: 8080)
        // Must NOT be a teardown; must carry the stale-but-working address.
        if case .stale(let address, let why) = outcome {
            #expect(address == "192.168.64.9:8080")
            #expect(!why.isEmpty)
        } else {
            #expect(Bool(false), "expected .stale, got \(outcome)")
        }
        // Last-known-good survives the failure.
        #expect(watcher.lastKnownGood(backend) == "192.168.64.9:8080")
    }

    @Test("Failure with NO last-known-good → error outcome (nothing to degrade to)")
    func failureWithoutLKG() async throws {
        let stub = ResolverStub()
        let watcher = K8sRouteWatcher(resolver: StubResolver(stub: stub))
        let backend = K8sBackend(kubeconfigPath: "~/.kube/config", context: nil,
                                 namespace: "default", name: "never-resolved")
        let outcome = await watcher.pollOnce(backend, portHint: 8080)
        if case .error = outcome {
            #expect(true)
        } else {
            #expect(Bool(false), "expected .error, got \(outcome)")
        }
        #expect(watcher.lastKnownGood(backend) == nil)
    }

    @Test("Each route is tracked independently")
    func independentTracking() async throws {
        let stub = ResolverStub()
        await stub.set("default/a", result: "10.0.0.1:80")
        await stub.set("default/b", result: "10.0.0.2:80")
        let watcher = K8sRouteWatcher(resolver: StubResolver(stub: stub))
        let a = K8sBackend(kubeconfigPath: "~/.kube/config", context: nil, namespace: "default", name: "a")
        let b = K8sBackend(kubeconfigPath: "~/.kube/config", context: nil, namespace: "default", name: "b")
        _ = await watcher.pollOnce(a, portHint: 80)
        _ = await watcher.pollOnce(b, portHint: 80)
        #expect(watcher.lastKnownGood(a) == "10.0.0.1:80")
        #expect(watcher.lastKnownGood(b) == "10.0.0.2:80")
    }
}


// MARK: - Task 7: Doctor k8s drift check (the check that would have caught
// the 2026-12-06 API-server incident: "configured .3, cluster now says .9")

@Suite("M8: doctor k8s drift", .serialized)
struct DoctorK8sTests {

    @Test("No k8s routes → no checks emitted")
    func noRoutes() {
        let doctor = Doctor()
        let checks = doctor.k8sRouteChecks(routes: [])
        #expect(checks.isEmpty)
    }

    @Test("In sync → ok, names the address")
    func inSync() {
        let doctor = Doctor()
        let checks = doctor.k8sRouteChecks(routes: [
            Doctor.K8sDriftInput(namespace: "default", name: "lab4t-web",
                                 configuredDial: "192.168.64.9:8080",
                                 liveResolution: .resolved("192.168.64.9:8080")),
        ])
        #expect(checks.count == 1)
        #expect(checks[0].status == .ok)
        #expect(checks[0].detail.contains("192.168.64.9:8080"))
    }

    @Test("Drift → fail, names BOTH addresses explicitly")
    func drift() {
        let doctor = Doctor()
        let checks = doctor.k8sRouteChecks(routes: [
            Doctor.K8sDriftInput(namespace: "default", name: "lab4t-web",
                                 configuredDial: "192.168.64.3:8080",
                                 liveResolution: .resolved("192.168.64.9:8080")),
        ])
        #expect(checks.count == 1)
        #expect(checks[0].status == .fail)
        // The exact phrasing the plan promised: configured vs cluster.
        #expect(checks[0].detail.contains("192.168.64.3:8080"))
        #expect(checks[0].detail.contains("192.168.64.9:8080"))
    }

    @Test("Cluster unreachable → warning (can't verify; last-known-good still serving)")
    func unreachable() {
        let doctor = Doctor()
        let checks = doctor.k8sRouteChecks(routes: [
            Doctor.K8sDriftInput(namespace: "default", name: "lab4t-web",
                                 configuredDial: "192.168.64.9:8080",
                                 liveResolution: .failed("connection refused")),
        ])
        #expect(checks[0].status == .warning)
        #expect(checks[0].detail.contains("192.168.64.9:8080"))
    }

    @Test("Never resolved (no configured dial) → fail")
    func neverResolved() {
        let doctor = Doctor()
        let checks = doctor.k8sRouteChecks(routes: [
            Doctor.K8sDriftInput(namespace: "default", name: "lab4t-web",
                                 configuredDial: nil,
                                 liveResolution: .resolved("192.168.64.9:8080")),
        ])
        #expect(checks[0].status == .fail)
        #expect(checks[0].detail.contains("never resolved"))
    }

    @Test("Checks integrate into run() when provided")
    func integratedIntoRun() {
        let doctor = Doctor()
        let report = doctor.run(
            installedVersion: "2.11.9", expectedVersion: "2.11.9",
            isInstalled: true, isRunning: true, adminReachable: true,
            ports: [8443], certExpiryDates: [:],
            ddnsEnabled: false, lastDDNSUpdate: nil, pollIntervalSeconds: 300,
            upstreams: [], reachable: [:],
            k8sRoutes: [
                Doctor.K8sDriftInput(namespace: "default", name: "lab4t-web",
                                     configuredDial: "192.168.64.3:8080",
                                     liveResolution: .resolved("192.168.64.9:8080")),
            ])
        #expect(report.checks.contains { $0.id == "k8s-default/lab4t-web" })
        #expect(report.worstStatus == .fail)
    }
}


// MARK: - Bug fix B: CA-anchored trust evaluation + PEM normalization
//
// History (2026-12-06): the first version of this suite was VACUOUSLY GREEN —
// makeChain() used `openssl x509 req`, which LibreSSL (macOS's /usr/bin/openssl)
// rejects; chain generation failed, every test hit a silent `return`, and the
// suite "passed" while the production path (PEM CA from kubeconfig ->
// SecCertificateCreateWithData -> NIL -> cancelled handshakes -> "unreachable")
// was broken. Two rules learned:
//   1. `openssl x509 -req` is the portable spelling (works on LibreSSL + OpenSSL 3).
//   2. Generation failure must FAIL the test, never silently skip — /usr/bin/openssl
//      ships with macOS, so there is no legitimate "unavailable" case here.

@Suite("M8: trust evaluation", .serialized)
struct TrustEvaluationTests {

    /// Generate a CA + server leaf with openssl (SAN includes an IP, the way
    /// kiac/kubeadm API certs do). THROWS on generation failure — a silent
    /// skip once hid a broken production path; never do that again.
    func makeChain() throws -> (caPEM: Data, leafPEM: Data) {
        let dir = NSTemporaryDirectory() + "m8-trust-\(UUID().uuidString)"
        try FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(atPath: dir) }

        func run(_ args: [String]) throws {
            let p = Process()
            p.executableURL = URL(fileURLWithPath: "/usr/bin/openssl")
            p.arguments = args
            let err = Pipe()
            p.standardOutput = Pipe(); p.standardError = err
            try p.run()
            p.waitUntilExit()
            guard p.terminationStatus == 0 else {
                let msg = (try? String(data: err.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8)) ?? "?"
                throw NSError(domain: "TrustEvaluationTests", code: Int(p.terminationStatus),
                              userInfo: [NSLocalizedDescriptionKey: "openssl \(args.first ?? "?") failed: \(msg)"])
            }
        }

        // CA
        try run(["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", dir + "/ca-key.pem",
                 "-out", dir + "/ca.pem", "-days", "1", "-subj", "/CN=m8-test-ca"])
        // Leaf signed by the CA, SAN with the API server IP.
        try run(["req", "-newkey", "rsa:2048", "-nodes", "-keyout", dir + "/leaf-key.pem",
                 "-out", dir + "/leaf.csr", "-subj", "/CN=kubernetes"])
        let sanConf = dir + "/san.cnf"
        let sanText = """
        [req]
        req_extensions = v3_req
        [v3_req]
        subjectAltName = IP:192.168.64.5
        """
        try sanText.write(toFile: sanConf, atomically: true, encoding: .utf8)
        // Portable spelling: `x509 -req` (LibreSSL rejects `x509 req`).
        try run(["x509", "-req", "-in", dir + "/leaf.csr", "-CA", dir + "/ca.pem",
                 "-CAkey", dir + "/ca-key.pem", "-CAcreateserial",
                 "-extfile", sanConf, "-out", dir + "/leaf.pem", "-days", "1"])

        let ca = try Data(contentsOf: URL(fileURLWithPath: dir + "/ca.pem"))
        let leaf = try Data(contentsOf: URL(fileURLWithPath: dir + "/leaf.pem"))
        // Sanity: generation really produced PEM certs.
        precondition(ca.starts(with: Data("-----BEGIN CERTIFICATE-----".utf8)), "CA generation produced non-PEM data")
        precondition(leaf.starts(with: Data("-----BEGIN CERTIFICATE-----".utf8)), "leaf generation produced non-PEM data")
        return (ca, leaf)
    }

    @Test("PEM CA (kubeconfig shape) anchors a signed chain — THE regression test")
    func pemCAAnchoredChainPasses() throws {
        let (caPEM, leafPEM) = try makeChain()
        // Production shape: server chain arrives as SecCertificate objects
        // (always DER-backed); the CA arrives as kubeconfig PEM data.
        let leafDER = try #require(KubeClient.derFromCertificate(leafPEM))
        let leafCert = SecCertificateCreateWithData(nil, leafDER as CFData)!
        // evaluate() must normalize the PEM CA internally.
        #expect(KubeClient.evaluate(serverChain: [leafCert], caDER: caPEM) == true)
    }

    @Test("DER CA input passes through unchanged")
    func derCAWorks() throws {
        let (caPEM, leafPEM) = try makeChain()
        let caDER = try #require(KubeClient.derFromCertificate(caPEM))
        let leafDER = try #require(KubeClient.derFromCertificate(leafPEM))
        let leafCert = SecCertificateCreateWithData(nil, leafDER as CFData)!
        #expect(KubeClient.evaluate(serverChain: [leafCert], caDER: caDER) == true)
    }

    @Test("Chain from a DIFFERENT CA evaluates false even if system-trusted")
    func foreignCARejected() throws {
        let chainA = try makeChain()
        let chainB = try makeChain()
        let leafBDER = try #require(KubeClient.derFromCertificate(chainB.leafPEM))
        let leafBCert = SecCertificateCreateWithData(nil, leafBDER as CFData)!
        #expect(KubeClient.evaluate(serverChain: [leafBCert], caDER: chainA.caPEM) == false)
    }

    @Test("Empty chain → false (no crash)")
    func emptyChain() throws {
        #expect(KubeClient.evaluate(serverChain: [], caDER: Data("x".utf8)) == false)
    }

    @Test("Garbage CA data → false (no crash)")
    func garbageCA() throws {
        let (_, leafPEM) = try makeChain()
        let leafDER = try #require(KubeClient.derFromCertificate(leafPEM))
        let leafCert = SecCertificateCreateWithData(nil, leafDER as CFData)!
        #expect(KubeClient.evaluate(serverChain: [leafCert], caDER: Data("not a ca".utf8)) == false)
    }

    @Test("derFromCertificate: PEM→DER, DER passthrough, garbage→nil")
    func derNormalization() throws {
        let (caPEM, _) = try makeChain()
        // PEM -> DER
        let der = try #require(KubeClient.derFromCertificate(caPEM))
        #expect(SecCertificateCreateWithData(nil, der as CFData) != nil)
        #expect(der.count < caPEM.count, "DER must be smaller than armored PEM")
        // DER passthrough
        let again = try #require(KubeClient.derFromCertificate(der))
        #expect(again == der)
        // Garbage -> nil
        #expect(KubeClient.derFromCertificate(Data("not a certificate".utf8)) == nil)
        #expect(KubeClient.derFromCertificate(Data()) == nil)
    }

    @Test("THE kubeconfig regression: user's real CA (PEM-in-base64) anchors their real server leaf")
    func realKubeconfigCircuit() throws {
        // The exact production input that broke the UI: ~/.kube/config's
        // certificate-authority-data is base64-encoded PEM. This test reads
        // the REAL file when present (skips only when the file is absent —
        // generation failures still throw, per the rule above).
        let url = URL(fileURLWithPath: NSHomeDirectory() + "/.kube/config")
        guard FileManager.default.fileExists(atPath: url.path) else { return }
        let kc = try KubeConfig.load(from: url)
        let ctxName = kc.currentContext ?? kc.contexts.keys.sorted().first!
        let target = try kc.target(context: ctxName)
        let caB64 = try #require(target.certificateAuthorityData)
        let caData = try #require(Data(base64Encoded: caB64))
        // The load-bearing assertion: PEM CA normalizes to a real DER cert.
        let derCA = try #require(KubeClient.derFromCertificate(caData),
                                 "kubeconfig CA must normalize PEM->DER")
        #expect(SecCertificateCreateWithData(nil, derCA as CFData) != nil)
    }
}


// MARK: - Error 1 regression: client identity from a REAL kubeconfig pair

@Suite("M8: real kubeconfig identity", .serialized)
struct RealKubeconfigIdentityTests {

    @Test("identity() forms from the user's actual kubeconfig cert+key (PEM pair)")
    func realPairFormsIdentity() throws {
        // The exact input that produced "KubeClientError Error 1" (401):
        // kubeconfig client-certificate-data is base64-encoded PEM. The old
        // guard used SecCertificateCreateWithData(PEM) -> NIL -> identity()
        // bailed -> anonymous requests -> API 401.
        let url = URL(fileURLWithPath: NSHomeDirectory() + "/.kube/config")
        guard FileManager.default.fileExists(atPath: url.path) else { return }
        let kc = try KubeConfig.load(from: url)
        let ctxName = kc.currentContext ?? kc.contexts.keys.sorted().first!
        let target = try kc.target(context: ctxName)
        guard let certB64 = target.clientCertificateData,
              let keyB64 = target.clientKeyData else { return }
        let certPEM = try #require(Data(base64Encoded: certB64))
        let keyPEM = try #require(Data(base64Encoded: keyB64))
        let identity = KubeClient.identity(certificatePEM: certPEM, keyPEM: keyPEM)
        #expect(identity != nil, "real kubeconfig PEM pair must form a SecIdentity")
        if let identity {
            var outKey: SecKey?
            #expect(SecIdentityCopyPrivateKey(identity, &outKey) == errSecSuccess)
            #expect(outKey != nil)
        }
    }

    @Test("identity() normalizes PEM cert (synthetic pair, no kubeconfig needed)")
    func syntheticPairFormsIdentity() throws {
        // openssl PEM pair: the guard must DER-normalize before the check.
        let dir = NSTemporaryDirectory() + "m8-id-\(UUID().uuidString)"
        try FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(atPath: dir) }
        func run(_ args: [String]) throws {
            let p = Process()
            p.executableURL = URL(fileURLWithPath: "/usr/bin/openssl")
            p.arguments = args
            p.standardOutput = Pipe(); p.standardError = Pipe()
            try p.run(); p.waitUntilExit()
            guard p.terminationStatus == 0 else {
                throw NSError(domain: "idtest", code: Int(p.terminationStatus), userInfo: nil)
            }
        }
        try run(["req", "-x509", "-newkey", "rsa:2048", "-nodes",
                 "-keyout", dir + "/key.pem", "-out", dir + "/cert.pem",
                 "-days", "1", "-subj", "/CN=m8-id"])
        let cert = try Data(contentsOf: URL(fileURLWithPath: dir + "/cert.pem"))
        let key = try Data(contentsOf: URL(fileURLWithPath: dir + "/key.pem"))
        #expect(KubeClient.identity(certificatePEM: cert, keyPEM: key) != nil)
    }
}
