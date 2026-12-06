import Testing
import Foundation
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