import Foundation
import Security

// MARK: - KubeClient (SPEC VH-10)
//
// Minimal GET-only Kubernetes API client with client-certificate auth.
// Zero dependencies: URLSession + Security.framework, nothing else.
//
// Design notes:
// - TLS is FAIL CLOSED: the kubeconfig's certificate-authority-data is
//   installed as the session trust anchor via a URLSessionDelegate. There is
//   no system-trust fallback — a kubeconfig without CA data cannot be used
//   (kubeadm/kiac always write one; anything else is a misconfiguration we
//   should surface, not silently work around).
// - Client identity: PEM cert + key are parsed into a SecIdentity at request
//   time and presented via the delegate's challenge handler. Key material
//   never leaves this process and is never logged (see KubeConfig's header).
// - Errors are typed so the watcher/Doctor can distinguish "cluster says
//   no" (api/forbidden — a real answer) from "cluster unreachable" (a blip
//   worth retrying; last-known-good applies).

public enum KubeClientError: Error, Equatable, CustomStringConvertible {
    /// The API server answered with a non-2xx status.
    case api(Int, String)
    /// 401/403 — credentials rejected or RBAC denies. Retrying won't help.
    case forbidden(String)
    /// Network-level failure (DNS, connect, TLS handshake). Worth retrying.
    case unreachable(String)
    /// No CA trust anchor available — refusing to connect (fail closed).
    case noTrustAnchor

    public var description: String {
        switch self {
        case .api(let status, let message): return "kubernetes API HTTP \(status): \(message)"
        case .forbidden(let message): return "kubernetes API denied: \(message)"
        case .unreachable(let why): return "kubernetes API unreachable: \(why)"
        case .noTrustAnchor: return "kubernetes API: no certificate-authority-data in kubeconfig — refusing to connect (TLS verification is fail-closed)"
        }
    }
}

/// Session delegate: pins the kubeconfig CA and presents the client identity.
/// One client per session; both material sets are immutable after init.
final class KubeSessionDelegate: NSObject, URLSessionDelegate, @unchecked Sendable {
    private let caDER: Data?          // DER-encoded CA cert(s), for trust evaluation
    private let identity: SecIdentity?

    init(caData: Data?, clientCertPEM: Data?, clientKeyPEM: Data?) {
        self.caDER = caData
        if let clientCertPEM, let clientKeyPEM {
            self.identity = KubeClient.identity(certificatePEM: clientCertPEM, keyPEM: clientKeyPEM)
        } else {
            self.identity = nil
        }
        super.init()
    }

    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        let method = challenge.protectionSpace.authenticationMethod

        // Client-certificate challenge (mTLS): the API server asked for OUR
        // cert. This is a SEPARATE challenge from server trust — bug fix
        // 2026-12-06 ("403 system:anonymous"): the delegate only handled the
        // server-trust challenge, so this one fell through to default handling
        // and the request went out with NO client identity. kubeconfig
        // client-certificate-data/key-data are the credential; present it here.
        if method == NSURLAuthenticationMethodClientCertificate {
            if let identity {
                completionHandler(.useCredential,
                                  URLCredential(identity: identity, certificates: nil, persistence: .forSession))
            } else {
                // No identity available: proceed anonymous; the API's typed
                // 403/401 names the cause (fail-visible, not fail-silent).
                completionHandler(.performDefaultHandling, nil)
            }
            return
        }

        guard method == NSURLAuthenticationMethodServerTrust,
              let serverTrust = challenge.protectionSpace.serverTrust else {
            completionHandler(.performDefaultHandling, nil)
            return
        }
        // Fail closed against the KUBECONFIG CA — not the system trust store.
        // (Bug fix 2026-12-06: evaluating against system anchors cancelled
        // every handshake for home-lab clusters whose CA lives only in the
        // kubeconfig, so namespace lookups silently returned nothing.)
        guard let caDER else {
            // No CA configured — the client refuses to connect upstream
            // (trustAnchorPresent), so this should be unreachable. Cancel.
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }
        guard let serverChain = SecTrustCopyCertificateChain(serverTrust) as? [SecCertificate],
              !serverChain.isEmpty else {
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }
        guard KubeClient.evaluate(serverChain: serverChain, caDER: caDER) else {
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }
        // Server trust validated against the kubeconfig CA: accept. The client
        // identity is presented in the client-certificate challenge above.
        completionHandler(.useCredential, URLCredential(trust: serverTrust))
    }
}

public struct KubeClient: Sendable {
    public let serverURL: URL
    private let session: URLSession
    private let delegate: KubeSessionDelegate?

    /// Production initializer from a resolved kubeconfig target.
    public init(target: KubeTarget) {
        self.serverURL = URL(string: target.server) ?? URL(fileURLWithPath: "/invalid")
        let caData: Data? = {
            if let b64 = target.certificateAuthorityData,
               let decoded = Data(base64Encoded: b64) { return decoded }
            if let b64 = target.certificateAuthorityData,
               let raw = b64.data(using: .utf8), b64.contains("-----BEGIN") { return raw }
            if let file = target.certificateAuthorityFile {
                return try? Data(contentsOf: URL(fileURLWithPath: KubeConfig.expandTilde(file)))
            }
            return nil
        }()
        let certPEM = Self.pemData(target.clientCertificateData, file: target.clientCertificateFile)
        let keyPEM = Self.pemData(target.clientKeyData, file: target.clientKeyFile)
        let delegate = KubeSessionDelegate(caData: caData, clientCertPEM: certPEM, clientKeyPEM: keyPEM)
        self.delegate = delegate
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 8
        config.timeoutIntervalForResource = 10
        config.waitsForConnectivity = false
        // Delegate-less default session when no CA is configured would be a
        // fail-open hole; the caller checks `trustAnchorPresent` and refuses.
        self.session = URLSession(configuration: config, delegate: delegate, delegateQueue: nil)
    }

    /// True when a CA trust anchor is configured. Callers MUST refuse to
    /// connect otherwise (fail-closed TLS).
    public var trustAnchorPresent: Bool { delegate?.hasTrustAnchor ?? false }

    /// Test/diagnostic initializer: explicit URL + injectable session
    /// (e.g. a URLProtocol stub) — no TLS handling involved.
    public init(serverURL: URL, session: URLSession) {
        self.serverURL = serverURL
        self.session = session
        self.delegate = nil
    }

    private static func pemData(_ inline: String?, file: String?) -> Data? {
        if let inline {
            if let data = Data(base64Encoded: inline) { return data }
            if inline.contains("-----BEGIN"), let data = inline.data(using: .utf8) { return data }
        }
        if let file {
            return try? Data(contentsOf: URL(fileURLWithPath: KubeConfig.expandTilde(file)))
        }
        return nil
    }

    /// GET a path on the API server; returns the decoded JSON object.
    public func get(_ path: String) async throws -> [String: Any] {
        let base = serverURL.absoluteString.hasSuffix("/") ? serverURL : serverURL.appendingPathComponent("")
        guard let url = URL(string: path, relativeTo: base) else {
            throw KubeClientError.unreachable("bad path \(path)")
        }
        var request = URLRequest(url: url)
        request.timeoutInterval = 8
        request.setValue("application/json", forHTTPHeaderField: "Accept")

        let data: Data
        let response: URLResponse
        do {
            (data, response) = try await session.data(for: request)
        } catch {
            throw KubeClientError.unreachable(error.localizedDescription)
        }

        guard let http = response as? HTTPURLResponse else {
            throw KubeClientError.unreachable("no HTTP response")
        }

        let message = Self.serverMessage(data)
        switch http.statusCode {
        case 200..<300:
            guard let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else {
                throw KubeClientError.api(http.statusCode, "response was not a JSON object")
            }
            return obj
        case 401, 403:
            throw KubeClientError.forbidden(message)
        default:
            throw KubeClientError.api(http.statusCode, message)
        }
    }

    /// Extract the API server's `{"message": "..."}` body text when present.
    static func serverMessage(_ data: Data) -> String {
        if let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
           let message = obj["message"] as? String {
            return message
        }
        if let text = String(data: data, encoding: .utf8), !text.isEmpty {
            return String(text.prefix(200))
        }
        return "(empty body)"
    }

    /// Normalize certificate data to DER. Security.framework's
    /// SecCertificateCreateWithData accepts DER ONLY — PEM returns nil
    /// (probe-verified 2026-12-06, including freshly-generated openssl PEM).
    /// kubeconfigs commonly base64-encode PEM text into
    /// certificate-authority-data / client-certificate-data, so this
    /// conversion is load-bearing: without it every CA anchor fails to
    /// construct and every TLS challenge gets cancelled ("unreachable").
    /// Passes DER through unchanged; strips PEM armor + base64-decodes PEM.
    static func derFromCertificate(_ data: Data) -> Data? {
        // Already DER? SecCertificateCreateWithData will tell us.
        if SecCertificateCreateWithData(nil, data as CFData) != nil { return data }
        guard let text = String(data: data, encoding: .utf8),
              text.contains("-----BEGIN") else { return nil }
        var inBody = false
        var b64 = ""
        for line in text.split(separator: "\n") {
            if line.hasPrefix("-----BEGIN") { inBody = true; continue }
            if line.hasPrefix("-----END") { break }
            if inBody { b64 += line.trimmingCharacters(in: .whitespaces) }
        }
        guard let der = Data(base64Encoded: b64),
              SecCertificateCreateWithData(nil, der as CFData) != nil else { return nil }
        return der
    }

    /// Evaluate a server certificate chain against a CA, anchored ONLY on
    /// that CA (system trust store ignored — fail closed). Pure + testable.
    ///
    /// Strategy: rebuild a trust from the server's presented chain, set the
    /// kubeconfig CA as the sole anchor, evaluate with basic X509 policy
    /// (cluster APIs are commonly addressed by IP; the CA anchor is the real
    /// trust boundary). Returns false on any failure — callers cancel.
    static func evaluate(serverChain: [SecCertificate], caDER: Data) -> Bool {
        // Accept PEM or DER for the CA anchor (kubeconfigs carry PEM-in-base64).
        guard let derCA = derFromCertificate(caDER),
              let caCert = SecCertificateCreateWithData(nil, derCA as CFData),
              !serverChain.isEmpty else { return false }
        var trust: SecTrust?
        let chainArray = serverChain as NSArray
        let policies = [SecPolicyCreateBasicX509()] as NSArray
        let createStatus = SecTrustCreateWithCertificates(chainArray, policies, &trust)
        guard createStatus == errSecSuccess, let trust else { return false }
        SecTrustSetAnchorCertificates(trust, [caCert] as NSArray)
        SecTrustSetAnchorCertificatesOnly(trust, true)
        var evalError: CFError?
        return SecTrustEvaluateWithError(trust, &evalError)
    }

    /// Build a SecIdentity from PEM cert + key.
    ///
    /// Path (all public APIs, runtime-verified 2026-12-06 against a real
    /// RSA cert + PKCS#8 key):
    ///   1. Concatenate cert PEM + key PEM into a PEM sequence.
    ///   2. SecItemImport(.formatPEMSequence, .itemTypePrivateKey) returns
    ///      BOTH items — a SecCertificate and a SecKey.
    ///   3. SecIdentityCreate(nil, cert, key).
    ///
    /// A lone PEM key is NOT importable (errSecUnknownFormat -25257); the
    /// sequence is what SecItemImport wants. When only one material is
    /// supplied we synthesize the other as empty so the sequence shape holds
    /// and import fails cleanly to nil.
    ///
    /// Returns nil on any failure — callers treat nil as "no client identity"
    /// and proceed anonymously (the API server answers 401/403, surfaced
    /// typed). Garbage input must never trap (tested).
    static func identity(certificatePEM: Data, keyPEM: Data) -> SecIdentity? {
        guard !certificatePEM.isEmpty, !keyPEM.isEmpty else { return nil }
        // bug fix 2026-12-06 ("KubeClientError Error 1"): the guard cert must
        // be DER — SecCertificateCreateWithData is DER-only and kubeconfigs
        // carry PEM. The un-normalized PEM made this guard bail, identity()
        // returned nil, requests went ANONYMOUS, and the API answered 401.
        // The sequence import below still gets the original PEM+PEM shape
        // (probe-verified working); only the guard is normalized.
        guard let guardDER = derFromCertificate(certificatePEM),
              SecCertificateCreateWithData(nil, guardDER as CFData) != nil else { return nil }
        let sequence = certificatePEM + keyPEM
        var format: SecExternalFormat = .formatPEMSequence
        var itemType: SecExternalItemType = .itemTypePrivateKey
        var items: CFArray?
        let status = sequence.withUnsafeBytes { (raw: UnsafeRawBufferPointer) -> OSStatus in
            guard let base = raw.baseAddress else { return errSecParam }
            // CFDataCreate (copy), NOT ...BytesNoCopy: SecItemImport retains
            // the buffer past this closure's scope; a no-copy view would dangle
            // and crash (probe-verified 2026-12-06, signal 6 on garbage input).
            let cf = CFDataCreate(nil, base.assumingMemoryBound(to: UInt8.self), raw.count)
            guard let cf else { return errSecParam }
            return SecItemImport(cf, nil, &format, &itemType, [], nil, nil, &items)
        }
        guard status == errSecSuccess, let items, let arr = items as? [AnyObject] else { return nil }
        var cert: SecCertificate?
        var key: SecKey?
        for object in arr {
            if CFGetTypeID(object) == SecCertificateGetTypeID() {
                cert = unsafeBitCast(object, to: SecCertificate.self)
            } else if CFGetTypeID(object) == SecKeyGetTypeID() {
                key = unsafeBitCast(object, to: SecKey.self)
            }
        }
        guard let cert, let key else { return nil }
        return SecIdentityCreate(nil, cert, key)
    }
}

private extension KubeSessionDelegate {
    var hasTrustAnchor: Bool { caDER != nil }
}