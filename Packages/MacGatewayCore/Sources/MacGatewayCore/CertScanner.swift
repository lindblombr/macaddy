import Foundation
import Security

/// M7: scan the app's certs dir for issued ACME certificates and report
/// their expiry dates (SPEC OC-3, M3 cert expiry browser groundwork).
///
/// Caddy's file_system storage module stores issued certs as PEM files under
/// the certs root. We walk the dir, decode each PEM→DER, and read the
/// "Not Valid After" field via SecCertificateCopyValues (probe-verified
/// 2026-12-05: returns seconds since 2001-01-01, which is exactly Swift's
/// Date reference date).
public struct CertScanner: Sendable {

    public struct CertInfo: Sendable, Equatable {
        public let hostname: String
        public let expiryDate: Date
        public let filePath: URL

        public init(hostname: String, expiryDate: Date, filePath: URL) {
            self.hostname = hostname
            self.expiryDate = expiryDate
            self.filePath = filePath
        }
    }

    public init() {}

    /// Walk `certsRoot` for .crt/.pem files, parse each, return hostname→expiry.
    /// Hostname is derived from the parent directory name (Caddy's storage
    /// layout: certs/acme/<ca>/sites/<hostname>/<hostname>.crt) or the file
    /// stem as a fallback.
    public func scanCerts(certsRoot: URL) -> [String: Date] {
        var result: [String: Date] = [:]
        let fm = FileManager.default
        guard let enumerator = fm.enumerator(at: certsRoot,
                                             includingPropertiesForKeys: [.isRegularFileKey],
                                             options: [.skipsHiddenFiles]) else {
            return result
        }
        for case let url as URL in enumerator {
            let ext = url.pathExtension.lowercased()
            guard ext == "crt" || ext == "pem" else { continue }
            // Skip private keys and account keys.
            let name = url.lastPathComponent.lowercased()
            if name.contains(".key") || name.contains("account") { continue }
            guard let expiry = parseExpiry(from: url) else { continue }
            let hostname = hostnameFromPath(url, certsRoot: certsRoot)
            result[hostname] = expiry
        }
        return result
    }

    /// Parse a PEM cert file and return its "Not Valid After" date.
    ///
    /// Probe-verified 2026-12-05: SecCertificateCopyValues keys the validity
    /// fields as "2.16.840.1.113741.2.1.1.1.6" (Not Valid Before) and
    /// "2.16.840.1.113741.2.1.1.1.7" (Not Valid After); values are NSNumbers
    /// of seconds since 2001-01-01 — exactly Swift's Date reference date.
    public func parseExpiry(from url: URL) -> Date? {
        guard let pemData = try? Data(contentsOf: url) else { return nil }
        guard let derData = pemToDER(pemData) else { return nil }
        guard let cert = SecCertificateCreateWithData(nil, derData as CFData) else { return nil }

        var err: Unmanaged<CFError>?
        guard let values = SecCertificateCopyValues(cert, nil, &err) as? [String: Any],
              let nva = values["2.16.840.1.113741.2.1.1.1.7"] as? [String: Any],
              let seconds = nva["value"] as? NSNumber
        else { return nil }
        return Date(timeIntervalSinceReferenceDate: seconds.doubleValue)
    }

    /// Extract DER from PEM data (strip BEGIN/END markers, base64-decode).
    private func pemToDER(_ pem: Data) -> Data? {
        guard let text = String(data: pem, encoding: .utf8) else { return nil }
        let b64 = text
            .components(separatedBy: "-----BEGIN CERTIFICATE-----").dropFirst()
            .first { !$0.isEmpty }
            .map { $0.components(separatedBy: "-----END CERTIFICATE-----").first ?? "" }
            .map { $0.components(separatedBy: CharacterSet.whitespacesAndNewlines).joined() }
        guard let b64, let der = Data(base64Encoded: b64) else { return nil }
        return der
    }

    /// Derive hostname from the cert file path. Caddy stores certs under
    /// certs/acme/<ca>/sites/<hostname>/<hostname>.crt; fall back to the
    /// file stem.
    private func hostnameFromPath(_ url: URL, certsRoot: URL) -> String {
        let parts = url.pathComponents
        // Look for a "sites" component; the next one is the hostname.
        if let sitesIdx = parts.firstIndex(of: "sites"), sitesIdx + 1 < parts.count {
            return parts[sitesIdx + 1]
        }
        // Fallback: file stem without extension.
        return url.deletingPathExtension().lastPathComponent
    }
}