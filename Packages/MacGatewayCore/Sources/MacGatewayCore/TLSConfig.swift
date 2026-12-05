import Foundation

/// M3: TLS configuration (SPEC §5).
///
/// Render shapes probe-verified against Caddy 2.11.9 on 2026-12-05:
/// - ACME automation: apps.tls.automation.policies[] with subjects + issuers
///   (issuer: {module: "acme", email, ca?, challenges?})
/// - DNS-01: issuer.challenges.dns.provider.{name, token|access_key_id+secret_access_key}
/// - Manual certs: apps.tls.certificates.load_files[] + server
///   tls_connection_policies[] with certificate_selection.any_tag
/// - `caddy validate` NEVER touches the network (probed: 0.05s with ACME
///   configs) — but it DOES provision modules, so DNS-01 configs require a
///   non-empty token and manual-cert configs require the files to exist.
/// - Explicit-port servers work with automation policies both with and
///   without automatic_https.disable (probed: both VALID).

// MARK: - ACME

/// ACME account + CA settings (global, SPEC TLS-1/TLS-4/TLS-5).
public struct ACMEConfig: Codable, Sendable, Equatable {
    /// Account email. Required by Caddy when automation policies exist.
    public var email: String
    /// CA directory URL. Default = Let's Encrypt production; staging for tests.
    public var caURL: String
    /// Challenge type preference per vhost: "http01" or "dns01".
    /// Empty/nil = Caddy default (http-01, tls-alpn-01).
    public var preferredChallenge: String?

    public static let letsEncryptProduction = "https://acme-v02.api.letsencrypt.org/directory"
    public static let letsEncryptStaging = "https://acme-staging-v02.api.letsencrypt.org/directory"

    public init(email: String = "", caURL: String = letsEncryptProduction,
                preferredChallenge: String? = nil) {
        self.email = email
        self.caURL = caURL
        self.preferredChallenge = preferredChallenge
    }
}

/// DNS provider credentials for DNS-01 challenges (SPEC TLS-2, DDNS reuse).
/// The same credential powers mac-gateway's DDNS client (M6) — one onboard,
/// two jobs.
public enum DNSProviderKind: String, Codable, Sendable, CaseIterable {
    case cloudflare
    case desec
    case route53
}

public struct DNSProviderConfig: Codable, Sendable, Equatable {
    public var kind: DNSProviderKind
    /// Cloudflare API token / deSEC token.
    public var token: String
    /// Route53 only.
    public var accessKeyID: String?
    public var secretAccessKey: String?
    /// Route53 region (default us-east-1).
    public var region: String?

    public init(kind: DNSProviderKind, token: String = "",
                accessKeyID: String? = nil, secretAccessKey: String? = nil,
                region: String? = nil) {
        self.kind = kind
        self.token = token
        self.accessKeyID = accessKeyID
        self.secretAccessKey = secretAccessKey
        self.region = region
    }
}

// MARK: - Per-vhost TLS

/// How a vhost gets its certificate (SPEC TLS-1..TLS-3).
public enum TLSCertificateMode: String, Codable, Sendable, CaseIterable {
    /// Automatic via ACME (Let's Encrypt or configured CA).
    case automatic
    /// User-supplied cert/key files (SPEC TLS-3 manual mode).
    case manual
    /// No TLS — the listener stays plain HTTP.
    case none
}

/// Per-vhost TLS settings. Hosts must be resolvable for ACME issuance to
/// succeed (the app surfaces ACME errors via the Problems panel, CF-6).
public struct VHostTLS: Codable, Sendable, Equatable {
    public var mode: TLSCertificateMode
    /// Manual mode only: PEM cert chain + key file paths.
    public var certFile: String?
    public var keyFile: String?
    /// Force DNS-01 for this vhost (wildcards require it; works behind NAT
    /// with zero open ports — SPEC TLS-2).
    public var forceDNS01: Bool?
    /// mTLS (SPEC TLS-6): client CA file + require mode. M3 lands the render
    /// shape; the UI surface is a follow-up.
    public var clientCAFile: String?
    /// require | verify | request | require_and_verify (Caddy client_auth modes)
    public var clientAuthMode: String?

    public init(mode: TLSCertificateMode = .automatic,
                certFile: String? = nil, keyFile: String? = nil,
                forceDNS01: Bool? = nil,
                clientCAFile: String? = nil, clientAuthMode: String? = nil) {
        self.mode = mode
        self.certFile = certFile
        self.keyFile = keyFile
        self.forceDNS01 = forceDNS01
        self.clientCAFile = clientCAFile
        self.clientAuthMode = clientAuthMode
    }

    public static let none = VHostTLS(mode: .none)
    public static let automatic = VHostTLS(mode: .automatic)
}

// VHost carries per-vhost TLS. Field added in GatewayConfig.swift (VHost.tls).

/// Listener-level TLS mode (SPEC L-3).
public enum ListenerTLSMode: String, Codable, Sendable, CaseIterable {
    /// Plain HTTP only (M1 behavior; nil also means this for back-compat).
    case plainHTTP
    /// HTTPS with automatic certificates (ACME). All vhosts on this listener
    /// participate; Caddy binds one protocol per port.
    case automaticHTTPS
    /// HTTPS with a single manual certificate for the whole listener.
    case manualHTTPS
}