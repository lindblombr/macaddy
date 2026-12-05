import Foundation

/// M4: Authentication model (SPEC §4.4, A-1..A-7).
///
/// Backed by the `security` app module (caddy-security v1.8.1), compiled
/// into the pinned runtime. Shapes probe-verified against the real binary
/// 2026-12-05 via `caddy adapt` + `caddy validate`:
///
/// - apps.security.config.identity_providers[]: {name, kind: "oauth",
///   params: {realm, driver, client_id, client_secret, metadata_url,
///   scopes[], response_type, required_token_fields, login_icon, ...}}
///   Generic OIDC (Apple + any spec provider) is discovery-driven: ONLY
///   metadata_url is required beyond credentials — endpoints are derived.
///   `driver google` is the built-in shortcut for Google.
/// - apps.security.config.authentication_portals[]: {name, ui, cookie_config,
///   identity_providers[ids], crypto_key_store_config{...}, ...}
/// - apps.security.config.authorization_policies[]: {name, auth_url_path,
///   access_list_rules[{conditions[], action}], bypass_configs[{match_type,
///   uri}], allowed_token_sources[], ...}
/// - Route gate: {"handler": "authenticator", "portal_name": <PORTAL name>,
///   "route_matcher": "*"} — NOTE portal_name references the PORTAL, not the
///   policy (the Caddyfile adapter wires it wrong; we render it correctly).
/// - validate provisions modules but does NOT contact IdPs → safe dry-run.

// MARK: - Identity providers

public enum IdentityProviderDriver: String, Codable, Sendable, CaseIterable {
    /// Built-in Google driver (base URLs + metadata preset by the plugin).
    case google
    /// Generic OIDC via discovery metadata_url (Apple, Keycloak, Pocket ID, …).
    case generic
}

public struct IdentityProvider: Codable, Sendable, Identifiable, Equatable {
    public var id: UUID
    /// Provider key used in portals/policies (e.g. "google", "apple").
    public var name: String
    public var driver: IdentityProviderDriver
    public var clientID: String
    /// OAuth client secret. When `clientSecretKeyRef` is set (keychain mode,
    /// A-7), this is EMPTY on disk and the real secret is resolved from the
    /// keychain at render time.
    public var clientSecret: String
    /// Keychain account key for the client secret (nil = legacy inline).
    public var clientSecretKeyRef: String?
    /// Required for generic: the OIDC discovery document URL, e.g.
    /// https://appleid.apple.com/.well-known/openid-configuration
    public var metadataURL: String?
    public var scopes: [String]
    /// Optional realm override (defaults to name).
    public var realm: String?

    public init(id: UUID = UUID(), name: String, driver: IdentityProviderDriver,
                clientID: String, clientSecret: String, metadataURL: String? = nil,
                scopes: [String] = ["openid", "email", "profile"], realm: String? = nil) {
        self.id = id
        self.name = name
        self.driver = driver
        self.clientID = clientID
        self.clientSecret = clientSecret
        self.metadataURL = metadataURL
        self.scopes = scopes
        self.realm = realm
    }

    /// Keychain-mode construction: secret lives in the keychain under `key`.
    public static func keychainMode(id: UUID = UUID(), name: String,
                                    driver: IdentityProviderDriver,
                                    clientID: String, clientSecretKey: String,
                                    metadataURL: String? = nil,
                                    scopes: [String] = ["openid", "email", "profile"],
                                    realm: String? = nil) -> IdentityProvider {
        var p = IdentityProvider(id: id, name: name, driver: driver,
                                clientID: clientID, clientSecret: "",
                                metadataURL: metadataURL, scopes: scopes, realm: realm)
        p.clientSecretKeyRef = clientSecretKey
        return p
    }

    /// Resolve the effective client secret: keychain value when a ref exists,
    /// else the inline value.
    public func resolveClientSecret(from store: (any SecretStore)?) throws -> String {
        if let key = clientSecretKeyRef {
            guard let store else { throw SecretResolutionError.storeUnavailable }
            guard let value = try store.get(forKey: key), !value.isEmpty else {
                throw SecretResolutionError.missing(key)
            }
            return value
        }
        return clientSecret
    }

    /// Apple Sign In preset (A-1): generic driver + Apple discovery URL.
    public static func applePreset(name: String = "apple", clientID: String, clientSecret: String) -> IdentityProvider {
        IdentityProvider(name: name, driver: .generic, clientID: clientID, clientSecret: clientSecret,
                         metadataURL: "https://appleid.apple.com/.well-known/openid-configuration",
                         scopes: ["openid", "email", "name"])
    }

    /// Google preset (A-1).
    public static func googlePreset(name: String = "google", clientID: String, clientSecret: String) -> IdentityProvider {
        IdentityProvider(name: name, driver: .google, clientID: clientID, clientSecret: clientSecret)
    }

    private enum CodingKeys: String, CodingKey {
        case id, name, driver, clientID, clientSecret, clientSecretKeyRef, metadataURL, scopes, realm
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(UUID.self, forKey: .id)
        name = try c.decode(String.self, forKey: .name)
        driver = try c.decode(IdentityProviderDriver.self, forKey: .driver)
        clientID = try c.decode(String.self, forKey: .clientID)
        clientSecret = try c.decode(String.self, forKey: .clientSecret)
        clientSecretKeyRef = try c.decodeIfPresent(String.self, forKey: .clientSecretKeyRef)
        metadataURL = try c.decodeIfPresent(String.self, forKey: .metadataURL)
        scopes = try c.decodeIfPresent([String].self, forKey: .scopes) ?? ["openid", "email", "profile"]
        realm = try c.decodeIfPresent(String.self, forKey: .realm)
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(id, forKey: .id)
        try c.encode(name, forKey: .name)
        try c.encode(driver, forKey: .driver)
        try c.encode(clientID, forKey: .clientID)
        try c.encode(clientSecret, forKey: .clientSecret)
        try c.encodeIfPresent(clientSecretKeyRef, forKey: .clientSecretKeyRef)
        try c.encodeIfPresent(metadataURL, forKey: .metadataURL)
        try c.encode(scopes, forKey: .scopes)
        try c.encodeIfPresent(realm, forKey: .realm)
    }
}

// MARK: - Portal

/// The login portal users hit (SPEC A-3/A-4). One portal per gateway in M4.
public struct AuthPortal: Codable, Sendable, Equatable {
    public var name: String
    /// Identity provider names enabled on this portal.
    public var providerNames: [String]
    /// Session token lifetime, seconds (SPEC A-4).
    public var tokenLifetimeSeconds: Int
    /// Base64-encoded signing key. Generated on first use if nil.
    public var signingKeyBase64: String?

    public init(name: String = "gateway-portal", providerNames: [String] = [],
                tokenLifetimeSeconds: Int = 900, signingKeyBase64: String? = nil) {
        self.name = name
        self.providerNames = providerNames
        self.tokenLifetimeSeconds = tokenLifetimeSeconds
        self.signingKeyBase64 = signingKeyBase64
    }
}

// MARK: - Policy

/// Who may pass the gate (SPEC A-3/A-5). Per-route in the model via
/// Route.authPolicy; one shared policy object rendered per distinct config.
public struct AuthPolicy: Codable, Sendable, Equatable {
    public var name: String
    /// Login redirect path shown to unauthenticated users.
    public var authURLPath: String
    /// Paths that bypass auth entirely (health checks, static assets).
    public var bypassPrefixes: [String]
    /// Require a specific role (A-5). Empty = any authenticated user.
    public var requiredRole: String?
    /// API routes return 401 instead of redirecting (A-3 browser-vs-API split).
    public var apiMode: Bool

    public init(name: String = "gateway-policy", authURLPath: String = "/login",
                bypassPrefixes: [String] = [], requiredRole: String? = nil, apiMode: Bool = false) {
        self.name = name
        self.authURLPath = authURLPath
        self.bypassPrefixes = bypassPrefixes
        self.requiredRole = requiredRole
        self.apiMode = apiMode
    }
}

// MARK: - Per-route auth requirement

/// What a route demands (SPEC A-3). Attached to Route.auth.
public enum RouteAuth: Codable, Sendable, Equatable {
    /// No authentication.
    case none
    /// Browser flow: redirect to portal login.
    case portal
    /// API flow: 401 for unauthenticated (token/header accepted).
    case api
}

// MARK: - Gateway-level auth settings

public struct AuthSettings: Codable, Sendable, Equatable {
    public var portal: AuthPortal
    public var policy: AuthPolicy
    public var providers: [IdentityProvider]

    public init(portal: AuthPortal = AuthPortal(), policy: AuthPolicy = AuthPolicy(),
                providers: [IdentityProvider] = []) {
        self.portal = portal
        self.policy = policy
        self.providers = providers
    }

    public var isEnabled: Bool {
        // Auth counts as configured when EITHER half exists. A half-configured
        // state (providers but no portal wiring, or vice versa) is a
        // misconfiguration the renderer rejects with a specific error —
        // silently treating it as "disabled" would hide the mistake.
        !(providers.isEmpty && portal.providerNames.isEmpty)
    }
}