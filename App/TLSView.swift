import SwiftUI
import MacGatewayCore

/// TLS / Let's Encrypt settings (SPEC §5, TLS-1..TLS-6).
///
/// M3 scope: ACME account (email + production/staging CA), DNS provider
/// credentials for DNS-01, and per-listener TLS mode. Certificate *status*
/// (expiry, renewal results) is surfaced via the Problems panel from Caddy's
/// own ACME log lines (CF-6); a dedicated cert browser is a follow-up.
struct TLSView: View {
    @Bindable var model: GatewayAppModel

    @State private var email = ""
    @State private var useStaging = false
    @State private var providerKind: DNSProviderKind = .cloudflare
    @State private var token = ""
    @State private var accessKey = ""
    @State private var secretKey = ""
    @State private var region = ""
    @State private var loaded = false

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                Text("TLS & Let's Encrypt").font(.largeTitle.bold())
                Text("Automatic certificates via ACME. Wildcard hosts require a DNS-01 challenge, which needs a DNS provider — the same credential powers DDNS in a later milestone.")
                    .font(.callout)
                    .foregroundStyle(.secondary)

                acmeCard
                dnsProviderCard
                listenerTLSCard

                if !model.problems.isEmpty {
                    Card(title: "Problems") {
                        VStack(alignment: .leading, spacing: 6) {
                            ForEach(model.problems, id: \.self) { p in
                                Label(p, systemImage: "exclamationmark.triangle.fill")
                                    .foregroundStyle(.orange).font(.callout)
                            }
                        }
                    }
                }
            }
            .padding(20)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .onAppear(perform: load)
    }

    private var acmeCard: some View {
        Card(title: "ACME account") {
            VStack(alignment: .leading, spacing: 10) {
                TextField("Account email", text: $email)
                    .textFieldStyle(.roundedBorder)
                Toggle("Use Let's Encrypt staging (avoids rate limits while testing)", isOn: $useStaging)
                    .font(.callout)
                Button("Save ACME settings") { commitACME() }
                    .disabled(email.trimmingCharacters(in: .whitespaces).isEmpty)
            }
        }
    }

    private var dnsProviderCard: some View {
        Card(title: "DNS provider (for DNS-01 / wildcards)") {
            VStack(alignment: .leading, spacing: 10) {
                Picker("Provider", selection: $providerKind) {
                    ForEach(DNSProviderKind.allCases, id: \.self) { k in
                        Text(k.rawValue.capitalized).tag(k)
                    }
                }
                .pickerStyle(.segmented)

                // A-7: show whether a secret is already in the keychain.
                let tokenKey = "dns.\(providerKind.rawValue).token"
                if model.hasSecret(forKey: tokenKey) {
                    Label("Token stored in keychain", systemImage: "checkmark.seal.fill")
                        .foregroundStyle(.green).font(.callout)
                }

                switch providerKind {
                case .cloudflare, .desec:
                    SecureField(providerKind == .cloudflare ? "API token" : "Token", text: $token)
                        .textFieldStyle(.roundedBorder)
                    Button("Save token to keychain") {
                        if let err = model.setDNSProviderToken(token) {
                            model.reportProblem(err)
                        } else {
                            token = ""
                        }
                    }
                    .disabled(token.isEmpty)
                case .route53:
                    TextField("Access key ID", text: $accessKey).textFieldStyle(.roundedBorder)
                    SecureField("Secret access key", text: $secretKey).textFieldStyle(.roundedBorder)
                    TextField("Region (optional)", text: $region).textFieldStyle(.roundedBorder)
                    Button("Save keypair to keychain") {
                        if let err = model.setRoute53Credentials(
                            accessKeyID: accessKey, secretAccessKey: secretKey, region: region) {
                            model.reportProblem(err)
                        } else {
                            accessKey = ""; secretKey = ""
                        }
                    }
                    .disabled(accessKey.isEmpty || secretKey.isEmpty)
                }
                Text("Tokens and keys are stored in your login keychain, never in the config file.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
    }

    private var listenerTLSCard: some View {
        Card(title: "Listener TLS modes") {
            VStack(alignment: .leading, spacing: 10) {
                if model.config.listeners.isEmpty {
                    Text("No listeners yet — add one in Listeners & Routes.")
                        .foregroundStyle(.secondary)
                }
                ForEach(model.config.listeners) { listener in
                    HStack {
                        // Explicit decimal formatting: string-interpolating an Int
                        // uses locale grouping (19090 -> "19,090").
                        Text(":" + String(listener.port, radix: 10)).font(.callout.monospaced())
                        Spacer()
                        Picker("", selection: Binding(
                            get: { listener.tlsMode ?? .plainHTTP },
                            set: { model.setListenerTLSMode(listener.id, mode: $0) })) {
                            Text("Plain HTTP").tag(ListenerTLSMode.plainHTTP)
                            Text("HTTPS (automatic)").tag(ListenerTLSMode.automaticHTTPS)
                            Text("HTTPS (manual cert)").tag(ListenerTLSMode.manualHTTPS)
                        }
                        .labelsHidden()
                        .frame(width: 200)
                    }
                }
                Text("Automatic HTTPS needs at least one vhost with a real hostname and a saved ACME email. Wildcard hosts (…​.example.com) force DNS-01.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
    }

    // MARK: - Load / commit

    private func load() {
        guard !loaded else { return }
        loaded = true
        if let acme = model.config.acme {
            email = acme.email
            useStaging = acme.caURL == ACMEConfig.letsEncryptStaging
        }
        if let p = model.config.dnsProvider {
            providerKind = p.kind
            // A-7: secrets are in the keychain; fields start empty unless a
            // legacy inline value exists (migration handles those on launch).
            token = p.token
            accessKey = p.accessKeyID ?? ""
            secretKey = p.secretAccessKey ?? ""
            region = p.region ?? ""
        }
    }

    private func commitACME() {
        model.updateACME(ACMEConfig(
            email: email.trimmingCharacters(in: .whitespaces),
            caURL: useStaging ? ACMEConfig.letsEncryptStaging : ACMEConfig.letsEncryptProduction))
    }
}