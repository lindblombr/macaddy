import SwiftUI
import MacGatewayCore

/// Authentication settings (SPEC §4.4, A-1..A-7).
///
/// M4: OIDC/OAuth2 providers (Google driver, Apple preset, generic OIDC via
/// discovery URL), portal wiring, and policy knobs. Per-route gating lives in
/// the route Features sheet. Client secrets render into the Caddy config at
/// apply time; Keychain-backed secret storage is the documented follow-up (A-7).
struct AuthenticationView: View {
    @Bindable var model: GatewayAppModel

    // Provider form
    @State private var providerName = ""
    @State private var providerPreset: ProviderPreset = .google
    @State private var clientID = ""
    @State private var clientSecret = ""
    @State private var metadataURL = ""
    @State private var loaded = false
    /// Digits-only draft for the session lifetime field (no locale commas).
    @State private var lifetimeDraft: String = "900"

    enum ProviderPreset: String, CaseIterable {
        case google = "Google"
        case apple = "Apple (Sign in with Apple)"
        case generic = "Generic OIDC / OAuth2"

        var needsMetadata: Bool { self == .generic }
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                Text("Authentication").font(.largeTitle.bold())
                Text("OIDC/OAuth2 front-door for your routes. Unauthenticated browsers are redirected to the login portal; routes can opt out individually in their Features sheet.")
                    .font(.callout)
                    .foregroundStyle(.secondary)

                providersCard
                portalCard
                policyCard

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

    // MARK: - Providers

    private var providersCard: some View {
        Card(title: "Identity providers") {
            VStack(alignment: .leading, spacing: 10) {
                let providers = model.config.auth?.providers ?? []
                if providers.isEmpty {
                    Text("No providers yet.")
                        .foregroundStyle(.secondary).font(.callout)
                }
                ForEach(providers) { provider in
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(provider.name).font(.headline)
                            Text("\(provider.driver.rawValue) · \(provider.clientID)")
                                .font(.caption).foregroundStyle(.secondary)
                        }
                        Spacer()
                        Button("Remove") { model.removeAuthProvider(provider.id) }
                            .font(.callout)
                    }
                    .padding(8)
                    .background(.quaternary.opacity(0.25), in: RoundedRectangle(cornerRadius: 6))
                }

                Divider()

                Picker("Add provider", selection: $providerPreset) {
                    ForEach(ProviderPreset.allCases, id: \.self) { p in
                        Text(p.rawValue).tag(p)
                    }
                }
                .pickerStyle(.segmented)
                .labelsHidden()

                TextField("Provider name (e.g. google, apple, workdog)", text: $providerName)
                    .textFieldStyle(.roundedBorder)
                TextField("Client ID", text: $clientID)
                    .textFieldStyle(.roundedBorder)
                SecureField("Client secret", text: $clientSecret)
                    .textFieldStyle(.roundedBorder)
                if providerPreset.needsMetadata {
                    TextField("OIDC discovery URL (…/.well-known/openid-configuration)", text: $metadataURL)
                        .textFieldStyle(.roundedBorder)
                }
                Button("Add provider") { addProvider() }
                    .disabled(providerName.isEmpty || clientID.isEmpty || clientSecret.isEmpty
                              || (providerPreset.needsMetadata && metadataURL.isEmpty))
            }
        }
    }

    // MARK: - Portal

    private var portalCard: some View {
        Card(title: "Login portal") {
            VStack(alignment: .leading, spacing: 10) {
                let auth = model.config.auth
                let providers = auth?.providers ?? []
                let enabled = auth?.portal.providerNames ?? []

                if providers.isEmpty {
                    Text("Add a provider first.")
                        .foregroundStyle(.secondary).font(.callout)
                } else {
                    ForEach(providers) { provider in
                        Toggle(isOn: Binding(
                            get: { enabled.contains(provider.name) },
                            set: { on in model.togglePortalProvider(provider.name, enabled: on) })) {
                            Text(provider.name)
                        }
                    }
                }

                HStack {
                    Text("Session lifetime")
                    Spacer()
                    // Digits only — no locale thousands separators (commas).
                    TextField("seconds", text: Binding(
                        get: { lifetimeDraft },
                        set: { lifetimeDraft = String($0.filter(\.isNumber).prefix(6)) }))
                        .frame(width: 90)
                        .textFieldStyle(.roundedBorder)
                        .monospacedDigit()
                        .onSubmit {
                            if let v = Int(lifetimeDraft) { model.updateTokenLifetime(v) }
                        }
                        .onChange(of: auth?.portal.tokenLifetimeSeconds ?? 900) { _, v in
                            lifetimeDraft = String(v)
                        }
                    Text("sec").foregroundStyle(.secondary)
                }
                .font(.callout)
            }
        }
    }

    // MARK: - Policy

    private var policyCard: some View {
        Card(title: "Authorization policy") {
            VStack(alignment: .leading, spacing: 10) {
                HStack {
                    Text("Login path")
                    Spacer()
                    TextField("/login", text: Binding(
                        get: { model.config.auth?.policy.authURLPath ?? "/login" },
                        set: { model.updateAuthURLPath($0) }))
                        .frame(width: 160)
                        .textFieldStyle(.roundedBorder)
                }
                .font(.callout)

                HStack {
                    Text("Required role (blank = any authenticated user)")
                    Spacer()
                    TextField("authp/user", text: Binding(
                        get: { model.config.auth?.policy.requiredRole ?? "" },
                        set: { model.updateRequiredRole($0.isEmpty ? nil : $0) }))
                        .frame(width: 160)
                        .textFieldStyle(.roundedBorder)
                }
                .font(.callout)

                Text("Bypass paths: \(model.config.auth?.policy.bypassPrefixes.joined(separator: ", ") ?? "—"). The /caddy-security/* paths are always bypassed by the plugin itself.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
    }

    // MARK: - Actions

    private func load() {
        guard !loaded else { return }
        loaded = true
        if model.config.auth == nil {
            model.ensureAuthSettings()
        }
    }

    private func addProvider() {
        // A-7: the provider is added WITHOUT its secret in the model; the
        // secret goes straight to the keychain and the model carries a ref.
        let provider: IdentityProvider
        switch providerPreset {
        case .google:
            provider = .googlePreset(name: providerName, clientID: clientID, clientSecret: "")
        case .apple:
            provider = .applePreset(name: providerName, clientID: clientID, clientSecret: "")
        case .generic:
            provider = IdentityProvider(name: providerName, driver: .generic,
                                        clientID: clientID, clientSecret: "",
                                        metadataURL: metadataURL)
        }
        model.addAuthProvider(provider)
        if let err = model.setProviderClientSecret(clientSecret, for: providerName) {
            model.reportProblem(err)
        }
        providerName = ""; clientID = ""; clientSecret = ""; metadataURL = ""
    }
}