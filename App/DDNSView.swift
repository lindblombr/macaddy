import SwiftUI
import MacGatewayCore

/// DDNS settings (SPEC §6, M6). Keeps a DNS record pointed at this machine's
/// current public IP. Uses the same DNS provider credentials as TLS DNS-01
/// (one onboarding, two jobs). Data-path policy §12.6: control path only —
/// traffic still goes direct to your IP via your own port-forward.
struct DDNSView: View {
    @Bindable var model: GatewayAppModel
    @State private var hostname = ""
    @State private var recordType: DDNSConfig.RecordType = .a
    @State private var pollInterval: Int = 60
    /// Digits-only draft for the poll interval field (no locale commas).
    @State private var pollDraft: String = "60"
    @State private var enabled = false
    @State private var loaded = false
    @State private var lastStatus: String?

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                Text("Dynamic DNS").font(.largeTitle.bold())
                Text("Keeps a DNS record pointed at this machine's current public IP. Your router's port-forward then delivers traffic directly to the gateway — no third-party relay involved.")
                    .font(.callout)
                    .foregroundStyle(.secondary)

                providerStatusCard
                ddnsCard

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

    private var providerStatusCard: some View {
        Card(title: "DNS provider") {
            if let provider = model.config.dnsProvider {
                Label("\(provider.kind.rawValue.capitalized) credentials configured",
                      systemImage: "checkmark.circle.fill")
                    .foregroundStyle(.green).font(.callout)
                Text("Shared with TLS DNS-01 challenges. If you haven't set these up yet, do so in the TLS panel first.")
                    .font(.caption).foregroundStyle(.secondary)
            } else {
                Label("No DNS provider configured", systemImage: "exclamationmark.triangle.fill")
                    .foregroundStyle(.orange).font(.callout)
                Text("DDNS needs provider credentials. Configure them in the TLS panel (DNS provider section) first.")
                    .font(.caption).foregroundStyle(.secondary)
            }
        }
    }

    private var ddnsCard: some View {
        Card(title: "Record") {
            VStack(alignment: .leading, spacing: 10) {
                Toggle("Enable DDNS", isOn: $enabled)

                TextField("Hostname (e.g. gw.lab4t.xyz)", text: $hostname)
                    .textFieldStyle(.roundedBorder)
                    .disabled(!enabled)

                Picker("Record type", selection: $recordType) {
                    Text("A (IPv4)").tag(DDNSConfig.RecordType.a)
                    Text("AAAA (IPv6)").tag(DDNSConfig.RecordType.aaaa)
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .disabled(!enabled)

                HStack {
                    Text("Check every")
                    // Digits only — no locale thousands separators (commas).
                    TextField("", text: Binding(
                        get: { pollDraft },
                        set: { pollDraft = String($0.filter(\.isNumber).prefix(6)) }))
                        .frame(width: 70)
                        .textFieldStyle(.roundedBorder)
                        .monospacedDigit()
                        .onSubmit {
                            if let v = Int(pollDraft) { pollInterval = v }
                        }
                        .onChange(of: pollInterval) { _, v in pollDraft = String(v) }
                    Text("seconds (min 30)")
                        .foregroundStyle(.secondary)
                }
                .font(.callout)
                .disabled(!enabled)

                if let provider = model.config.dnsProvider, enabled, !hostname.isEmpty {
                    Button("Test now") {
                        testNow(provider: provider)
                    }
                }

                if let lastStatus {
                    Label(lastStatus, systemImage: "dot.radiowaves.left.and.right")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
            }
        }
    }

    private func load() {
        guard !loaded else { return }
        loaded = true
        if let ddns = model.config.ddns {
            hostname = ddns.hostname
            recordType = ddns.recordType
            pollInterval = ddns.pollIntervalSeconds
            enabled = ddns.enabled
        }
    }

    private func testNow(provider: DNSProviderConfig) {
        let ddns = DDNSConfig(enabled: true, hostname: hostname,
                              recordType: recordType,
                              pollIntervalSeconds: max(30, pollInterval))
        let coordinator = DDNSCoordinator(config: ddns, provider: provider, secrets: model.secrets)
        Task {
            lastStatus = "Testing…"
            let outcome = await coordinator.pollOnce()
            switch outcome {
            case .updated(let from, let to):
                lastStatus = "Updated \(hostname): \(from) → \(to)"
            case .unchanged(let ip):
                lastStatus = "Already pointing at \(ip) — no change needed"
            case .ipUnresolvable:
                lastStatus = "Could not determine public IP"
            case .error(let msg):
                lastStatus = "Error: \(msg)"
            }
            await MainActor.run { model.updateDDNS(ddns) }
        }
    }
}