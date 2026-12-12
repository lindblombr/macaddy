import SwiftUI
import MacGatewayCore

/// Overview: runtime status, one-click enablement (OC-1), lifecycle controls.
struct OverviewView: View {
    @Bindable var model: GatewayAppModel

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                Text("Macaddy").font(.largeTitle.bold())

                statusCard
                enablementCard
                lifecycleCard
                runtimeInfoCard

                if !model.problems.isEmpty {
                    problemsCard
                }
            }
            .padding(20)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    // MARK: - Status

    private var statusCard: some View {
        Card(title: "Runtime") {
            HStack(spacing: 10) {
                Circle()
                    .fill(statusColor)
                    .frame(width: 12, height: 12)
                Text(statusText).font(.title3.weight(.medium))
                Spacer()
                if case .running(let port) = model.runtimeState {
                    // String(Int) is locale-independent; interpolation of an
                    // Int applies grouping separators (19,090).
                    Text("admin 127.0.0.1:\(String(port))")
                        .foregroundStyle(.secondary)
                        .font(.callout)
                }
            }
        }
    }

    private var statusColor: Color {
        switch model.runtimeState {
        case .running: .green
        case .crashed, .backoff: .orange
        case .starting: .yellow
        default: .secondary
        }
    }

    private var statusText: String {
        switch model.runtimeState {
        case .stopped: "Stopped"
        case .starting: "Starting…"
        case .running: "Running"
        case .stopping: "Stopping…"
        case .crashed(let reason): "Crashed — \(reason)"
        case .backoff(let attempt): "Crashed — restarting (attempt \(attempt))"
        }
    }

    // MARK: - Enablement

    /// The Enable Gateway card is a ONE-TIME action (OC-1). Once the runtime
    /// is installed AND the proxy is running, it has done its job — hide the
    /// card entirely instead of showing a dead button. (Before: the button
    /// reappeared after a relaunch because enablementPhase resets to .idle
    /// while the runtime auto-starts to .running.)
    private var isGatewayEnabled: Bool {
        model.installer.isInstalled
            && (model.isRuntimeRunning || model.enablementPhase == .ready)
    }

    @ViewBuilder
    private var enablementCard: some View {
        if !isGatewayEnabled {
            Card(title: "Enable Gateway") {
                VStack(alignment: .leading, spacing: 10) {
                    Text("Unpacks the runtime embedded in the app, generates config, and starts the proxy. One time only.")
                        .font(.callout)
                        .foregroundStyle(.secondary)

                    HStack {
                        Button {
                            Task { await model.enableGateway() }
                        } label: {
                            Label("Enable Gateway", systemImage: "power")
                                .frame(maxWidth: .infinity)
                        }
                        .controlSize(.large)
                        .keyboardShortcut(.defaultAction)
                        .disabled(model.enablementPhase == .installing
                                  || model.enablementPhase == .starting
                                  || model.enablementPhase == .ready)

                        if model.enablementPhase == .installing || model.enablementPhase == .starting {
                            ProgressView()
                                .controlSize(.small)
                        }
                    }

                    switch model.enablementPhase {
                    case .idle: EmptyView()
                    case .installing: Text("Unpacking embedded runtime…").foregroundStyle(.secondary)
                    case .starting: Text("Starting proxy…").foregroundStyle(.secondary)
                    case .ready: Label("Gateway enabled and running.", systemImage: "checkmark.circle.fill").foregroundStyle(.green)
                    case .failed(let message):
                        Label(message, systemImage: "xmark.octagon.fill").foregroundStyle(.red)
                    }
                }
            }
        }
    }

    // MARK: - Lifecycle

    private var lifecycleCard: some View {
        Card(title: "Lifecycle") {
            VStack(alignment: .leading, spacing: 12) {
                HStack(spacing: 12) {
                    Button("Start") { Task { try? await model.startRuntime() } }
                        .disabled(model.isRuntimeRunning || !model.installer.isInstalled)
                    Button("Stop") { Task { await model.stopRuntime() } }
                        .disabled(!model.isRuntimeRunning)
                    Button("Restart") { Task { try? await model.restartRuntime() } }
                        .disabled(!model.isRuntimeRunning)
                    Spacer()
                }
                Divider()
                // Issue #13: login-item registration. Starts the app (and
                // thus the proxy) at login, so the gateway is up after a
                // reboot without a manual launch.
                Toggle(isOn: Binding(
                    get: { model.launchAtLogin },
                    set: { newValue in
                        // setLaunchAtLogin records success in problems +
                        // activity; surface hard failures here.
                        try? model.setLaunchAtLogin(newValue)
                    }
                )) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Start at login").font(.callout)
                        Text("Registers Macaddy as a login item. The gateway comes up at boot; approve it once in System Settings → General → Login Items if macOS asks.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
                .toggleStyle(.checkbox)
            }
        }
    }

    // MARK: - Runtime info (M5 UP-2/UP-5)

    private var runtimeInfoCard: some View {
        Card(title: "Runtime") {
            VStack(alignment: .leading, spacing: 6) {
                if let record = model.updater.installedRecord {
                    HStack {
                        Text("Version \(record.version)")
                        if record.securityRelevant {
                            Label("security release", systemImage: "exclamationmark.shield")
                                .foregroundStyle(.orange)
                        }
                    }
                    .font(.callout)
                    if let summary = record.changelogSummary {
                        Text(summary).font(.caption).foregroundStyle(.secondary)
                    }
                } else if let prov = try? Data(contentsOf: model.paths.provenance),
                          let obj = (try? JSONSerialization.jsonObject(with: prov)) as? [String: Any],
                          let caddy = obj["caddy"] as? String {
                    // Embedded-runtime provenance (UP-2) as a compact line.
                    Text("Embedded runtime: Caddy \(caddy)").font(.callout)
                } else {
                    Text("Runtime not installed yet.").font(.callout)
                        .foregroundStyle(.secondary)
                }
                Text(model.updater.feedURL == nil
                     ? "Update feed: not configured (embedded-runtime mode, §12.5)"
                     : "Update feed: \(model.updater.feedURL?.absoluteString ?? "")")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
    }

    // MARK: - Problems

    private var problemsCard: some View {
        Card(title: "Problems") {
            VStack(alignment: .leading, spacing: 6) {
                ForEach(model.problems, id: \.self) { problem in
                    Label(problem, systemImage: "exclamationmark.triangle.fill")
                        .foregroundStyle(.orange)
                        .font(.callout)
                }
            }
        }
    }
}

// MARK: - Shared bits

struct Card<Content: View>: View {
    let title: String
    @ViewBuilder var content: Content

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(title).font(.headline)
            content
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.quaternary.opacity(0.4), in: RoundedRectangle(cornerRadius: 10))
    }
}