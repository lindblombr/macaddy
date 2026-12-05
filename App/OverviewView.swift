import SwiftUI
import MacGatewayCore

/// Overview: runtime status, one-click enablement (OC-1), lifecycle controls.
struct OverviewView: View {
    @Bindable var model: GatewayAppModel

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                Text("mac-gateway").font(.largeTitle.bold())

                statusCard
                enablementCard
                lifecycleCard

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
                    Text("admin 127.0.0.1:\(port)")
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

    private var enablementCard: some View {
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

    // MARK: - Lifecycle

    private var lifecycleCard: some View {
        Card(title: "Lifecycle") {
            HStack(spacing: 12) {
                Button("Start") { Task { try? await model.startRuntime() } }
                    .disabled(model.isRuntimeRunning || !model.installer.isInstalled)
                Button("Stop") { Task { await model.stopRuntime() } }
                    .disabled(!model.isRuntimeRunning)
                Button("Restart") { Task { await model.restartRuntime() } }
                    .disabled(!model.isRuntimeRunning)
            }
            .controlSize(.regular)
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