import SwiftUI
import MacGatewayCore

/// M7: Doctor screen (OC-3) + metrics visibility.
///
/// Doctor runs a battery of health checks and reports status; metrics
/// shows a parsed snapshot of Caddy's Prometheus endpoint.
struct DoctorView: View {
    @Bindable var model: GatewayAppModel
    @State private var strayFixResult: String?
    @State private var fixingStrays = false

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                Text("Doctor").font(.largeTitle.bold())
                Text("Health checks for the gateway runtime, certificates, DDNS, and backends.")
                    .font(.callout)
                    .foregroundStyle(.secondary)

                doctorCard
                metricsCard
            }
            .padding(20)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .onAppear {
            Task {
                await model.runDoctor()
                await model.refreshMetrics()
            }
        }
    }

    private var doctorCard: some View {
        Card(title: "Health checks") {
            VStack(alignment: .leading, spacing: 12) {
                if model.doctorRunning {
                    ProgressView("Running checks…")
                } else if let report = model.doctorReport {
                    ForEach(report.checks) { check in
                        checkRow(check)
                    }
                    if report.checks.contains(where: { $0.id == "caddy_processes" && $0.status == .fail }) {
                        strayFixRow
                    }
                    HStack {
                        Spacer()
                        Button("Re-run") {
                            Task { await model.runDoctor() }
                        }
                    }
                } else {
                    Button("Run doctor") {
                        Task { await model.runDoctor() }
                    }
                }
            }
        }
    }

    private func checkRow(_ check: Doctor.Check) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack {
                Image(systemName: statusIcon(check.status))
                    .foregroundStyle(statusColor(check.status))
                Text(check.title).font(.callout.bold())
                Spacer()
            }
            Text(check.detail)
                .font(.caption)
                .foregroundStyle(.secondary)
                .textSelection(.enabled)
            if let hint = check.hint {
                Text("→ \(hint)")
                    .font(.caption)
                    .foregroundStyle(.orange)
            }
        }
        .padding(.vertical, 4)
    }

    /// Correction row shown when stray processes are detected on our ports.
    private var strayFixRow: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Button {
                    fixingStrays = true
                    Task {
                        strayFixResult = await model.fixStrayProcesses()
                        fixingStrays = false
                    }
                } label: {
                    if fixingStrays {
                        ProgressView().controlSize(.small)
                    } else {
                        Label("Terminate stray processes", systemImage: "wrench.and.screwdriver")
                    }
                }
                .disabled(fixingStrays)
                Text("Only gateway-runtime processes are terminated; your managed process is never touched.")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }
            if let result = strayFixResult {
                Text(result)
                    .font(.caption)
                    .foregroundStyle(.green)
            }
        }
        .padding(.vertical, 4)
    }

    private func statusIcon(_ status: Doctor.CheckStatus) -> String {
        switch status {
        case .ok: return "checkmark.circle.fill"
        case .warning: return "exclamationmark.triangle.fill"
        case .fail: return "xmark.circle.fill"
        }
    }

    private func statusColor(_ status: Doctor.CheckStatus) -> Color {
        switch status {
        case .ok: return .green
        case .warning: return .orange
        case .fail: return .red
        }
    }

    private var metricsCard: some View {
        Card(title: "Runtime metrics") {
            VStack(alignment: .leading, spacing: 8) {
                if let snap = model.metricsSnapshot {
                    metricRow("Last config reload", 
                              snap.lastReloadSuccessful == true ? "✅ successful" : "❌ failed",
                              timestamp: snap.lastReloadSuccessTimestamp)
                    if let total = snap.totalRequests {
                        metricRow("Total HTTP requests", Int(total).formatted())
                        ForEach(snap.requestsByStatusClass.keys.sorted(), id: \.self) { classKey in
                            if let count = snap.requestsByStatusClass[classKey] {
                                metricRow("  \(classKey)", Int(count).formatted())
                            }
                        }
                    } else {
                        Text("No HTTP request data yet.").font(.caption).foregroundStyle(.secondary)
                    }
                } else {
                    Text("Metrics not yet loaded. Start the runtime and re-open this screen.")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
                HStack {
                    Spacer()
                    Button("Refresh metrics") {
                        Task { await model.refreshMetrics() }
                    }
                }
            }
        }
    }

    private func metricRow(_ label: String, _ value: String, timestamp: Double? = nil) -> some View {
        HStack {
            Text(label).font(.callout)
            Spacer()
            Text(value).font(.callout.monospacedDigit())
            if let ts = timestamp {
                Text(Date(timeIntervalSince1970: ts).formatted(date: .abbreviated, time: .shortened))
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
    }
}