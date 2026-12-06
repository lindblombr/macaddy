import SwiftUI
import MacGatewayCore

/// Root window: sidebar navigation per SPEC §8.
struct ContentView: View {
    @State private var model = GatewayAppModel()
    @State private var panel: Panel? = .overview

    var body: some View {
        NavigationSplitView {
            List(selection: $panel) {
                Label("Overview", systemImage: "gauge.with.dots.needle.67percent").tag(Panel.overview)
                Label("Listeners & Routes", systemImage: "network").tag(Panel.listeners)
                Label("TLS", systemImage: "lock.shield").tag(Panel.tls)
                Label("DDNS", systemImage: "globe.americas").tag(Panel.ddns)
                Label("Authentication", systemImage: "person.badge.key").tag(Panel.auth)
                Label("Activity", systemImage: "waveform.path.ecg").tag(Panel.activity)
                Label("Metrics", systemImage: "chart.xyaxis.line").tag(Panel.metrics)
                Label("Doctor", systemImage: "stethoscope").tag(Panel.doctor)
                Label("History", systemImage: "clock.arrow.circlepath").tag(Panel.history)
                Label("Config", systemImage: "doc.text.magnifyingglass").tag(Panel.config)
                Label("Requests", systemImage: "list.bullet.rectangle").tag(Panel.requests)
                Label("Logs", systemImage: "text.alignleft").tag(Panel.logs)
            }
            .navigationSplitViewColumnWidth(min: 170, ideal: 190)
        } detail: {
            switch panel {
            case .overview, .none: OverviewView(model: model)
            case .listeners: ListenersView(model: model)
            case .tls: TLSView(model: model)
            case .ddns: DDNSView(model: model)
            case .auth: AuthenticationView(model: model)
            case .activity: ActivityView(model: model)
            case .metrics: MetricsView(model: model)
            case .doctor: DoctorView(model: model)
            case .history: HistoryView(model: model)
            case .config: ConfigView(model: model)
            case .requests: AccessLogView(model: model)
            case .logs: LogsView(model: model)
            }
        }
        .frame(minWidth: 860, minHeight: 560)
        .onAppear {
            // Publish for the AppDelegate's signal-time child reaping
            // (orphan bug fix, 2026-12-05).
            AppDelegate.sharedModel = model
            // LR-4/OC-2: resume the proxy automatically at launch.
            Task { await model.autoStartIfNeeded() }
            // M6: resume the DDNS poll loop if configured.
            model.refreshDDNS()
            // M8: resume the k8s route watcher if any route declares a
            // k8s back-end (no-op otherwise).
            model.refreshK8sWatcher()
        }
    }

    enum Panel: Hashable { case overview, listeners, tls, ddns, auth, activity, metrics, doctor, history, config, requests, logs }
}