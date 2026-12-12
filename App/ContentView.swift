import SwiftUI
import MacGatewayCore

/// Root window: sidebar navigation per SPEC §8.
///
/// Issue #13: the model is injected (owned by MacaddyApp) rather than created
/// here, so the AppDelegate can start the proxy at app launch even when this
/// window never renders (login-item / headless launch).
struct ContentView: View {
    @Bindable var model: GatewayAppModel
    @State private var panel: Panel? = .overview
    // Issue #15: capture SwiftUI's openWindow action so WindowRouter can
    // create the window when it is closed (sendAction's newWindowForTab:
    // has no handler in that state — the closed-window failure).
    @Environment(\.openWindow) private var openWindow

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
            // Capture the openWindow action for WindowRouter's closed-window
            // path (idempotent; re-captured on every appear).
            WindowRouter.openWindow = { id in openWindow(id: id) }
            // Issue #13: proxy auto-start + background loops now run from
            // AppDelegate.applicationDidFinishLaunching (app launch), so a
            // login-item launch with no rendered window still starts them.
            // These calls remain as harmless idempotent nudges.
            Task { await model.autoStartIfNeeded() }
            model.resumeBackgroundLoopsIfNeeded()
        }
    }

    enum Panel: Hashable { case overview, listeners, tls, ddns, auth, activity, metrics, doctor, history, config, requests, logs }
}