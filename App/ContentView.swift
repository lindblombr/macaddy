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
            // Issue #13: proxy auto-start + background loops now run from
            // AppDelegate.applicationDidFinishLaunching (app launch), so a
            // login-item launch with no rendered window still starts them.
            // These calls remain as harmless idempotent nudges.
            Task { await model.autoStartIfNeeded() }
            model.resumeBackgroundLoopsIfNeeded()
            // Issue #15: if the menu bar asked for a specific panel (window
            // was opened from the status item), select it.
            if let requested = WindowRouter.shared.consumePendingPanel(),
               let mapped = Self.panel(for: requested) {
                panel = mapped
            }
        }
        // Issue #15: observe the menu-bar panel handoff CONTINUOUSLY, not just
        // on appear. onAppear fires once; if the window is already open and the
        // user picks a different panel from the menu bar, there is no new
        // onAppear to pick up the request. A polling onChange on the router's
        // pending token switches the panel live. (The token bumps on every
        // WindowRouter.show(panel:) call, so this fires exactly when the menu
        // bar requests a panel.)
        .onChange(of: WindowRouter.shared.pendingToken) { _, token in
            guard token > 0,
                  let requested = WindowRouter.shared.consumePendingPanel(),
                  let mapped = Self.panel(for: requested) else { return }
            panel = mapped
        }
    }

    enum Panel: Hashable { case overview, listeners, tls, ddns, auth, activity, metrics, doctor, history, config, requests, logs }

    /// Issue #15: map the AppKit-side PanelID (used by the menu bar) onto the
    /// SwiftUI Panel. Returns nil for an unknown id. Named `panel(for:)` (not
    /// `init?(id:)`) so it does not collide with the memberwise init that
    /// MacaddyApp uses to inject the model.
    static func panel(for id: PanelID) -> Panel? {
        switch id {
        case .overview:  return .overview
        case .listeners: return .listeners
        case .tls:       return .tls
        case .ddns:      return .ddns
        case .auth:      return .auth
        case .activity:  return .activity
        case .metrics:   return .metrics
        case .doctor:    return .doctor
        case .history:   return .history
        case .config:    return .config
        case .requests:  return .requests
        case .logs:      return .logs
        }
    }
}