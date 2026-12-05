import SwiftUI
import MacGatewayCore

/// Root window: sidebar navigation per SPEC §8 (M1 subset).
struct ContentView: View {
    @State private var model = GatewayAppModel()
    @State private var panel: Panel? = .overview

    var body: some View {
        NavigationSplitView {
            List(selection: $panel) {
                Label("Overview", systemImage: "gauge.with.dots.needle.67percent").tag(Panel.overview)
                Label("Listeners & Routes", systemImage: "network").tag(Panel.listeners)
                Label("Logs", systemImage: "text.alignleft").tag(Panel.logs)
            }
            .navigationSplitViewColumnWidth(min: 170, ideal: 190)
        } detail: {
            switch panel {
            case .overview, .none: OverviewView(model: model)
            case .listeners: ListenersView(model: model)
            case .logs: LogsView(model: model)
            }
        }
        .frame(minWidth: 860, minHeight: 560)
    }

    enum Panel: Hashable { case overview, listeners, logs }
}