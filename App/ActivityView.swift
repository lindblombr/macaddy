import SwiftUI
import MacGatewayCore

/// Activity feed (M5 visibility requirement): certificate management, DNS
/// record updates, runtime lifecycle, config applies/rollbacks, and runtime
/// updates in one stream. Fed by app events + classified Caddy log lines;
/// M6's DDNS client will emit .dns events here.
struct ActivityView: View {
    @Bindable var model: GatewayAppModel
    @State private var events: [ActivityEvent] = []
    @State private var filter: ActivityEvent.Category? = nil
    @State private var loaded = false

    private var visible: [ActivityEvent] {
        let source = filter == nil ? events : events.filter { $0.category == filter }
        return Array(source.suffix(300).reversed()) // newest first
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("Activity").font(.largeTitle.bold())
                Spacer()
                Text("\(events.count) events")
                    .foregroundStyle(.secondary).font(.callout)
            }

            Picker("Filter", selection: $filter) {
                Text("All").tag(ActivityEvent.Category?.none)
                ForEach(ActivityEvent.Category.allCases, id: \.self) { cat in
                    Text(cat.rawValue.capitalized).tag(ActivityEvent.Category?.some(cat))
                }
            }
            .pickerStyle(.segmented)
            .labelsHidden()

            if visible.isEmpty {
                Spacer()
                VStack(spacing: 8) {
                    Image(systemName: "waveform.path.ecg")
                        .font(.largeTitle)
                        .foregroundStyle(.secondary)
                    Text("No activity yet. Start the gateway or make a config change.")
                        .foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity)
                Spacer()
            } else {
                ScrollViewReader { proxy in
                    ScrollView {
                        LazyVStack(alignment: .leading, spacing: 4) {
                            ForEach(visible) { event in
                                row(event).id(event.id)
                            }
                        }
                        .padding(8)
                    }
                    .background(.quaternary.opacity(0.25), in: RoundedRectangle(cornerRadius: 8))
                    .onAppear {
                        if let first = visible.first { proxy.scrollTo(first.id) }
                    }
                }
            }
        }
        .padding(20)
        .task {
            // Poll the feed: this is a "things are happening" surface, so a
            // 2s refresh is plenty and keeps the view decoupled from the
            // actor's write path.
            while !Task.isCancelled {
                events = await model.activity.events
                loaded = true
                try? await Task.sleep(nanoseconds: 2_000_000_000)
            }
        }
    }

    @ViewBuilder
    private func row(_ event: ActivityEvent) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Text(event.timestamp, format: .dateTime.hour().minute().second())
                .font(.system(.caption, design: .monospaced))
                .foregroundStyle(.secondary)
            Image(systemName: icon(for: event.category))
                .foregroundStyle(color(for: event.severity))
                .frame(width: 16)
            Text(event.category.rawValue)
                .font(.system(.caption, design: .monospaced).weight(.medium))
                .foregroundStyle(.secondary)
                .frame(width: 80, alignment: .leading)
            Text(event.message)
                .font(.callout)
                .textSelection(.enabled)
            Spacer(minLength: 0)
        }
        .padding(.vertical, 2)
    }

    private func icon(for category: ActivityEvent.Category) -> String {
        switch category {
        case .certificate: "lock.shield"
        case .dns: "globe.americas"
        case .runtime: "gearshape.2"
        case .config: "slider.horizontal.3"
        case .update: "arrow.triangle.2.circlepath"
        case .system: "circle"
        }
    }

    private func color(for severity: ActivityEvent.Severity) -> Color {
        switch severity {
        case .info: .secondary
        case .warning: .orange
        case .error: .red
        }
    }
}