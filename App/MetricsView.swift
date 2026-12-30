import SwiftUI
import Charts
import MacGatewayCore

/// M7: Metrics panel — per-vhost/route request counts by status class,
/// plus a requests-over-time chart. Data comes from the HTTP access log
/// (Caddy's native /metrics has no per-vhost/route labels — probe-verified).
struct MetricsView: View {
    @Bindable var model: GatewayAppModel
    @State private var autoRefresh = true

    private static let statusClasses = ["2xx", "3xx", "4xx", "5xx"]
    private static let classColors: [String: Color] = [
        "2xx": .green, "3xx": .blue, "4xx": .orange, "5xx": .red,
    ]

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                Text("Metrics").font(.largeTitle.bold())
                Text("Request counts by virtual host and route, from the HTTP access log.")
                    .font(.callout)
                    .foregroundStyle(.secondary)

                headerBar
                PrometheusSettingsView(model: model)
                globalStatusCard
                timelineCard
                perRouteCard
            }
            .padding(20)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .onAppear {
            Task {
                await model.refreshMetrics()
                model.refreshAccessMetrics()
            }
        }
        .task {
            // Light auto-refresh while the panel is open.
            while !Task.isCancelled && autoRefresh {
                try? await Task.sleep(nanoseconds: 5_000_000_000)
                guard !Task.isCancelled else { break }
                model.refreshAccessMetrics()
            }
        }
    }

    private var headerBar: some View {
        HStack {
            Picker("Time range", selection: Binding(
                get: { model.metricsRange },
                set: { newValue in
                    model.refreshAccessMetrics(range: newValue)
                })) {
                ForEach(GatewayAppModel.Range.allCases) { range in
                    Text(range.label).tag(range)
                }
            }
            .pickerStyle(.segmented)
            .frame(maxWidth: 420)

            Spacer()
            Toggle("Auto-refresh (5s)", isOn: $autoRefresh)
                .toggleStyle(.checkbox)
            Button("Refresh") {
                Task {
                    await model.refreshMetrics()
                    model.refreshAccessMetrics()
                }
            }
            if model.accessMetricsLoading { ProgressView().controlSize(.small) }
        }
        .font(.callout)
    }

    // MARK: - Global status

    private var globalStatusCard: some View {
        Card(title: "All traffic") {
            if model.globalStatusCounts.isEmpty {
                emptyHint("No requests recorded yet. Traffic through the gateway will appear here.")
            } else {
                let total = model.globalStatusCounts.values.reduce(0, +)
                HStack(spacing: 16) {
                    ForEach(Self.statusClasses, id: \.self) { cls in
                        let count = model.globalStatusCounts[cls] ?? 0
                        VStack(alignment: .leading, spacing: 2) {
                            Text(cls)
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(Self.classColors[cls] ?? .secondary)
                            Text(count.formatted())
                                .font(.title3.monospacedDigit())
                        }
                    }
                    Divider().frame(height: 30)
                    VStack(alignment: .leading, spacing: 2) {
                        Text("TOTAL").font(.caption.weight(.semibold)).foregroundStyle(.secondary)
                        Text(total.formatted()).font(.title3.monospacedDigit())
                    }
                }
            }
        }
    }

    // MARK: - Timeline

    private var timelineCard: some View {
        Card(title: "Requests per \(model.metricsRange.granularityLabel)") {
            if model.accessTimeline.isEmpty {
                emptyHint("No timeline data yet.")
            } else {
                Chart {
                    ForEach(model.accessTimeline, id: \.bucket) { point in
                        ForEach(Self.statusClasses, id: \.self) { cls in
                            let count = point.counts[cls] ?? 0
                            if count > 0 {
                                BarMark(
                                    x: .value("Time", point.bucket),
                                    y: .value("Requests", count))
                                    .foregroundStyle(Self.classColors[cls] ?? .secondary)
                            }
                        }
                    }
                }
                .chartXScale(domain: timelineDomain)
                .chartXAxis {
                    // Automatic stride keeps ~6 labels regardless of range —
                    // no overlap as the window widens (was: fixed minute stride).
                    AxisMarks(values: .automatic(desiredCount: 6)) { _ in
                        AxisGridLine()
                        if model.metricsRange == .d7 {
                            AxisValueLabel(format: .dateTime.month(.abbreviated).day().hour())
                        } else {
                            AxisValueLabel(format: .dateTime.hour().minute())
                        }
                    }
                }
                .frame(height: 160)
                .chartLegend(position: .bottom)
            }
        }
    }

    /// X domain = the selected range's window, so bars sit in real time
    /// position rather than being squeezed against the chart edges.
    private var timelineDomain: ClosedRange<Date> {
        let now = Date()
        return now.addingTimeInterval(-model.metricsRange.seconds)...now
    }

    // MARK: - Per vhost/route

    private var perRouteCard: some View {
        Card(title: "By vhost / route") {
            if model.accessBuckets.isEmpty {
                emptyHint("No per-route data yet.")
            } else {
                VStack(alignment: .leading, spacing: 10) {
                    ForEach(model.accessBuckets) { bucket in
                        bucketRow(bucket)
                    }
                }
            }
        }
    }

    private func bucketRow(_ bucket: AccessLogMetrics.Bucket) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack {
                Text(bucket.host.isEmpty ? "*" : bucket.host)
                    .font(.callout.weight(.medium))
                Text(bucket.route)
                    .font(.callout.monospaced())
                    .foregroundStyle(.secondary)
                Spacer()
                Text(bucket.total.formatted())
                    .font(.callout.monospacedDigit().weight(.semibold))
                Text(String(format: "avg %.0fms", bucket.avgDuration * 1000))
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            // Stacked status-class bar.
            GeometryReader { geo in
                HStack(spacing: 1) {
                    ForEach(Self.statusClasses, id: \.self) { cls in
                        let count = bucket.byClass[cls] ?? 0
                        if count > 0, bucket.total > 0 {
                            Rectangle()
                                .fill(Self.classColors[cls] ?? .secondary)
                                .frame(width: geo.size.width * CGFloat(count) / CGFloat(bucket.total))
                        }
                    }
                }
                .clipShape(RoundedRectangle(cornerRadius: 3))
            }
            .frame(height: 8)

            HStack(spacing: 10) {
                ForEach(Self.statusClasses, id: \.self) { cls in
                    let count = bucket.byClass[cls] ?? 0
                    if count > 0 {
                        HStack(spacing: 3) {
                            Circle().fill(Self.classColors[cls] ?? .secondary).frame(width: 6, height: 6)
                            Text("\(cls) \(count)")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                    }
                }
            }
        }
        .padding(8)
        .background(.quaternary.opacity(0.2), in: RoundedRectangle(cornerRadius: 8))
    }

    private func emptyHint(_ text: String) -> some View {
        Text(text)
            .font(.callout)
            .foregroundStyle(.secondary)
    }
}