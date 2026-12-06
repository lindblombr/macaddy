import SwiftUI
import MacGatewayCore

/// Per-request access-log viewer (LM-1). Shows individual HTTP requests from
/// Caddy's access log — time, method, host, path, status, latency, client IP —
/// with status-class filter and text search. This is the raw "where did that
/// request come from / what happened" view; the Metrics panel aggregates it.
struct AccessLogView: View {
    @Bindable var model: GatewayAppModel
    @State private var classFilter: String? = nil   // nil = all
    @State private var searchText = ""
    @State private var autoRefresh = true

    private static let statusClasses = ["2xx", "3xx", "4xx", "5xx"]
    private static let classColors: [String: Color] = [
        "2xx": .green, "3xx": .blue, "4xx": .orange, "5xx": .red,
    ]

    private var filtered: [AccessLogMetrics.Record] {
        var recs: [AccessLogMetrics.Record] = Array(model.accessRecords.reversed())  // newest first
        if let classFilter {
            recs = recs.filter { $0.statusClass == classFilter }
        }
        if !searchText.isEmpty {
            let q = searchText.lowercased()
            recs = recs.filter {
                $0.host.lowercased().contains(q) || $0.uri.lowercased().contains(q)
                    || $0.remoteIP.lowercased().contains(q)
            }
        }
        return recs
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text("Requests").font(.largeTitle.bold())
                Spacer()
                Text("\(filtered.count) of \(model.accessRecords.count)")
                    .foregroundStyle(.secondary)
                    .font(.callout)
            }

            controlBar

            if model.accessRecords.isEmpty {
                emptyHint("No requests recorded yet in the selected time range.")
            } else {
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 1) {
                        ForEach(filtered.indices, id: \.self) { i in
                            requestRow(filtered[i])
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(8)
                }
                .background(.quaternary.opacity(0.25), in: RoundedRectangle(cornerRadius: 8))
            }
        }
        .padding(20)
        .onAppear { model.refreshAccessMetrics() }
        .task {
            while !Task.isCancelled && autoRefresh {
                try? await Task.sleep(nanoseconds: 5_000_000_000)
                guard !Task.isCancelled else { break }
                model.refreshAccessMetrics()
            }
        }
    }

    private var controlBar: some View {
        HStack(spacing: 10) {
            Picker("Status", selection: $classFilter) {
                Text("All").tag(String?.none)
                ForEach(Self.statusClasses, id: \.self) { cls in
                    Text(cls).tag(String?.some(cls))
                }
            }
            .pickerStyle(.segmented)
            .frame(maxWidth: 320)

            TextField("Search host, path, IP…", text: $searchText)
                .textFieldStyle(.roundedBorder)
                .frame(maxWidth: 240)

            Toggle("Auto (5s)", isOn: $autoRefresh)
                .toggleStyle(.checkbox)
            Spacer()
            if model.accessMetricsLoading { ProgressView().controlSize(.small) }
            Button("Refresh") { model.refreshAccessMetrics() }
        }
        .font(.callout)
    }

    @ViewBuilder
    private func requestRow(_ rec: AccessLogMetrics.Record) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Text(rec.timestamp, format: .dateTime.hour().minute().second())
                .foregroundStyle(.secondary)
                .font(.system(.caption, design: .monospaced))
                .frame(width: 70, alignment: .leading)
            Text(String(rec.status))
                .font(.system(.caption, design: .monospaced).weight(.semibold))
                .foregroundStyle(.white)
                .padding(.horizontal, 5).padding(.vertical, 1)
                .background(Self.classColors[rec.statusClass] ?? .secondary,
                            in: RoundedRectangle(cornerRadius: 3))
                .frame(width: 38, alignment: .center)
            Text(rec.method)
                .font(.system(.caption, design: .monospaced))
                .frame(width: 52, alignment: .leading)
            Text(rec.host)
                .font(.system(.caption, design: .monospaced))
                .foregroundStyle(.secondary)
                .frame(width: 130, alignment: .leading)
            Text(rec.uri)
                .font(.system(.caption, design: .monospaced))
                .textSelection(.enabled)
                .lineLimit(1)
            Spacer(minLength: 4)
            Text(String(format: "%.0fms", rec.durationSeconds * 1000))
                .font(.system(.caption, design: .monospaced))
                .foregroundStyle(.secondary)
                .frame(width: 56, alignment: .trailing)
            Text(rec.remoteIP)
                .font(.system(.caption2, design: .monospaced))
                .foregroundStyle(.tertiary)
                .frame(width: 110, alignment: .trailing)
        }
        .padding(.vertical, 2)
    }

    private func emptyHint(_ text: String) -> some View {
        Text(text)
            .font(.callout)
            .foregroundStyle(.secondary)
    }
}