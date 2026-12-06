import SwiftUI
import MacGatewayCore

/// Live + historical log view (LM-1). Shows ALL captured Caddy log lines
/// (in-memory ring + disk-persisted history), colorized by level, with the
/// structured `error` detail surfaced inline, a level filter, search, and
/// copy. Reloads persisted history on appear so logs survive restarts.
struct LogsView: View {
    @Bindable var model: GatewayAppModel
    @State private var levelFilter: LevelFilter = .all
    @State private var searchText = ""
    @State private var showRaw = false

    enum LevelFilter: String, CaseIterable, Identifiable {
        case all = "All", errors = "Errors", warnings = "Warn", info = "Info"
        var id: String { rawValue }
    }

    private var filteredLogs: [LogLine] {
        var lines = model.logs
        switch levelFilter {
        case .all: break
        case .errors:
            lines = lines.filter { ["error", "fatal", "panic"].contains($0.level.lowercased()) }
        case .warnings:
            lines = lines.filter { ["warn", "warning"].contains($0.level.lowercased()) }
        case .info:
            lines = lines.filter { !["error", "fatal", "panic", "warn", "warning"].contains($0.level.lowercased()) }
        }
        if !searchText.isEmpty {
            let q = searchText.lowercased()
            lines = lines.filter {
                $0.message.lowercased().contains(q)
                    || ($0.errorDetail?.lowercased().contains(q) ?? false)
                    || ($0.logger?.lowercased().contains(q) ?? false)
            }
        }
        return lines
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text("Logs").font(.largeTitle.bold())
                Spacer()
                Text("\(filteredLogs.count) of \(model.logs.count) lines")
                    .foregroundStyle(.secondary)
                    .font(.callout)
            }

            debugToggle

            controlBar

            ScrollViewReader { proxy in
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 1) {
                        ForEach(filteredLogs.suffix(2000)) { line in
                            logRow(line).id(line.id)
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(8)
                }
                .background(.quaternary.opacity(0.25), in: RoundedRectangle(cornerRadius: 8))
                .onChange(of: model.logs.count) { _, _ in
                    if let last = filteredLogs.last {
                        proxy.scrollTo(last.id, anchor: .bottom)
                    }
                }
            }
        }
        .padding(20)
        .onAppear { model.reloadLogHistory() }
    }

    /// Debug-logging toggle: DEBUG surfaces the security plugin's ACL/session
    /// decision logs (the only way to see WHY a gated request was denied).
    /// Takes effect on the next apply/restart.
    private var debugToggle: some View {
        HStack(spacing: 8) {
            Toggle("Debug logging", isOn: Binding(
                get: { model.logLevel == "DEBUG" },
                set: { newValue in
                    model.setLogLevel(newValue ? "DEBUG" : "INFO")
                }))
                .toggleStyle(.checkbox)
            if model.logLevel == "DEBUG" {
                Text("— ACL/session decision logs are now captured. Apply or restart the gateway to activate.")
                    .font(.caption)
                    .foregroundStyle(.orange)
            } else {
                Text("— enable to capture security plugin decisions (why a request was denied)")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
        .font(.callout)
    }

    private var controlBar: some View {
        HStack(spacing: 10) {
            Picker("Level", selection: $levelFilter) {
                ForEach(LevelFilter.allCases) { f in
                    Text(f.rawValue).tag(f)
                }
            }
            .pickerStyle(.segmented)
            .frame(maxWidth: 320)

            TextField("Search logs…", text: $searchText)
                .textFieldStyle(.roundedBorder)
                .frame(maxWidth: 240)

            Toggle("Raw", isOn: $showRaw)
                .toggleStyle(.checkbox)
                .help("Show the unparsed raw line instead of the parsed fields")

            Spacer()
            Button("Copy all") {
                let text = filteredLogs.map { line -> String in
                    let ts = line.timestamp.map { (d: Date) -> String in d.formatted(date: .omitted, time: .standard) } ?? ""
                    let loggerPart = line.logger.map { (l: String) -> String in "[\(l)] " } ?? ""
                    let detailPart = line.errorDetail.map { (d: String) -> String in " — \(d)" } ?? ""
                    return "\(ts) [\(line.level)] \(loggerPart)\(line.message)\(detailPart)"
                }.joined(separator: "\n")
                let pb = NSPasteboard.general
                pb.clearContents()
                pb.setString(text, forType: .string)
            }
            Button("Clear") { model.clearLogs() }
        }
        .font(.callout)
    }

    @ViewBuilder
    private func logRow(_ line: LogLine) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 6) {
            if let ts = line.timestamp {
                Text(ts, format: .dateTime.hour().minute().second())
                    .foregroundStyle(.secondary)
                    .font(.system(.caption, design: .monospaced))
            }
            Text(line.level.uppercased())
                .font(.system(.caption, design: .monospaced).weight(.medium))
                .foregroundStyle(color(for: line.level))
                .frame(width: 46, alignment: .leading)
            if let logger = line.logger {
                Text("[\(logger)]")
                    .foregroundStyle(.secondary)
                    .font(.system(.caption, design: .monospaced))
            }
            VStack(alignment: .leading, spacing: 1) {
                Text(line.message)
                    .font(.system(.caption, design: .monospaced))
                    .textSelection(.enabled)
                if let detail = line.errorDetail {
                    // Surface Caddy's structured error field — the actual
                    // failure reason (previously dropped from this view).
                    Text(detail)
                        .font(.system(.caption, design: .monospaced))
                        .foregroundStyle(.red.opacity(0.85))
                        .textSelection(.enabled)
                }
            }
            Spacer(minLength: 0)
        }
    }

    private func color(for level: String) -> Color {
        switch level {
        case "error", "fatal", "panic": .red
        case "warn", "warning": .orange
        case "debug": .secondary
        default: .primary
        }
    }
}