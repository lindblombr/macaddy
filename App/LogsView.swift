import SwiftUI
import MacGatewayCore

/// Live log tail (LM-1 groundwork). Shows the last 500 lines from the
/// runtime's ring buffer, colorized by level.
struct LogsView: View {
    @Bindable var model: GatewayAppModel

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text("Logs").font(.largeTitle.bold())
                Spacer()
                Text("\(model.logs.count) lines")
                    .foregroundStyle(.secondary)
                    .font(.callout)
            }

            ScrollViewReader { proxy in
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 1) {
                        ForEach(model.logs.suffix(500)) { line in
                            logRow(line).id(line.id)
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(8)
                }
                .background(.quaternary.opacity(0.25), in: RoundedRectangle(cornerRadius: 8))
                .onChange(of: model.logs.count) { _, _ in
                    if let last = model.logs.last {
                        proxy.scrollTo(last.id, anchor: .bottom)
                    }
                }
            }
        }
        .padding(20)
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
            Text(line.message)
                .font(.system(.caption, design: .monospaced))
                .textSelection(.enabled)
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