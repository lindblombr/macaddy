import SwiftUI
import MacGatewayCore

/// Config history + manual rollback (SPEC CF-3/CF-5).
struct HistoryView: View {
    @Bindable var model: GatewayAppModel

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                Text("Configuration History").font(.largeTitle.bold())
                Text("Every applied or started configuration is snapshotted. Revert to any snapshot — the proxy reloads it immediately and it becomes the new baseline.")
                    .font(.callout)
                    .foregroundStyle(.secondary)

                if model.lastRollbackNotice != nil {
                    Label(model.lastRollbackNotice ?? "", systemImage: "arrow.uturn.backward.circle.fill")
                        .foregroundStyle(.orange)
                }

                let entries = model.history()
                if entries.isEmpty {
                    Text("No snapshots yet — apply or start the gateway to create one.")
                        .foregroundStyle(.secondary)
                }

                ForEach(entries, id: \.url) { entry in
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(entry.meta.summary).font(.headline)
                            Text(entry.meta.timestamp.formatted(date: .abbreviated, time: .standard))
                                .font(.callout)
                                .foregroundStyle(.secondary)
                            Text("\(entry.meta.bytes) bytes · \(entry.url.lastPathComponent)")
                                .font(.caption)
                                .foregroundStyle(.tertiary)
                        }
                        Spacer()
                        Button("Revert to this") {
                            Task { await model.rollbackTo(snapshotURL: entry.url) }
                        }
                    }
                    .padding(10)
                    .background(.quaternary.opacity(0.3), in: RoundedRectangle(cornerRadius: 8))
                }
            }
            .padding(20)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}