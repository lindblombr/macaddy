import SwiftUI
import MacGatewayCore

/// Effective configuration viewer: the RUNNING config as Caddy's admin API
/// reports it (GET /config/) — the ground truth, including anything Caddy
/// normalized at provision time. Read-only; the model (Listeners & Routes)
/// remains the editor.
struct ConfigView: View {
    @Bindable var model: GatewayAppModel
    @State private var copyState: CopyState = .idle

    enum CopyState { case idle, copied }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Text("Effective Configuration").font(.largeTitle.bold())
                Spacer()
                if model.effectiveConfigLoading {
                    ProgressView().controlSize(.small)
                }
                Button {
                    Task { await model.refreshEffectiveConfig() }
                } label: {
                    Label("Reload", systemImage: "arrow.clockwise")
                }
                .disabled(model.effectiveConfigLoading)
            }

            Text("The live configuration Caddy is actually running (fetched from the admin API). " +
                 "This is the rendered JSON after validation and normalization — not the editor model.")
                .font(.callout)
                .foregroundStyle(.secondary)

            if let error = model.effectiveConfigError {
                Label(error, systemImage: "exclamationmark.triangle.fill")
                    .foregroundStyle(.orange)
                    .font(.callout)
            }

            if let text = model.effectiveConfigText {
                ScrollView {
                    Text(text)
                        .font(.system(.caption, design: .monospaced))
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(10)
                }
                .background(.quaternary.opacity(0.25), in: RoundedRectangle(cornerRadius: 8))

                HStack {
                    Button {
                        let pb = NSPasteboard.general
                        pb.clearContents()
                        pb.setString(text, forType: .string)
                        copyState = .copied
                        Task {
                            try? await Task.sleep(nanoseconds: 2_000_000_000)
                            copyState = .idle
                        }
                    } label: {
                        Label(copyState == .copied ? "Copied" : "Copy JSON",
                              systemImage: copyState == .copied ? "checkmark" : "doc.on.doc")
                    }
                    Spacer()
                    Text("\(text.split(separator: "\n").count) lines")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            } else if model.effectiveConfigError == nil && !model.effectiveConfigLoading {
                VStack(alignment: .leading, spacing: 8) {
                    Text("Not loaded yet — the gateway may be stopped.")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                    Button("Fetch config") {
                        Task { await model.refreshEffectiveConfig() }
                    }
                }
            }
        }
        .padding(20)
        .onAppear {
            if model.effectiveConfigText == nil {
                Task { await model.refreshEffectiveConfig() }
            }
        }
    }
}