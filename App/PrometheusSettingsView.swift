import SwiftUI
import MacGatewayCore

/// Issue #26: editable Prometheus scrape endpoint settings. This is a draft
/// form: nothing is enabled or applied until the user presses the button.
struct PrometheusSettingsView: View {
    @Bindable var model: GatewayAppModel

    @State private var enabled = false
    @State private var bindAddress = "127.0.0.1"
    @State private var port = "19091"
    @State private var path = "/metrics"
    @State private var allowedCIDRs = "127.0.0.0/8, ::1/128"
    @State private var perHost = false
    @State private var loaded = false

    var body: some View {
        Card(title: "Prometheus scrape endpoint") {
            VStack(alignment: .leading, spacing: 8) {
                Toggle("Enable dedicated metrics listener", isOn: $enabled)
                Text("Plain HTTP on a separate listener. The admin API remains loopback-only.")
                    .font(.caption).foregroundStyle(.secondary)

                HStack {
                    TextField("Bind address", text: $bindAddress)
                        .textFieldStyle(.roundedBorder)
                    TextField("Port", text: $port)
                        .textFieldStyle(.roundedBorder)
                        .frame(width: 90)
                        .monospacedDigit()
                }
                TextField("Path", text: $path)
                    .textFieldStyle(.roundedBorder)
                TextField("Allowed client CIDRs (comma-separated)", text: $allowedCIDRs, axis: .vertical)
                    .lineLimit(1...3)
                    .textFieldStyle(.roundedBorder)
                Toggle("Add host label to metrics", isOn: $perHost)

                Text("Endpoint: http://\(bindAddress):\(port)\(path)\nOnly clients in the allowed CIDRs can scrape; all other requests receive 403.")
                    .font(.caption.monospaced())
                    .foregroundStyle(.secondary)

                Button(enabled ? "Apply metrics settings" : "Save disabled settings") {
                    let draft = PrometheusConfig(
                        enabled: enabled,
                        bindAddress: bindAddress.trimmingCharacters(in: .whitespaces),
                        port: Int(port) ?? 0,
                        path: path,
                        allowedCIDRs: allowedCIDRs.split(separator: ",").map {
                            $0.trimmingCharacters(in: .whitespaces)
                        }.filter { !$0.isEmpty },
                        perHost: perHost)
                    model.updatePrometheus(draft)
                }
                .disabled(Int(port) == nil || allowedCIDRs.split(separator: ",").allSatisfy { $0.trimmingCharacters(in: .whitespaces).isEmpty })
            }
        }
        .onAppear {
            guard !loaded else { return }
            loaded = true
            let config = model.config.prometheus ?? PrometheusConfig()
            enabled = config.enabled
            bindAddress = config.bindAddress
            port = String(config.port)
            path = config.path
            allowedCIDRs = config.allowedCIDRs.joined(separator: ", ")
            perHost = config.perHost
        }
    }
}

#Preview {
    PrometheusSettingsView(model: GatewayAppModel())
        .frame(width: 600)
        .padding()
}