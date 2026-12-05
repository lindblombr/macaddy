import SwiftUI
import MacGatewayCore

/// Listeners & Routes editor (M1 subset: add/remove listeners, vhosts with
/// host matchers, routes with a single upstream). Every edit triggers
/// validate-then-apply (CF-1/CF-2).
struct ListenersView: View {
    @Bindable var model: GatewayAppModel
    @State private var newPort: String = ""
    @State private var newHosts: String = ""
    @State private var newPrefix: String = "/*"
    @State private var newDial: String = ""

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                Text("Listeners & Routes").font(.largeTitle.bold())
                Text("Each edit is validated against the proxy, then applied atomically. Invalid edits are rejected with the proxy's own error message.")
                    .font(.callout)
                    .foregroundStyle(.secondary)

                ForEach(model.config.listeners) { listener in
                    listenerCard(listener)
                }

                Card(title: "Add listener") {
                    HStack {
                        TextField("Port (e.g. 8080)", text: $newPort)
                            .frame(width: 160)
                            .textFieldStyle(.roundedBorder)
                        Button("Add") {
                            if let port = Int(newPort), (1...65535).contains(port) {
                                model.addListener(port: port)
                                newPort = ""
                            }
                        }
                        .disabled(Int(newPort) == nil)
                    }
                }
            }
            .padding(20)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    @ViewBuilder
    private func listenerCard(_ listener: Listener) -> some View {
        Card(title: "Listener :\(listener.port)") {
            ForEach(listener.vhosts) { vhost in
                vhostRow(vhost, listenerID: listener.id)
            }

            HStack {
                TextField("Hosts (comma-separated, blank = all)", text: $newHosts)
                    .textFieldStyle(.roundedBorder)
                Button("Add vhost") {
                    let hosts = newHosts.split(separator: ",").map {
                        $0.trimmingCharacters(in: .whitespaces)
                    }.filter { !$0.isEmpty }
                    model.addVHost(to: listener.id, hosts: hosts)
                    newHosts = ""
                }
            }

            HStack {
                Spacer()
                Button("Remove listener", role: .destructive) {
                    model.removeListener(id: listener.id)
                }
                .font(.callout)
            }
        }
    }

    @ViewBuilder
    private func vhostRow(_ vhost: VHost, listenerID: UUID) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text(vhost.hosts.isEmpty ? "* (any host)" : vhost.hosts.joined(separator: ", "))
                    .font(.subheadline.weight(.medium))
                Spacer()
            }

            ForEach(vhost.routes) { route in
                HStack {
                    Text(route.pathPrefix).font(.callout).monospaced()
                    Text("→").foregroundStyle(.secondary)
                    ForEach(route.upstreams) { up in
                        Text(up.dial).font(.callout).monospaced()
                    }
                    Spacer()
                    Button {
                        model.removeRoute(routeID: route.id, in: listenerID, vhostID: vhost.id)
                    } label: {
                        Image(systemName: "trash")
                    }
                    .buttonStyle(.plain)
                    .foregroundStyle(.secondary)
                }
            }

            HStack(spacing: 8) {
                TextField("Path prefix", text: $newPrefix).frame(width: 120)
                TextField("Backend host:port", text: $newDial)
                Button("Add route") {
                    model.addRoute(to: vhost.id, in: listenerID,
                                   pathPrefix: newPrefix.isEmpty ? "/*" : newPrefix,
                                   dial: newDial)
                    newDial = ""
                }
                .disabled(newDial.isEmpty)
            }
            .textFieldStyle(.roundedBorder)
            .font(.callout)
        }
        .padding(8)
        .background(.quaternary.opacity(0.25), in: RoundedRectangle(cornerRadius: 8))
    }
}