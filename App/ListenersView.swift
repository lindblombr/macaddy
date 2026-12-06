import SwiftUI
import MacGatewayCore

/// Listeners & Routes editor (M1 subset: add/remove listeners, vhosts with
/// host matchers, routes with a single upstream). Every edit triggers
/// validate-then-apply (CF-1/CF-2). M2: per-route feature editor.
struct ListenersView: View {
    @Bindable var model: GatewayAppModel
    @State private var newPort: String = ""
    @State private var newHosts: String = ""
    @State private var newPrefix: String = "/*"
    @State private var newDial: String = ""
    @State private var featureRoute: FeatureTarget?
    /// Per-listener port edit drafts (digits only). Nil = show the live port.
    @State private var portDrafts: [UUID: String] = [:]
    @FocusState private var focusedPort: UUID?

    /// Identifies which route's feature sheet to present.
    struct FeatureTarget: Identifiable, Equatable {
        let id = UUID()
        let listenerID: UUID
        let vhostID: UUID
        let routeID: UUID
    }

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
        .sheet(item: $featureRoute) { target in
            if let route = findRoute(listenerID: target.listenerID, vhostID: target.vhostID, routeID: target.routeID) {
                RouteFeaturesView(model: model, listenerID: target.listenerID,
                                  vhostID: target.vhostID, route: route)
            } else {
                Text("Route not found").padding()
            }
        }
    }

    private func findRoute(listenerID: UUID, vhostID: UUID, routeID: UUID) -> Route? {
        model.config.listeners
            .first { $0.id == listenerID }?
            .vhosts.first { $0.id == vhostID }?
            .routes.first { $0.id == routeID }
    }

    @ViewBuilder
    private func listenerCard(_ listener: Listener) -> some View {
        Card(title: "Listener :" + String(listener.port, radix: 10)) {
            portEditor(listener)
            if let redirect = listener.redirect {
                // Redirect listener: serves only the redirect response.
                redirectEditor(listener, redirect)
            } else {
                redirectSetup(listener)
            }
        }
    }

    /// Editable bound port. Digits only — no commas or other separators can
    /// be typed or displayed (the old `format: .number` field inserted
    /// locale thousands separators like "8,080"). Commits on Enter or focus
    /// loss; invalid or duplicate ports are rejected with a problem message.
    @ViewBuilder
    private func portEditor(_ listener: Listener) -> some View {
        HStack {
            Text("Bound port")
                .font(.callout)
            TextField("", text: portDraftBinding(listener))
                .frame(width: 90)
                .textFieldStyle(.roundedBorder)
                .monospacedDigit()
                .focused($focusedPort, equals: listener.id)
                .onSubmit { commitPortDraft(listener.id) }
                .onChange(of: focusedPort) { oldValue, _ in
                    if oldValue == listener.id { commitPortDraft(listener.id) }
                }
            Text("The router's port-forward should point here (e.g. WAN 80 → this port).")
                .font(.caption)
                .foregroundStyle(.secondary)
            Spacer()
        }
    }

    /// Digits-only binding: strips commas and any non-digit character as
    /// typed, capped at 5 digits (max port 65535).
    private func portDraftBinding(_ listener: Listener) -> Binding<String> {
        Binding(
            get: { portDrafts[listener.id] ?? String(listener.port) },
            set: { newValue in
                portDrafts[listener.id] = String(newValue.filter(\.isNumber).prefix(5))
            })
    }

    private func commitPortDraft(_ listenerID: UUID) {
        guard let draft = portDrafts[listenerID] else { return }
        portDrafts[listenerID] = nil
        guard let port = Int(draft), !draft.isEmpty else { return }
        model.setListenerPort(port, listenerID: listenerID)
    }

    /// Setup affordance shown on a normal listener: opt into redirect mode.
    @ViewBuilder
    private func redirectSetup(_ listener: Listener) -> some View {
        ForEach(listener.vhosts) { vhost in
            vhostRow(vhost, listenerID: listener.id)
        }

        HStack {
            TextField("Hosts (comma-separated, blank = all)", text: $newHosts)
                .textFieldStyle(.roundedBorder)
            Button("Add vhost") {
                let hosts = newHosts.split(separator: ",\n").map {
                    $0.trimmingCharacters(in: .whitespaces)
                }.filter { !$0.isEmpty }
                model.addVHost(to: listener.id, hosts: hosts)
                newHosts = ""
            }
        }

        HStack {
            Spacer()
            Button("Make this a redirect listener…") {
                // Default: same host, same path, https. Edit inline after.
                model.setListenerRedirect(ListenerRedirect(uri: "https://{host}{uri}", statusCode: 301),
                                          listenerID: listener.id)
            }
            .font(.callout)
            Button("Remove listener", role: .destructive) {
                model.removeListener(id: listener.id)
            }
            .font(.callout)
        }
    }

    /// Editor for a listener that is already a redirect listener.
    @ViewBuilder
    private func redirectEditor(_ listener: Listener, _ redirect: ListenerRedirect) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Label("Redirect listener — every request is redirected; no routes are served.",
                  systemImage: "arrow.right.circle.fill")
                .font(.callout)
                .foregroundStyle(.secondary)

            HStack {
                Text("Redirect to")
                TextField("https://host:port{http.request.uri}", text: Binding(
                    get: { redirect.uri },
                    set: { model.setListenerRedirect(ListenerRedirect(uri: $0, statusCode: redirect.statusCode), listenerID: listener.id) }))
                    .textFieldStyle(.roundedBorder)
            }
            .font(.callout)

            HStack {
                Text("Status")
                Picker("", selection: Binding(
                    get: { redirect.statusCode },
                    set: { model.setListenerRedirect(ListenerRedirect(uri: redirect.uri, statusCode: $0), listenerID: listener.id) })) {
                    Text("301 permanent").tag(301)
                    Text("302 temporary").tag(302)
                }
                .labelsHidden()
                .frame(width: 160)
                Spacer()
                Button("Remove redirect", role: .destructive) {
                    model.setListenerRedirect(nil, listenerID: listener.id)
                }
                .font(.callout)
            }

            Text("Placeholders: {host} = incoming hostname, {uri} = path+query. E.g. https://{host}:8443{uri} keeps the host and path while moving to the TLS port.")
                .font(.caption)
                .foregroundStyle(.secondary)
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
                        featureRoute = FeatureTarget(listenerID: listenerID,
                                                     vhostID: vhost.id, routeID: route.id)
                    } label: {
                        Image(systemName: "slider.horizontal.3")
                    }
                    .buttonStyle(.plain)
                    .foregroundStyle(.secondary)
                    .help("Route features (rewrite, headers, LB, health, IP filter)")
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
                TextField("Backend host:port (optional — set later in the route editor)", text: $newDial)
                Button("Add route") {
                    // Dial optional: an empty dial creates an unconfigured
                    // route and opens its editor immediately, where the user
                    // can pick a Kubernetes HTTPRoute backend (bug fix
                    // 2026-12-06: previously a host:port was required first).
                    let routeID = model.addRoute(
                        to: vhost.id, in: listenerID,
                        pathPrefix: newPrefix.isEmpty ? "/*" : newPrefix,
                        dial: newDial)
                    newDial = ""
                    if let routeID {
                        featureRoute = FeatureTarget(listenerID: listenerID,
                                                     vhostID: vhost.id, routeID: routeID)
                    }
                }
            }
            .textFieldStyle(.roundedBorder)
            .font(.callout)
        }
        .padding(8)
        .background(.quaternary.opacity(0.25), in: RoundedRectangle(cornerRadius: 8))
    }
}