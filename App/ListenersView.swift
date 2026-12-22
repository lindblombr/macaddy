import SwiftUI
import MacGatewayCore

/// Listeners & Routes editor. Edits are validated against the proxy, then
/// applied atomically. Route array order is explicit Caddy match precedence.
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
    @State private var vhostPendingDeletion: VHostDeletion?

    struct FeatureTarget: Identifiable, Equatable {
        let id = UUID()
        let listenerID: UUID
        let vhostID: UUID
        let routeID: UUID
    }

    struct VHostDeletion: Identifiable {
        let id = UUID()
        let listenerID: UUID
        let vhost: VHost
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                Text("Listeners & Routes").font(.largeTitle.bold())
                Text("Each edit is validated against the proxy, then applied atomically. Routes are matched in the order shown; drag or use the arrows to change precedence.")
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
        .alert("Delete vhost?", isPresented: Binding(
            get: { vhostPendingDeletion != nil },
            set: { if !$0 { vhostPendingDeletion = nil } }
        )) {
            Button("Cancel", role: .cancel) { vhostPendingDeletion = nil }
            if let deletion = vhostPendingDeletion {
                Button("Delete", role: .destructive) {
                    model.removeVHost(id: deletion.vhost.id, in: deletion.listenerID)
                    vhostPendingDeletion = nil
                }
            }
        } message: {
            if let deletion = vhostPendingDeletion {
                Text("Remove \(deletion.vhost.hosts.isEmpty ? "the catch-all vhost" : deletion.vhost.hosts.joined(separator: ", ")) and all of its routes? This changes the live configuration after validation.")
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
                redirectEditor(listener, redirect)
            } else {
                redirectSetup(listener)
            }
        }
    }

    @ViewBuilder
    private func portEditor(_ listener: Listener) -> some View {
        HStack {
            Text("Bound port").font(.callout)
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

    @ViewBuilder
    private func redirectEditor(_ listener: Listener, _ redirect: ListenerRedirect) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Label("Redirect listener — every known vhost is redirected; unknown hosts return 404.",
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

            Text("Placeholders: {host} = incoming hostname, {uri} = path+query. Known vhosts redirect to themselves; unknown hosts return 404.")
                .font(.caption)
                .foregroundStyle(.secondary)
        }
    }

    @ViewBuilder
    private func vhostRow(_ vhost: VHost, listenerID: UUID) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Toggle(isOn: Binding(
                    get: { vhost.isEnabled },
                    set: { model.setVHostEnabled($0, id: vhost.id, in: listenerID) }
                )) {
                    Text(vhost.hosts.isEmpty ? "* (any host)" : vhost.hosts.joined(separator: ", "))
                        .font(.subheadline.weight(.medium))
                        .strikethrough(!vhost.isEnabled)
                }
                .toggleStyle(.switch)
                Spacer()
                Button("Sort by specificity") {
                    model.sortRoutesByPrecedence(in: listenerID, vhostID: vhost.id)
                }
                .font(.caption)
                .disabled(vhost.routes.count < 2)
                .help("Explicitly order specific paths before broader wildcards")
                Button {
                    vhostPendingDeletion = VHostDeletion(listenerID: listenerID, vhost: vhost)
                } label: {
                    Image(systemName: "trash")
                }
                .buttonStyle(.plain)
                .foregroundStyle(.red)
                .help("Delete vhost and all its routes")
            }

            ForEach(Array(vhost.routes.enumerated()), id: \.element.id) { index, route in
                routeRow(route, index: index, count: vhost.routes.count,
                         listenerID: listenerID, vhostID: vhost.id)
            }

            HStack(spacing: 8) {
                TextField("Path prefix", text: $newPrefix).frame(width: 120)
                TextField("Backend host:port (optional — set later in the route editor)", text: $newDial)
                Button("Add route") {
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
        .opacity(vhost.isEnabled ? 1 : 0.65)
        .background(.quaternary.opacity(0.25), in: RoundedRectangle(cornerRadius: 8))
    }

    @ViewBuilder
    private func routeRow(_ route: Route, index: Int, count: Int,
                          listenerID: UUID, vhostID: UUID) -> some View {
        HStack(spacing: 6) {
            Image(systemName: "line.3.horizontal")
                .foregroundStyle(.secondary)
                .help("Drag this row to reorder; Caddy matches routes in list order")
            VStack(alignment: .leading, spacing: 2) {
                Text(route.pathPrefix)
                    .font(.callout).monospaced()
                    .strikethrough(!route.isEnabled)
                if !route.isEnabled {
                    Text("Disabled — excluded from Caddy config")
                        .font(.caption2).foregroundStyle(.orange)
                }
            }
            Text("→").foregroundStyle(.secondary)
            ForEach(route.upstreams) { up in
                Text(up.dial).font(.callout).monospaced()
            }
            Spacer()
            Toggle(isOn: Binding(
                get: { route.isEnabled },
                set: { model.setRouteEnabled($0, routeID: route.id, in: listenerID, vhostID: vhostID) }
            )) {
                Text(route.isEnabled ? "Enabled" : "Disabled")
            }
            .toggleStyle(.switch)
            .labelsHidden()
            Button {
                model.moveRoute(from: index, to: index - 1, in: listenerID, vhostID: vhostID)
            } label: { Image(systemName: "chevron.up") }
                .buttonStyle(.plain).disabled(index == 0)
                .help("Move route earlier (higher precedence)")
            Button {
                model.moveRoute(from: index, to: index + 1, in: listenerID, vhostID: vhostID)
            } label: { Image(systemName: "chevron.down") }
                .buttonStyle(.plain).disabled(index == count - 1)
                .help("Move route later (lower precedence)")
            Button {
                featureRoute = FeatureTarget(listenerID: listenerID,
                                             vhostID: vhostID, routeID: route.id)
            } label: {
                Image(systemName: "slider.horizontal.3")
            }
            .buttonStyle(.plain)
            .foregroundStyle(.secondary)
            .help("Route features (rewrite, headers, LB, health, IP filter)")
            Button {
                model.removeRoute(routeID: route.id, in: listenerID, vhostID: vhostID)
            } label: {
                Image(systemName: "trash")
            }
            .buttonStyle(.plain)
            .foregroundStyle(.secondary)
            .help("Delete route")
        }
        .onDrag {
            NSItemProvider(object: route.id.uuidString as NSString)
        }
        .onDrop(of: [.text], delegate: RouteDropDelegate { sourceID in
            guard let source = model.config.listeners
                .first(where: { $0.id == listenerID })?
                .vhosts.first(where: { $0.id == vhostID })?
                .routes.firstIndex(where: { $0.id == sourceID }) else { return }
            model.moveRoute(from: source, to: index, in: listenerID, vhostID: vhostID)
        })
    }
}