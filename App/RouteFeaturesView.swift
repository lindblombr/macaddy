import SwiftUI
import MacGatewayCore

/// Per-route M2 feature editor (SPEC VH-5..VH-7). Presented as a sheet from
/// the Listeners view. Every toggle/edit triggers validate-then-apply.
struct RouteFeaturesView: View {
    @Bindable var model: GatewayAppModel
    @Environment(\.dismiss) private var dismiss
    let listenerID: UUID
    let vhostID: UUID
    let route: Route

    // Local drafts, applied on "Done".
    @State private var stripPrefix = ""
    @State private var stripSuffix = ""
    @State private var regexFind = ""
    @State private var regexReplace = ""
    @State private var setHeaderKey = ""
    @State private var setHeaderValue = ""
    @State private var deleteHeaderName = ""
    @State private var responseHeaderKey = ""
    @State private var responseHeaderValue = ""
    @State private var lbPolicy: LoadBalancingPolicy?
    @State private var healthActive = false
    @State private var healthURI = "/health"
    @State private var healthPassive = false
    @State private var compression = false
    @State private var ipMode: IPFilter.Mode = .deny
    @State private var ipCIDR = ""
    // Coraza WAF drafts.
    @State private var wafEnabled = false
    @State private var wafMode: WAFConfig.Mode = .detect
    @State private var wafParanoia = 1
    @State private var wafExtra = ""
    @State private var loaded = false

    // Issue #19: advanced proxy options (collapsible "Advanced" section).
    @State private var advExpanded = false
    @State private var streaming = false          // flush_interval = -1
    @State private var streamTimeout = ""        // seconds, empty = default
    @State private var dialTimeout = ""
    @State private var readTimeout = ""
    @State private var writeTimeout = ""
    @State private var responseHeaderTimeout = ""
    @State private var lbRetryCount = ""
    @State private var lbTryDuration = ""
    @State private var trustedProxiesText = ""   // comma-separated CIDRs
    @State private var proxyMethod = ""
    @State private var terminalRoute = false
    // M8: backend kind + cascading k8s dropdowns.
    @State private var backendKind: BackendKind = .host
    @State private var kubePath = "~/.kube/config"
    @State private var kubeContexts: [String] = []
    @State private var kubeContext: String?
    @State private var namespaces: [String] = []
    @State private var namespace: String?
    @State private var httpRoutes: [String] = []
    @State private var httpRoute: String?
    @State private var resolutionText: String = ""
    @State private var loadingDropdowns = false
    @State private var dropdownError: String?

    enum BackendKind: String, CaseIterable { case host, kubernetes }

    /// Tri-state route auth picker (nil=inherit, .none=public, .portal=gated).
    enum AuthChoice: Hashable { case inherit, none, portal }

    private var authSelection: Binding<AuthChoice> {
        Binding(
            get: {
                switch route.auth {
                case Optional<RouteAuth>.none: return .inherit
                case .some(.none): return .none
                case .some(.portal), .some(.api): return .portal
                }
            },
            set: { choice in
                let value: RouteAuth?
                switch choice {
                case .inherit: value = nil
                case .none: value = RouteAuth.none
                case .portal: value = .portal
                }
                model.setRouteAuth(value, in: listenerID, vhostID: vhostID, routeID: route.id)
            })
    }

    var body: some View {
        Form {
            Section("Backend") {
                Picker("Type", selection: $backendKind) {
                    Text("Host (host:port)").tag(BackendKind.host)
                    Text("Kubernetes HTTPRoute").tag(BackendKind.kubernetes)
                }
                .pickerStyle(.segmented)
                .onChange(of: backendKind) { _, kind in
                    if kind == .kubernetes {
                        if route.k8sBackend != nil {
                            kubePath = route.k8sBackend?.kubeconfigPath ?? kubePath
                            kubeContext = route.k8sBackend?.context
                            namespace = route.k8sBackend?.namespace
                            httpRoute = route.k8sBackend?.name
                        }
                        Task { await loadDropdowns() }
                    } else {
                        model.setK8sBackend(nil, in: listenerID, vhostID: vhostID, routeID: route.id)
                    }
                }

                if backendKind == .kubernetes {
                    TextField("Kubeconfig path", text: $kubePath)
                        .onSubmit { Task { await loadDropdowns() } }
                    Picker("Context", selection: $kubeContext) {
                        Text("current-context").tag(Optional<String>.none)
                        ForEach(kubeContexts, id: \.self) { c in
                            Text(c).tag(Optional(c))
                        }
                    }
                    .onChange(of: kubeContext) { _, _ in
                        namespace = nil; httpRoute = nil; resolutionText = ""
                        Task { await loadNamespaces() }
                    }
                    Picker("Namespace", selection: $namespace) {
                        Text(loadingDropdowns ? "Loading…" : "Select…").tag(Optional<String>.none)
                        ForEach(namespaces, id: \.self) { ns in
                            Text(ns).tag(Optional(ns))
                        }
                    }
                    .disabled(kubeContexts.isEmpty && namespace == nil)
                    .onChange(of: namespace) { _, _ in
                        httpRoute = nil; resolutionText = ""
                        Task { await loadHTTPRoutes() }
                    }
                    Picker("HTTPRoute", selection: $httpRoute) {
                        Text(namespaces.isEmpty ? "Select a namespace first" : "Select…").tag(Optional<String>.none)
                        ForEach(httpRoutes, id: \.self) { r in
                            Text(r).tag(Optional(r))
                        }
                    }
                    .onChange(of: httpRoute) { _, _ in
                        Task { await updateResolution() }
                    }
                    Button("Apply k8s backend") { applyK8sBackend() }
                        .disabled(namespace == nil || httpRoute == nil)

                    if !resolutionText.isEmpty {
                        Text(resolutionText)
                            .font(.caption.monospaced())
                            .foregroundStyle(.secondary)
                    }
                    if let dropdownError {
                        Text(dropdownError)
                            .font(.caption)
                            .foregroundStyle(.red)
                    }
                    Text("The gateway resolves the HTTPRoute's Gateway address and keeps it current (the watcher re-renders on cluster restarts). If the cluster is briefly unreachable, the last-known-good address keeps serving.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                } else {
                    Text(route.upstreams.isEmpty
                         ? "No backend resolved yet."
                         : route.upstreams.map(\.dial).joined(separator: ", "))
                        .font(.callout.monospaced())
                        .foregroundStyle(.secondary)
                }
            }
            Section("Path rewrite") {
                TextField("Strip prefix (e.g. /api)", text: $stripPrefix)
                TextField("Strip suffix (e.g. .html)", text: $stripSuffix)
                TextField("Regex find", text: $regexFind)
                TextField("Regex replace", text: $regexReplace)
                Button("Apply rewrite") { commitRewrite() }
            }
            Section("Request headers") {
                HStack {
                    TextField("Header", text: $setHeaderKey)
                    TextField("Value", text: $setHeaderValue)
                    Button("Set") { commitSetHeader() }
                }
                HStack {
                    TextField("Delete header", text: $deleteHeaderName)
                    Button("Delete") { commitDeleteHeader() }
                }
                headerList(route.headers?.request.setHeaders ?? [:],
                           deletes: route.headers?.request.deleteHeaders ?? [])
            }
            Section("Response headers") {
                HStack {
                    TextField("Header", text: $responseHeaderKey)
                    TextField("Value", text: $responseHeaderValue)
                    Button("Set") { commitResponseHeader() }
                }
            }
            Section("Load balancing") {
                Picker("Policy", selection: $lbPolicy) {
                    Text("Default (round robin)").tag(Optional<LoadBalancingPolicy>.none)
                    ForEach(LoadBalancingPolicy.allCases, id: \.self) { p in
                        Text(p.rawValue.replacingOccurrences(of: "_", with: " ").capitalized).tag(Optional(p))
                    }
                }
            }
            Section("Health checks") {
                Toggle("Active checks", isOn: $healthActive)
                if healthActive {
                    TextField("Check URI", text: $healthURI)
                }
                Toggle("Passive checks", isOn: $healthPassive)
            }
            Section("Misc") {
                Toggle("Compression (gzip/zstd)", isOn: $compression)
            }
            Section("Authentication") {
                Picker("Require login", selection: authSelection) {
                    Text("Inherit (gated when auth enabled)").tag(AuthChoice.inherit)
                    Text("No login (public)").tag(AuthChoice.none)
                    Text("Login required").tag(AuthChoice.portal)
                }
                .pickerStyle(.radioGroup)
                Text("Applies to this route only. Bypass paths in the Authentication panel skip the gate entirely.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Section("IP filter") {
                Picker("Mode", selection: $ipMode) {
                    Text("Deny").tag(IPFilter.Mode.deny)
                    Text("Allow only").tag(IPFilter.Mode.allow)
                }
                .pickerStyle(.segmented)
                HStack {
                    TextField("CIDR (e.g. 10.0.0.0/8)", text: $ipCIDR)
                    Button("Add") { commitIP() }
                }
                ipList
            }
            Section("Web application firewall (Coraza)") {
                Toggle("Enable WAF (OWASP Coraza)", isOn: $wafEnabled)
                if wafEnabled {
                    Picker("Mode", selection: $wafMode) {
                        Text("Detect (log only)").tag(WAFConfig.Mode.detect)
                        Text("Block (deny 403)").tag(WAFConfig.Mode.block)
                    }
                    .pickerStyle(.segmented)
                    Stepper("Paranoia level: \(wafParanoia)", value: $wafParanoia, in: 1...4)
                    TextField("Extra directives (optional)", text: $wafExtra, axis: .vertical)
                        .lineLimit(1...4)
                    Text(wafMode == .detect
                         ? "Detect mode logs attacks but lets them through — start here, watch the Logs panel, then switch to Block once you've tuned it."
                         : "Block mode denies matching requests with 403. If legitimate traffic gets blocked, add an exception or drop back to Detect.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Button("Apply WAF settings") { commitWAF() }
                } else {
                    Text("No WAF on this route. Enabling adds the Coraza handler ahead of the proxy.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
            Section {
                DisclosureGroup(isExpanded: $advExpanded) {
                    // --- Streaming / long-running backends (LLM/SSE) ---
                    Toggle("Streaming (disable response buffering)", isOn: $streaming)
                    Text("Sets flush_interval = -1. Use for servers that stream (LLM token streams, SSE, websockets-upgrade). Without it Caddy buffers the response.")
                        .font(.caption).foregroundStyle(.secondary)
                    secondsField("Stream timeout (s)", text: $streamTimeout,
                                hint: "Max time for a streaming response. Empty = Caddy default.")

                    Divider()
                    Text("Transport timeouts").font(.subheadline.bold())
                    secondsField("Dial timeout (s)", text: $dialTimeout, hint: "Time to establish the upstream connection.")
                    secondsField("Read timeout (s)", text: $readTimeout, hint: "e.g. 3600 for a 1h LLM stream.")
                    secondsField("Write timeout (s)", text: $writeTimeout, hint: "")
                    secondsField("Response-header timeout (s)", text: $responseHeaderTimeout, hint: "Time to wait for upstream response headers.")

                    Divider()
                    Text("Load-balancing retries").font(.subheadline.bold())
                    TextField("Retry count", text: $lbRetryCount)
                    secondsField("Try duration (s)", text: $lbTryDuration,
                                hint: "How long to keep trying a healthy upstream before failing.")

                    Divider()
                    TextField("Trusted proxies (CIDRs, comma-sep)", text: $trustedProxiesText, axis: .vertical)
                        .lineLimit(1...3)
                    Text("e.g. 10.0.0.0/8, 127.0.0.1/8 — enables real-client-IP parsing from these ranges.")
                        .font(.caption).foregroundStyle(.secondary)
                    TextField("Override method (e.g. GET)", text: $proxyMethod)
                    Toggle("Terminal route (stop matching after this)", isOn: $terminalRoute)

                    Button("Apply advanced settings") { commitAdvanced() }
                        .disabled(!advancedHasChanges)
                } label: {
                    HStack {
                        Text("Advanced")
                        if advancedHasChanges {
                            Circle().fill(.orange).frame(width: 7, height: 7)
                        }
                    }
                }
            }
        }
        .formStyle(.grouped)
        .frame(minWidth: 460, minHeight: 520)
        .navigationTitle("Route features")
        .onAppear(perform: loadFromRoute)
        .toolbar {
            ToolbarItem(placement: .confirmationAction) {
                Button("Done") { dismiss() }
            }
        }
    }

    private var ipList: some View {
        ForEach(route.ipFilter?.cidrs ?? [], id: \.self) { cidr in
            HStack {
                Text(cidr)
                Spacer()
                Button {
                    commitRemoveIP(cidr)
                } label: { Image(systemName: "trash") }
                    .buttonStyle(.plain)
            }
        }
    }

    @ViewBuilder
    private func headerList(_ set: [String: String], deletes: [String]) -> some View {
        ForEach(set.sorted(by: { $0.key < $1.key }), id: \.key) { key, value in
            HStack {
                Text("\(key): \(value)").font(.callout)
                Spacer()
                Button { commitRemoveSetHeader(key) } label: { Image(systemName: "trash") }
                    .buttonStyle(.plain)
            }
        }
        ForEach(deletes, id: \.self) { name in
            HStack {
                Text("delete \(name)").font(.callout).foregroundStyle(.secondary)
                Spacer()
                Button { commitRemoveDeleteHeader(name) } label: { Image(systemName: "trash") }
                    .buttonStyle(.plain)
            }
        }
    }

    private func loadFromRoute() {
        guard !loaded else { return }
        loaded = true
        stripPrefix = route.rewrite?.stripPrefix ?? ""
        stripSuffix = route.rewrite?.stripSuffix ?? ""
        regexFind = route.rewrite?.regexFind ?? ""
        regexReplace = route.rewrite?.regexReplace ?? ""
        lbPolicy = route.loadBalancingPolicy
        healthActive = route.healthCheck?.activeEnabled ?? false
        healthURI = route.healthCheck?.activeURI ?? "/health"
        healthPassive = route.healthCheck?.passiveEnabled ?? false
        compression = route.compression ?? false
        ipMode = route.ipFilter?.mode ?? .deny
        wafEnabled = route.waf != nil
        wafMode = route.waf?.mode ?? .detect
        wafParanoia = route.waf?.paranoiaLevel ?? 1
        wafExtra = route.waf?.extraDirectives ?? ""
        // Issue #19: advanced proxy options.
        streaming = route.flushInterval == -1
        streamTimeout = route.streamTimeoutSeconds.map(String.init) ?? ""
        dialTimeout = route.proxyTransport?.dialTimeoutSeconds.map(String.init) ?? ""
        readTimeout = route.proxyTransport?.readTimeoutSeconds.map(String.init) ?? ""
        writeTimeout = route.proxyTransport?.writeTimeoutSeconds.map(String.init) ?? ""
        responseHeaderTimeout = route.proxyTransport?.responseHeaderTimeoutSeconds.map(String.init) ?? ""
        lbRetryCount = route.lbRetries?.retries.map(String.init) ?? ""
        lbTryDuration = route.lbRetries?.tryDurationSeconds.map(String.init) ?? ""
        trustedProxiesText = route.trustedProxies?.joined(separator: ", ") ?? ""
        proxyMethod = route.proxyMethod ?? ""
        terminalRoute = route.terminal ?? false
        // M8: reflect an existing k8s declaration in the picker.
        if let k8s = route.k8sBackend {
            backendKind = .kubernetes
            kubePath = k8s.kubeconfigPath
            kubeContext = k8s.context
            namespace = k8s.namespace
            httpRoute = k8s.name
            Task { await loadDropdowns() }
        }
    }

    // MARK: - Commit helpers (each writes the route then applies)

    private func mutateRoute(_ mutate: (inout Route) -> Void) {
        model.updateRouteFeatures(route.id, in: listenerID, vhostID: vhostID, mutate)
    }

    // MARK: - Issue #19: advanced proxy helpers

    /// A labeled numeric field with an optional hint caption.
    @ViewBuilder
    private func secondsField(_ label: String, text: Binding<String>, hint: String) -> some View {
        TextField(label, text: text)
        if !hint.isEmpty {
            Text(hint).font(.caption).foregroundStyle(.secondary)
        }
    }

    /// True when any advanced field differs from what's persisted on the route.
    private var advancedHasChanges: Bool {
        route.flushInterval != (streaming ? -1 : nil)
            || route.streamTimeoutSeconds != Int(streamTimeout)
            || route.proxyTransport?.readTimeoutSeconds != Int(readTimeout)
            || route.proxyTransport?.writeTimeoutSeconds != Int(writeTimeout)
            || route.proxyTransport?.dialTimeoutSeconds != Int(dialTimeout)
            || route.proxyTransport?.responseHeaderTimeoutSeconds != Int(responseHeaderTimeout)
            || route.lbRetries?.retries != Int(lbRetryCount)
            || route.lbRetries?.tryDurationSeconds != Int(lbTryDuration)
            || (route.trustedProxies?.joined(separator: ", ") ?? "") != trustedProxiesText
            || (route.proxyMethod ?? "") != proxyMethod
            || (route.terminal ?? false) != terminalRoute
    }

    private func commitAdvanced() {
        mutateRoute { r in
            r.flushInterval = streaming ? -1 : nil
            r.streamTimeoutSeconds = Int(streamTimeout)
            var t = r.proxyTransport ?? ProxyTransport()
            t.dialTimeoutSeconds = Int(dialTimeout)
            t.readTimeoutSeconds = Int(readTimeout)
            t.writeTimeoutSeconds = Int(writeTimeout)
            t.responseHeaderTimeoutSeconds = Int(responseHeaderTimeout)
            r.proxyTransport = t.isEmpty ? nil : t
            var lb = r.lbRetries ?? ProxyLBRetries()
            lb.retries = Int(lbRetryCount)
            lb.tryDurationSeconds = Int(lbTryDuration)
            r.lbRetries = lb.isEmpty ? nil : lb
            let cidrs = trustedProxiesText.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
            r.trustedProxies = cidrs.isEmpty ? nil : cidrs
            r.proxyMethod = proxyMethod.isEmpty ? nil : proxyMethod
            r.terminal = terminalRoute ? true : nil
        }
    }

    // MARK: - M8 k8s backend helpers

    private func loadDropdowns() async {
        loadingDropdowns = true
        dropdownError = nil
        kubeContexts = model.kubeContexts(path: kubePath)
        if kubeContexts.isEmpty {
            dropdownError = "No contexts found in \(kubePath) — check the path."
        }
        await loadNamespaces()
        loadingDropdowns = false
    }

    private func loadNamespaces() async {
        guard let ctx = kubeContext ?? kubeContexts.first else { return }
        dropdownError = nil
        do {
            namespaces = try await model.k8sNamespaces(kubeconfigPath: kubePath, context: ctx)
            if namespaces.isEmpty { dropdownError = "No namespaces found in the cluster." }
        } catch {
            namespaces = []
            dropdownError = GatewayAppModel.humanizeK8sError(error)
        }
    }

    private func loadHTTPRoutes() async {
        guard let ns = namespace else { return }
        dropdownError = nil
        do {
            httpRoutes = try await model.k8sHTTPRoutes(kubeconfigPath: kubePath,
                                                       context: kubeContext ?? kubeContexts.first,
                                                       namespace: ns)
            if httpRoutes.isEmpty { dropdownError = "No HTTPRoutes in \(ns)." }
        } catch {
            httpRoutes = []
            dropdownError = GatewayAppModel.humanizeK8sError(error)
        }
    }

    private func updateResolution() async {
        guard let ns = namespace, let r = httpRoute else { resolutionText = ""; return }
        let backend = K8sBackend(kubeconfigPath: kubePath, context: kubeContext,
                                 namespace: ns, name: r)
        if let address = await model.k8sResolution(backend) {
            resolutionText = "Resolves to \(address)"
        } else {
            resolutionText = "Resolution failed (cluster unreachable, route missing, or Local Network access denied)."
        }
    }

    private func applyK8sBackend() {
        guard let ns = namespace, let r = httpRoute else { return }
        let backend = K8sBackend(kubeconfigPath: kubePath, context: kubeContext,
                                 namespace: ns, name: r)
        model.setK8sBackend(backend, in: listenerID, vhostID: vhostID, routeID: route.id)
        dismiss()
    }

    private func commitRewrite() {
        mutateRoute { r in
            let rw = PathRewrite(
                stripPrefix: stripPrefix.isEmpty ? nil : stripPrefix,
                stripSuffix: stripSuffix.isEmpty ? nil : stripSuffix,
                regexFind: regexFind.isEmpty ? nil : regexFind,
                regexReplace: regexReplace.isEmpty ? nil : regexReplace)
            r.rewrite = rw.isEmpty ? nil : rw
        }
    }

    private func commitSetHeader() {
        guard !setHeaderKey.isEmpty else { return }
        mutateRoute { r in
            var hdr = r.headers ?? RouteHeaderConfig()
            hdr.request.setHeaders[setHeaderKey] = setHeaderValue
            r.headers = hdr
        }
        setHeaderKey = ""; setHeaderValue = ""
    }

    private func commitRemoveSetHeader(_ key: String) {
        mutateRoute { r in
            guard var hdr = r.headers else { return }
            hdr.request.setHeaders.removeValue(forKey: key)
            r.headers = hdr.request.isEmpty && hdr.response.isEmpty ? nil : hdr
        }
    }

    private func commitDeleteHeader() {
        guard !deleteHeaderName.isEmpty else { return }
        mutateRoute { r in
            var hdr = r.headers ?? RouteHeaderConfig()
            if !hdr.request.deleteHeaders.contains(deleteHeaderName) {
                hdr.request.deleteHeaders.append(deleteHeaderName)
            }
            r.headers = hdr
        }
        deleteHeaderName = ""
    }

    private func commitRemoveDeleteHeader(_ name: String) {
        mutateRoute { r in
            guard var hdr = r.headers else { return }
            hdr.request.deleteHeaders.removeAll { $0 == name }
            r.headers = hdr.request.isEmpty && hdr.response.isEmpty ? nil : hdr
        }
    }

    private func commitResponseHeader() {
        guard !responseHeaderKey.isEmpty else { return }
        mutateRoute { r in
            var hdr = r.headers ?? RouteHeaderConfig()
            hdr.response.setHeaders[responseHeaderKey] = responseHeaderValue
            r.headers = hdr
        }
        responseHeaderKey = ""; responseHeaderValue = ""
    }

    private func commitIP() {
        guard !ipCIDR.isEmpty else { return }
        mutateRoute { r in
            var filter = r.ipFilter ?? IPFilter(mode: ipMode)
            filter.mode = ipMode
            if !filter.cidrs.contains(ipCIDR) { filter.cidrs.append(ipCIDR) }
            r.ipFilter = filter
        }
        ipCIDR = ""
    }

    private func commitRemoveIP(_ cidr: String) {
        mutateRoute { r in
            guard var filter = r.ipFilter else { return }
            filter.cidrs.removeAll { $0 == cidr }
            r.ipFilter = filter.cidrs.isEmpty ? nil : filter
        }
    }

    private func commitWAF() {
        mutateRoute { r in
            guard wafEnabled else { r.waf = nil; return }
            r.waf = WAFConfig(
                mode: wafMode,
                paranoiaLevel: wafParanoia,
                extraDirectives: wafExtra.isEmpty ? nil : wafExtra)
        }
    }
}