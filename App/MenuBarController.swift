import AppKit
import MacGatewayCore

/// Issue #15: menu bar (NSStatusItem) control surface for Macaddy.
///
/// Always visible — including when the app launches at login (#13) with no
/// window rendered, where it is the primary interaction point. Shows runtime
/// state, the vhosts → backends currently being served, the DDNS external IP,
/// navigation to every sidebar panel, and a Quit that stops the proxy and
/// terminates the app ("shut off everything").
///
/// Built with AppKit NSStatusItem (not SwiftUI MenuBarExtra) because:
/// - it lives in the existing AppDelegate lifecycle, no extra scene;
/// - the menu is rebuilt from the model on demand (menuNeedsUpdate), so it
///   never goes stale between polls;
/// - no new dependencies.
///
/// Threading: NSStatusItem/NSMenu are AppKit main-thread objects and the
/// delegate callback always arrives on the main thread, so this class is a
/// plain NSObject (NOT @MainActor). The only cross-actor touch is reading the
/// @MainActor model, done via a main-actor Task in menuNeedsUpdate. The menu
/// itself is never passed across an actor boundary.
final class MenuBarController: NSObject {
    /// Shared instance. nonisolated(unsafe) is sound: the only mutable state
    /// (statusItem, model) is touched exclusively on the main thread —
    /// attach/detach from applicationDidFinishLaunching, the menu delegate
    /// callback, and the @objc actions, all main-thread. Swift 6 can't prove
    /// that for a plain NSObject singleton, so we assert it.
    nonisolated(unsafe) static let shared = MenuBarController()

    private var statusItem: NSStatusItem?
    /// Weak, and only ever read/written from the main actor (attach is called
    /// from applicationDidFinishLaunching; the rebuild Task hops to @MainActor).
    /// nonisolated(unsafe) is sound here: single-threaded main-actor access,
    /// guarded by the Task { @MainActor } hop.
    nonisolated(unsafe) private weak var model: GatewayAppModel?

    private override init() {}

    /// Attach the status item to the model. Called once from
    /// AppDelegate.applicationDidFinishLaunching (main actor).
    @MainActor
    func attach(to model: GatewayAppModel) {
        self.model = model
        guard statusItem == nil else { return }
        let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        if let button = item.button {
            button.image = NSImage(systemSymbolName: "network", accessibilityDescription: "Macaddy")
            button.image?.isTemplate = true
        }
        let menu = NSMenu()
        menu.delegate = self
        item.menu = menu
        statusItem = item
    }

    /// Detach (used on terminate; keeps the bar clean if the app ever lives
    /// on without a window).
    @MainActor
    func detach() {
        if let item = statusItem {
            NSStatusBar.system.removeStatusItem(item)
            statusItem = nil
        }
    }
}

// MARK: - Menu construction

extension MenuBarController: NSMenuDelegate {
    nonisolated func menuNeedsUpdate(_ menu: NSMenu) {
        // AppKit guarantees this runs on the main thread. The model is a
        // @MainActor object, so snapshot its display state on the main actor
        // (synchronously — we're already on the main thread, so the hop
        // returns immediately), then build the menu here. The NSMenu and the
        // snapshot never cross an actor boundary as captured values.
        //
        // `self` is captured only to read the nonisolated(unsafe) `model`
        // reference; the whole closure runs on the main thread and the model
        // is only ever touched from the main actor, so this is sound.
        let modelRef = self.model
        let snapshot = MainActor.assumeIsolated {
            guard let model = modelRef else { return MenuSnapshot.empty }
            return MenuSnapshot(model: model)
        }
        Self.build(into: menu, snapshot: snapshot)
    }

    /// Build the menu contents from a display snapshot. Pure AppKit, no actor
    /// isolation needed (called on the main thread from menuNeedsUpdate).
    private static func build(into menu: NSMenu, snapshot: MenuSnapshot) {
        menu.removeAllItems()

        // --- Status header (disabled, informational) ---
        let stateItem = NSMenuItem(title: "Gateway: \(snapshot.stateText)",
                                   action: nil, keyEquivalent: "")
        stateItem.isEnabled = false
        // Colored dot via an attributed title.
        stateItem.attributedTitle = Self.coloredDot(snapshot.stateColor)
            .appending(NSAttributedString(string: " \(snapshot.stateText)"))
        menu.addItem(stateItem)

        // --- vhosts → backends ---
        let routes = snapshot.routeLines
        if routes.isEmpty {
            let none = NSMenuItem(title: "No vhosts configured", action: nil, keyEquivalent: "")
            none.isEnabled = false
            menu.addItem(none)
        } else {
            for line in routes {
                let item = NSMenuItem(title: line, action: nil, keyEquivalent: "")
                item.isEnabled = false
                menu.addItem(item)
            }
        }

        // --- DDNS external IP ---
        if let ipText = snapshot.ddnsLine {
            let ipItem = NSMenuItem(title: ipText, action: nil, keyEquivalent: "")
            ipItem.isEnabled = false
            menu.addItem(ipItem)
        }

        menu.addItem(.separator())

        // --- Navigation: every sidebar panel ---
        for panel in Self.panels {
            let item = NSMenuItem(title: panel.title,
                                  action: #selector(MenuBarController.navigate(_:)), keyEquivalent: "")
            item.target = MenuBarController.shared
            // representedObject must be an ObjC-bridgable type for the
            // as? String cast in navigate() to succeed — store the RAW VALUE,
            // not the enum (storing the enum made every cast fail silently,
            // so menu clicks did nothing; user-reported 2026-12-12).
            item.representedObject = panel.id.rawValue
            menu.addItem(item)
        }

        menu.addItem(.separator())

        // --- Quit (shut off everything) ---
        let quit = NSMenuItem(title: "Quit Macaddy",
                              action: #selector(MenuBarController.quitApp), keyEquivalent: "q")
        quit.target = MenuBarController.shared
        menu.addItem(quit)
    }

    // MARK: - Actions

    @objc private func navigate(_ sender: NSMenuItem) {
        guard let raw = sender.representedObject as? String,
              let panel = PanelID(rawValue: raw) else { return }
        Task { @MainActor in WindowRouter.shared.show(panel: panel) }
    }

    @objc private func quitApp() {
        // "Shut off everything": stop the proxy (reaps the Caddy child),
        // then terminate. applicationShouldTerminate does the graceful stop +
        // reap; terminating here routes through it.
        NSApp.terminate(nil)
    }

    // MARK: - Formatting helpers

    private struct Panel {
        let title: String
        let id: PanelID
    }

    /// The 12 sidebar panels, in sidebar order.
    private static let panels: [Panel] = [
        .init(title: "Overview",          id: .overview),
        .init(title: "Listeners & Routes", id: .listeners),
        .init(title: "TLS",               id: .tls),
        .init(title: "DDNS",              id: .ddns),
        .init(title: "Authentication",    id: .auth),
        .init(title: "Activity",          id: .activity),
        .init(title: "Metrics",           id: .metrics),
        .init(title: "Doctor",            id: .doctor),
        .init(title: "History",           id: .history),
        .init(title: "Config",            id: .config),
        .init(title: "Requests",          id: .requests),
        .init(title: "Logs",              id: .logs),
    ]

    static func stateText(_ state: ProxyRuntime.State) -> String {
        switch state {
        case .stopped: return "Stopped"
        case .starting: return "Starting…"
        case .running: return "Running"
        case .stopping: return "Stopping…"
        case .crashed: return "Crashed"
        case .backoff: return "Retrying…"
        }
    }

    static func stateColor(_ state: ProxyRuntime.State) -> NSColor {
        switch state {
        case .running: return .systemGreen
        case .crashed, .backoff: return .systemOrange
        case .starting, .stopping: return .systemYellow
        default: return .systemGray
        }
    }

    private static func coloredDot(_ color: NSColor) -> NSAttributedString {
        let dot = NSAttributedString(string: "●", attributes: [.foregroundColor: color])
        return dot
    }

    /// vhosts → backend dials, one line per route, from the model.
    /// Mirrors what ConfigEngine renders: k8s routes show the resolved dial
    /// (or "resolving"), static routes show their upstream dial.
    static func servedRoutes(_ config: GatewayConfig) -> [String] {
        var lines: [String] = []
        for listener in config.listeners where listener.redirect == nil {
            for vhost in listener.vhosts {
                let host = vhost.hosts.first ?? "(no host)"
                for route in vhost.routes {
                    let target: String
                    if let k8s = route.k8sBackend {
                        // The resolved dial lives in route.upstreams (the
                        // watcher writes it there); k8sBackend is the
                        // declaration.
                        if let dial = route.upstreams.first?.dial {
                            target = "k8s \(k8s.namespace)/\(k8s.name) → \(dial)"
                        } else {
                            target = "k8s \(k8s.namespace)/\(k8s.name) → resolving…"
                        }
                    } else if let dial = route.upstreams.first?.dial {
                        target = dial
                    } else {
                        target = "(no backend)"
                    }
                    lines.append("\(host) → \(target)")
                }
            }
        }
        return lines
    }
}

/// Issue #15: an immutable snapshot of everything the menu bar displays,
/// captured from the @MainActor model on the main thread. Decouples the
/// AppKit menu construction (pure, synchronous, main-thread) from the
/// actor-isolated model, so no actor-isolated value is ever captured into a
/// Sendable closure or passed across an isolation boundary.
struct MenuSnapshot: Sendable {
    let stateText: String
    let stateColor: NSColor
    let routeLines: [String]
    let ddnsLine: String?

    init(stateText: String, stateColor: NSColor, routeLines: [String], ddnsLine: String?) {
        self.stateText = stateText
        self.stateColor = stateColor
        self.routeLines = routeLines
        self.ddnsLine = ddnsLine
    }

    static let empty = MenuSnapshot(stateText: "Stopped", stateColor: NSColor.systemGray,
                                    routeLines: [], ddnsLine: nil)

    @MainActor
    init(model: GatewayAppModel) {
        let state = model.runtimeState
        self.stateText = MenuBarController.stateText(state)
        self.stateColor = MenuBarController.stateColor(state)
        self.routeLines = MenuBarController.servedRoutes(model.config)
        if let ddns = model.config.ddns, ddns.enabled, !ddns.hostname.isEmpty {
            self.ddnsLine = model.lastDDNSIP.map { "DDNS: \(ddns.hostname) → \($0)" }
                ?? "DDNS: \(ddns.hostname) → (resolving…)"
        } else {
            self.ddnsLine = nil
        }
    }
}

extension NSAttributedString {
    /// Append another attributed string, preserving attributes.
    func appending(_ other: NSAttributedString) -> NSAttributedString {
        let result = NSMutableAttributedString(attributedString: self)
        result.append(other)
        return result
    }
}