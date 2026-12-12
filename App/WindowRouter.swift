import AppKit
import SwiftUI
import os.log

/// Issue #15: panel identifiers. Retained from the (removed) per-panel menu
/// navigation for API compatibility; the menu bar now has a single
/// "Show Macaddy" item (user request 2026-12-12: "keep this simple").
enum PanelID: String, CaseIterable, Sendable {
    case overview, listeners, tls, ddns, auth, activity
    case metrics, doctor, history, config, requests, logs
}

/// Issue #15: routes a "show the window" request from the menu bar (or any
/// AppKit context) to the SwiftUI window.
///
/// Simplified 2026-12-12 per user request: the per-panel navigation items
/// were removed — this now just brings the main window up, in every state:
/// - window exists + visible      -> activate + bring to front
/// - window exists + miniaturized -> deminiaturize + front
/// - window exists + hidden       -> unhide + front
/// - no window at all             -> SwiftUI's newWindowForTab: (File > New
///   Window command)
///
/// Every step logs to os_log (subsystem com.macaddy.app, category nav).
/// NOTE: `log show` skips .info by default — use `log show --info` to see
/// these (the earlier "no events" report may simply have been the missing
/// --info flag).
@MainActor
final class WindowRouter {
    static let shared = WindowRouter()

    private static let log = OSLog(subsystem: "com.macaddy.app", category: "nav")

    /// SwiftUI's openWindow action, captured from ContentView's environment.
    /// Used when no window exists: openWindow(id: "main") is the SUPPORTED
    /// programmatic way to create a WindowGroup window (sendAction's
    /// newWindowForTab: has no handler when no window is open — the closed-
    /// window failure the user reported 2026-12-12).
    nonisolated(unsafe) static var openWindow: ((String) -> Void)?

    private init() {}

    /// Show the main window. `panel` is retained in the signature for source
    /// compatibility but currently unused (per-panel navigation removed).
    func show(panel: PanelID? = nil) {
        os_log("show(panel: %{public}@)", log: Self.log, type: .info,
               panel?.rawValue ?? "nil")

        // App-level: activate + unhide so the app's windows can come forward.
        NSApp.activate(ignoringOtherApps: true)
        NSApp.unhide(nil)

        // Real content windows are titled; panels and the borderless
        // status-item window are not.
        let contentWindows = NSApp.windows.filter { $0.styleMask.contains(.titled) }
        let states = contentWindows.map { win -> String in
            [win.isVisible ? "visible" : "hidden",
             win.isMiniaturized ? "minimized" : "demini",
             String(describing: type(of: win))]
            .joined(separator: "/")
        }.joined(separator: " | ")
        os_log("windows: total=%{public}d content=%{public}d [%{public}s]",
               log: Self.log, type: .info,
               NSApp.windows.count, contentWindows.count, states)

        if contentWindows.isEmpty {
            // No window exists (closed, or headless login launch). Use
            // SwiftUI's openWindow action (captured from ContentView's
            // environment) — the supported programmatic window creation.
            // Fallback: sendAction(newWindowForTab:) for the pre-id path.
            if let open = Self.openWindow {
                os_log("no content window — openWindow(id:main)", log: Self.log, type: .info)
                open("main")
            } else {
                let sent = NSApp.sendAction(Selector(("newWindowForTab:")), to: nil, from: nil)
                os_log("openWindow NOT captured — sendAction handled=%{public}d",
                       log: Self.log, type: .info, sent ? 1 : 0)
            }
        } else {
            for win in contentWindows {
                if win.isMiniaturized { win.deminiaturize(nil) }
                if !win.isVisible { win.orderFrontRegardless() }
                win.makeKeyAndOrderFront(nil)
            }
        }
    }
}