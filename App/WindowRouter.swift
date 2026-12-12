import AppKit

/// Issue #15: the panel identifiers used by the menu bar's navigation items.
/// Mirrors ContentView.Panel but is a plain enum so AppKit code (MenuBar-
/// Controller) and SwiftUI (ContentView) can share it without a dependency
/// cycle. ContentView maps these to its own Panel on navigation.
enum PanelID: String, CaseIterable, Sendable {
    case overview, listeners, tls, ddns, auth, activity
    case metrics, doctor, history, config, requests, logs
}

/// Issue #15: routes a "show this panel" request from the menu bar (or any
/// AppKit context) to the SwiftUI window. When no window is open (login-item
/// launch, #13), it opens one and selects the panel; when a window exists it
/// brings it to the front and switches panels.
///
/// Implemented via NSApp's activation + a pending-panel handoff that
/// ContentView observes. Keeping the handoff here (not in the model) keeps
/// the model UI-free.
@MainActor
final class WindowRouter: ObservableObject {
    static let shared = WindowRouter()

    /// The panel the next-rendered window should select. ContentView reads
    /// and clears this on appear. nil = "just show the window, keep current
    /// panel".
    private(set) var pendingPanel: PanelID?

    /// Monotonic counter bumped on every show(panel:) request. ContentView
    /// observes this via onChange so a menu-bar navigation switches the panel
    /// EVEN WHEN the window is already open (onAppear only fires once). 0 =
    /// no request pending.
    @Published private(set) var pendingToken: Int = 0

    private init() {}

    /// Show the main window, optionally selecting a panel.
    func show(panel: PanelID? = nil) {
        pendingPanel = panel
        pendingToken += 1
        NSApp.activate(ignoringOtherApps: true)
        NSApp.unhide(nil)
        // A WindowGroup app with NO live window needs an explicit "create a
        // window" action — activation alone does not create one. The supported
        // path is SwiftUI's `newWindowForTab:` (wired to File > New Window,
        // added in MacaddyApp .commands). The old code checked
        // `NSApp.responds(to:)` first, which is false for a responder-chain
        // action like this, so it silently did nothing (user-reported
        // 2026-12-12: menu items didn't re-open the window). sendAction walks
        // the responder chain and reaches the WindowGroup's handler.
        let hasVisible = NSApp.windows.contains { $0.isVisible && $0.canBecomeMain }
        if !hasVisible {
            NSApp.sendAction(Selector(("newWindowForTab:")), to: nil, from: nil)
        }
    }

    /// ContentView calls this on appear (and on every pendingToken change) to
    /// pick up a pending panel request. Resets the token to 0 so the NEXT
    /// request for the same panel still fires onChange.
    func consumePendingPanel() -> PanelID? {
        defer { pendingPanel = nil; pendingToken = 0 }
        return pendingPanel
    }
}