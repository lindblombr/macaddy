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
final class WindowRouter {
    static let shared = WindowRouter()

    /// The panel the next-rendered window should select. ContentView reads
    /// and clears this on appear. nil = "just show the window, keep current
    /// panel".
    private(set) var pendingPanel: PanelID?

    private init() {}

    /// Show the main window, optionally selecting a panel.
    func show(panel: PanelID? = nil) {
        pendingPanel = panel
        NSApp.activate(ignoringOtherApps: true)
        // If no visible window exists, nudge SwiftUI to create one. The
        // reliable AppKit path for a WindowGroup app is the standard
        // "newWindowForTab:" action (what ⌘N / the reopen flow dispatch).
        // If a window already exists, activation above brings it forward.
        let hasVisible = NSApp.windows.contains { $0.isVisible && $0.canBecomeMain }
        if !hasVisible {
            NSApp.unhide(nil)
            let sel = Selector(("newWindowForTab:"))
            if NSApp.responds(to: sel) {
                NSApp.sendAction(sel, to: nil, from: nil)
            }
        }
    }

    /// ContentView calls this on appear to pick up a pending panel request.
    func consumePendingPanel() -> PanelID? {
        defer { pendingPanel = nil }
        return pendingPanel
    }
}