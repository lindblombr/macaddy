import SwiftUI
import Darwin

/// Atomically-readable PID snapshot for the signal handler. The model writes
/// this on every start/restart/stop; the signal handler reads it without any
/// actor hop (signal contexts can't await). -1 = unknown/none.
///
/// Why nonisolated(unsafe) + plain Int32: single-word aligned writes/reads of
/// Int32 are atomic on all supported hardware; the signal handler must not
/// hop actors or allocate. This is the standard async-signal-safe pattern.
nonisolated(unsafe) var gatewayChildPIDSnapshot: Int32 = -1

/// Async-signal-safe reap: kill() is on the async-signal-safe function list.
/// Restores the default disposition and re-raises so the process exits with
/// the conventional signal status.
///
/// MUST be a top-level func: the sigaction handler slot is an optional C
/// function pointer, and only top-level funcs / literal closures convert to
/// one (verified by compile probe 2026-12-05). Methods and @convention(c)
/// annotations on funcs do not work here.
private func gatewaySignalHandler(_ sig: Int32) {
    let pid = gatewayChildPIDSnapshot
    if pid > 0 {
        kill(pid, SIGTERM)
        // Brief grace, then hard kill. usleep is async-signal-safe.
        usleep(200_000)
        kill(pid, SIGKILL)
    }
    signal(sig, SIG_DFL)
    kill(getpid(), sig)
}

@main
struct MacaddyApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate

    /// The single model instance, owned by the App and shared with both the
    /// AppDelegate (launch-time auto-start, issue #13) and ContentView (UI).
    /// Hoisting it here means a login-item launch that never renders a window
    /// still has a model to start the proxy with — and there is exactly ONE
    /// model, so there is no double-start race.
    @State private var model = GatewayAppModel()

    var body: some Scene {
        WindowGroup {
            ContentView(model: model)
        }
        // Issue #15: a standard File > New Window command. SwiftUI's
        // WindowGroup wires this to `newWindowForTab:`, which is the
        // supported way to create a window when none is open. WindowRouter
        // dispatches it so a menu-bar navigation can re-open the window from
        // a headless/login-item launch (no Dock click required).
        .commands {
            CommandGroup(replacing: .newItem) {
                Button("New Window") {
                    NSApp.sendAction(Selector(("newWindowForTab:")), to: nil, from: nil)
                }
                .keyboardShortcut("n", modifiers: .command)
            }
        }
    }
}

/// App-lifetime hooks. The critical one: **reap the proxy child on exit**
/// (bug found 2026-12-05 — orphaned Caddy processes survived app kills,
/// reparented to launchd, holding :80/:443). Two layers of defense:
/// 1. applicationShouldTerminate → async stop of the runtime (graceful).
/// 2. sigaction handlers for SIGTERM/SIGINT/SIGHUP → hard kill of the
///    recorded child PID. DispatchSourceSignal probes (2026-12-05) showed it
///    does NOT fire in this process context; raw sigaction does.
final class AppDelegate: NSObject, NSApplicationDelegate {
    /// The live model, published by ContentView when it appears. Only read
    /// from MainActor contexts (lifecycle callbacks), so marking it
    /// nonisolated(unsafe) is sound: the write (ContentView.onAppear) and the
    /// read (applicationShouldTerminate) are both main-actor.
    nonisolated(unsafe) static weak var sharedModel: GatewayAppModel?

    func applicationDidFinishLaunching(_ notification: Notification) {
        installSignalHandlers()
        // Issue #13: start the proxy + background loops at APP LAUNCH, not
        // window render. A login-item launch that never brings a window to
        // the front (or a headless session) still brings the gateway up.
        // The model is the single instance owned by MacaddyApp; ContentView
        // publishes it here when it appears, but we cannot rely on that for
        // a headless launch — so fall back to constructing one (the App's
        // @State model is the same object once ContentView renders).
        let model = Self.sharedModel ?? GatewayAppModel()
        Self.sharedModel = model
        Task { @MainActor in
            await model.autoStartIfNeeded()
            model.resumeBackgroundLoopsIfNeeded()
            model.refreshLoginItemState()
        }
        // Issue #15: menu bar status item. Created here (not in a SwiftUI
        // scene) so it exists even when no window is rendered — the primary
        // interaction point for a login-item launch.
        MenuBarController.shared.attach(to: model)
    }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        // Issue #15: the menu bar's Quit routes through here too, so the
        // proxy-reap path below covers "shut off everything" from both the
        // Dock and the menu bar. Best-effort graceful stop; the sigaction
        // handlers are the guarantee for signals, and this path covers
        // Cmd-Q / normal termination.
        if let model = Self.sharedModel {
            let runtime = model.runtimeForShutdown
            Task {
                await runtime?.stop()
                try? await Task.sleep(nanoseconds: 500_000_000)
                await MainActor.run { sender.terminate(nil) }
            }
            return .terminateLater
        }
        return .terminateNow
    }

    // MARK: - Signal defense

    private func installSignalHandlers() {
        for sig in [SIGTERM, SIGINT, SIGHUP] {
            var actions = sigaction()
            sigemptyset(&actions.sa_mask)
            // Swift imports sigaction's handler union as __sigaction_u with
            // slot __sa_handler (Optional<@convention(c) (Int32) -> Void>).
            actions.__sigaction_u.__sa_handler = gatewaySignalHandler
            sigaction(sig, &actions, nil)
        }
    }
}