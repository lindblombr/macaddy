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

    /// The single model instance for the whole app lifetime, created ONCE as
    /// a static so there is exactly one — shared by the AppDelegate (launch-
    /// time auto-start, issue #13), ContentView (UI), and the menu bar (#15).
    ///
    /// Why a static and not @State: applicationDidFinishLaunching runs BEFORE
    /// the SwiftUI window renders, so a @State-owned model is not reachable
    /// from the delegate yet. Constructing one there produced a SECOND model
    /// (the delegate's throwaway started Caddy; ContentView's @State model was
    /// a different object the UI showed) — two models meant the proxy state and
    /// the UI diverged and auto-start appeared not to fire. One static instance
    /// removes the divergence entirely.
    static let sharedModel = GatewayAppModel()

    var body: some Scene {
        // id: lets WindowRouter open the window programmatically via
        // SwiftUI's openWindow action (captured in ContentView.onAppear) —
        // sendAction(newWindowForTab:) has no handler when no window exists,
        // which is why "Show Macaddy" failed for a CLOSED window (the
        // minimized path worked because it only needs AppKit window calls).
        WindowGroup(id: "main") {
            ContentView(model: Self.sharedModel)
        }
        // Issue #15: a standard File > New Window command, routed through
        // WindowRouter so it uses the same open/deminiaturize/front logic as
        // the menu bar's "Show Macaddy".
        .commands {
            CommandGroup(replacing: .newItem) {
                Button("New Window") {
                    WindowRouter.shared.show()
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
        //
        // Use the App's single static model — NOT a freshly constructed one.
        // Constructing a second model here (the old fallback) gave the app two
        // GatewayAppModel instances: this one started Caddy while ContentView's
        // was a different object the UI showed, so proxy state and UI diverged
        // and auto-start looked dead. One instance, shared everywhere.
        let model = MacaddyApp.sharedModel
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