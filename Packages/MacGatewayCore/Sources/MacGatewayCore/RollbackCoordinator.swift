import Foundation

/// CF-4: automatic rollback state machine.
///
/// Tracks "pending" config applications and reverts to the last known-good
/// snapshot when the proxy crashes repeatedly within a soak window after an
/// apply, or when an apply itself fails.
///
/// Timeline model:
///   beginApply(snapshot)   → snapshot becomes PENDING, timer starts
///   recordHealthy()        → proxy healthy; candidate stays pending until
///                            the soak window elapses without crashes, then
///                            it is promoted to LAST KNOWN GOOD
///   recordCrash()          → crash counted; if crashes >= threshold within
///                            the soak window → returns the revert target
///                            (last known good), clearing the pending entry
///
/// All time flows through an injectable clock so tests are deterministic.
public actor RollbackCoordinator {
    public struct Parameters: Sendable {
        /// How long an applied config must survive crash-free to be promoted
        /// to last-known-good. SPEC CF-4 default: 120s.
        public var soakWindow: TimeInterval
        /// Crashes within the soak window that trigger a revert.
        public var crashThreshold: Int

        public init(soakWindow: TimeInterval = 120, crashThreshold: Int = 2) {
            self.soakWindow = soakWindow
            self.crashThreshold = crashThreshold
        }

        public static let `default` = Parameters()
    }

    public let parameters: Parameters
    private let now: () -> Date

    private var pending: URL?
    private var pendingAppliedAt: Date?
    private var crashesSinceApply = 0
    private(set) var lastKnownGood: URL?

    public init(parameters: Parameters = .default, now: @escaping () -> Date = Date.init) {
        self.parameters = parameters
        self.now = now
    }

    /// Mark a snapshot as the pending application. Call BEFORE pushing the
    /// config to the runtime.
    public func beginApply(snapshot: URL) {
        pending = snapshot
        pendingAppliedAt = now()
        crashesSinceApply = 0
    }

    /// Set the revert target WITHOUT starting a new pending window. Used by
    /// the app model to record "the config currently running" as the thing
    /// to go back to if the NEXT edit breaks the runtime. Does not disturb
    /// an already-pending candidate.
    public func setRevertTarget(_ snapshot: URL) {
        if pending == nil {
            lastKnownGood = snapshot
        }
    }

    /// The proxy is healthy with the pending config. If the soak window has
    /// elapsed crash-free, promote pending → last known good.
    public func recordHealthy() {
        guard let pending, let appliedAt = pendingAppliedAt else { return }
        if now().timeIntervalSince(appliedAt) >= parameters.soakWindow {
            self.lastKnownGood = pending
            self.pending = nil
            self.pendingAppliedAt = nil
            crashesSinceApply = 0
        }
        // Otherwise stay pending; promotion happens on the next healthy tick
        // or via forcePromoteAfterSoak from the model's timer.
    }

    /// Timer-driven promotion check (model calls this periodically): promote
    /// a pending config that has survived its full soak window.
    public func promoteIfSoaked() {
        guard let pending, let appliedAt = pendingAppliedAt else { return }
        if now().timeIntervalSince(appliedAt) >= parameters.soakWindow && crashesSinceApply == 0 {
            self.lastKnownGood = pending
            self.pending = nil
            self.pendingAppliedAt = nil
        }
    }

    /// A crash happened. Returns the URL to revert to if the threshold is
    /// reached within the soak window; nil otherwise.
    ///
    /// Semantics:
    /// - No pending apply → revert to last known good (a runtime failure
    ///   outside any apply still deserves recovery, CF-4).
    /// - Crash WITHIN the soak window of an apply → count it; at threshold,
    ///   revert to last known good (the apply is implicated).
    /// - Crash OUTSIDE the soak window → the config proved itself; promote
    ///   it to known-good and treat the crash as unrelated (no revert).
    public func recordCrash() -> URL? {
        guard let pending, let appliedAt = pendingAppliedAt else {
            // No pending apply: runtime failure outside any apply. Revert to
            // last known good if we have one.
            return lastKnownGood
        }
        guard now().timeIntervalSince(appliedAt) <= parameters.soakWindow else {
            // Crashed long after the apply — unrelated. Promote and forget.
            lastKnownGood = pending
            self.pending = nil
            pendingAppliedAt = nil
            crashesSinceApply = 0
            return nil
        }
        crashesSinceApply += 1
        if crashesSinceApply >= parameters.crashThreshold {
            let revert = lastKnownGood
            // Clear pending so we don't revert twice for one bad apply.
            self.pending = nil
            pendingAppliedAt = nil
            crashesSinceApply = 0
            return revert
        }
        return nil
    }

    /// An apply FAILED at the API level (validation passed but the runtime
    /// rejected, or the push threw). Immediate revert decision.
    public func recordApplyFailure() -> URL? {
        let revert = lastKnownGood
        pending = nil
        pendingAppliedAt = nil
        crashesSinceApply = 0
        return revert
    }

    /// Manual rollback target resolution (CF-5): explicit revert to any
    /// snapshot; becomes the new known-good once healthy.
    public func revertManually(to snapshot: URL) {
        pending = snapshot
        pendingAppliedAt = now()
        crashesSinceApply = 0
    }
}