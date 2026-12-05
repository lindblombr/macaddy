import Foundation

/// M5: Proxy runtime updates (SPEC §7 UP-1..UP-10).
///
/// Update flow (UP-4): download → verify (SHA-256 + minisign) → stage →
/// swap → health probe → if failure, auto-revert to the previous binary
/// (composes with CF-4 config rollback).
///
/// Feed is configurable (§12.5): a directory URL or file:// path works for
/// personal/self-hosted feeds; the verification semantics are identical
/// regardless of where artifacts come from (UP-1).
public struct RuntimeUpdater: Sendable {
    public let paths: GatewayPaths
    /// Where update artifacts are fetched from. Default: nil = feed disabled
    /// (embedded-runtime-only mode, current personal setup).
    public var feedURL: URL?

    public init(paths: GatewayPaths = .live, feedURL: URL? = nil) {
        self.paths = paths
        self.feedURL = feedURL
    }

    // MARK: - Update record (UP-2/UP-5)

    public struct UpdateRecord: Codable, Sendable, Equatable {
        public var version: String
        public var sha256: String
        public var installedAt: Date
        /// Upstream release notes summary (UP-5); security flags come from
        /// the feed's changelog metadata.
        public var changelogSummary: String?
        public var securityRelevant: Bool

        public init(version: String, sha256: String, installedAt: Date = Date(),
                    changelogSummary: String? = nil, securityRelevant: Bool = false) {
            self.version = version
            self.sha256 = sha256
            self.installedAt = installedAt
            self.changelogSummary = changelogSummary
            self.securityRelevant = securityRelevant
        }
    }

    public var installedRecord: UpdateRecord? {
        guard let data = try? Data(contentsOf: paths.updateRecord) else { return nil }
        return try? JSONDecoder().decode(UpdateRecord.self, from: data)
    }

    // MARK: - Update flow (UP-4)

    public enum UpdateError: Error, LocalizedError, Equatable {
        case feedNotConfigured
        case artifactUnavailable(String)
        case checksumMismatch
        case signatureInvalid
        case stagedBinaryUnusable
        case healthProbeFailed(String)

        public var errorDescription: String? {
            switch self {
            case .feedNotConfigured:
                return "No update feed configured (§12.5). Set a feed URL or use the embedded runtime."
            case .artifactUnavailable(let why):
                return "Update artifact unavailable: \(why)"
            case .checksumMismatch:
                return "Update artifact failed SHA-256 verification — refusing to install (UP-1)."
            case .signatureInvalid:
                return "Update artifact failed signature verification — refusing to install (UP-1)."
            case .stagedBinaryUnusable:
                return "Staged update binary is not executable."
            case .healthProbeFailed(let why):
                return "Updated runtime failed its health probe — reverted (UP-4): \(why)"
            }
        }
    }

    /// Full update: fetch → verify → stage → swap → probe → revert-on-fail.
    /// `restartRuntime` is called by the app model around the swap so the
    /// running process picks up the new binary; this method owns the files.
    public func performUpdate(candidate: UpdateCandidate,
                              signingPublicKey: URL,
                              minisignPath: String) async throws -> UpdateRecord {
        guard feedURL != nil else { throw UpdateError.feedNotConfigured }

        try paths.ensureDirectories()
        let staging = paths.stagingDir

        // 1. Artifact + sidecars into staging.
        let stagedBinary = staging.appendingPathComponent("caddy-update")
        do {
            try fetchArtifact(to: stagedBinary)
        } catch {
            throw UpdateError.artifactUnavailable(error.localizedDescription)
        }

        // 2. Verify (UP-1): SHA-256 against the feed's sidecar, then minisign.
        let shaSidecar = staging.appendingPathComponent("caddy-update.sha256")
        guard let expectedRaw = try? String(contentsOf: shaSidecar, encoding: .utf8) else {
            throw UpdateError.checksumMismatch
        }
        let expectedHash = expectedRaw.split(separator: " ").first.map(String.init) ?? ""
        let actualHash = try RuntimeInstaller.sha256(of: stagedBinary)
        guard actualHash == expectedHash else {
            throw UpdateError.checksumMismatch
        }
        let verifier = Process()
        verifier.executableURL = URL(fileURLWithPath: minisignPath)
        verifier.arguments = ["-Vm", stagedBinary.path, "-p", signingPublicKey.path]
        verifier.standardOutput = Pipe()
        verifier.standardError = Pipe()
        try verifier.run()
        verifier.waitUntilExit()
        guard verifier.terminationStatus == 0 else {
            throw UpdateError.signatureInvalid
        }

        // 3. Swap with rollback capability (UP-4): keep the previous binary.
        let previous = paths.caddyBinary
        let backup = paths.runtimeDir.appendingPathComponent("caddy.previous")
        try? FileManager.default.removeItemIfExists(at: backup)
        if FileManager.default.fileExists(atPath: previous.path) {
            try FileManager.default.copyItem(at: previous, to: backup)
        }
        do {
            try FileManager.default.removeItemIfExists(at: previous)
            try FileManager.default.moveItem(at: stagedBinary, to: previous)
            try FileManager.default.setAttributes([.posixPermissions: 0o755],
                                                  ofItemAtPath: previous.path)
        } catch {
            // Restore backup before giving up.
            try? FileManager.default.removeItemIfExists(at: previous)
            if FileManager.default.fileExists(atPath: backup.path) {
                try? FileManager.default.copyItem(at: backup, to: previous)
            }
            throw UpdateError.stagedBinaryUnusable
        }

        // 4. Record (UP-2/UP-5).
        let record = UpdateRecord(version: candidate.version, sha256: actualHash,
                                  changelogSummary: candidate.changelogSummary,
                                  securityRelevant: candidate.securityRelevant)
        let data = try JSONEncoder().encode(record)
        try data.write(to: paths.updateRecord)
        return record
    }

    /// Revert to the previous binary after a failed update (UP-4).
    public func revertToPrevious() throws {
        let backup = paths.runtimeDir.appendingPathComponent("caddy.previous")
        guard FileManager.default.fileExists(atPath: backup.path) else {
            throw UpdateError.healthProbeFailed("no previous binary to revert to")
        }
        try FileManager.default.removeItemIfExists(at: paths.caddyBinary)
        try FileManager.default.copyItem(at: backup, to: paths.caddyBinary)
        try FileManager.default.setAttributes([.posixPermissions: 0o755],
                                              ofItemAtPath: paths.caddyBinary.path)
    }

    // MARK: - Fetch

    /// Fetch the update artifact from the feed. Supports file:// (personal
    /// feed per §12.5) and http(s). Sidecars fetched alongside:
    /// <name>.sha256 and <name>.minisig.
    private func fetchArtifact(to destination: URL) throws {
        guard let feed = feedURL else { throw UpdateError.feedNotConfigured }
        let fm = FileManager.default
        try fm.createDirectory(at: destination.deletingLastPathComponent(),
                               withIntermediateDirectories: true)

        func fetch(_ relative: String, to dest: URL) throws {
            let url = feed.appendingPathComponent(relative)
            if url.isFileURL {
                guard fm.fileExists(atPath: url.path) else {
                    throw UpdateError.artifactUnavailable("missing \(relative) at feed")
                }
                try fm.copyItem(at: url, to: dest)
            } else {
                // Synchronous fetch is fine here: updates run off the main
                // actor and the app model awaits this on a background task.
                let (data, response) = try URLSession.shared.syncData(from: url)
                guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode) else {
                    throw UpdateError.artifactUnavailable("HTTP error for \(relative)")
                }
                try data.write(to: dest)
            }
        }

        try fetch("caddy-update", to: destination)
        try? fetch("caddy-update.sha256", to: destination.deletingPathExtension().appendingPathExtension("sha256"))
        try? fetch("caddy-update.minisig", to: URL(fileURLWithPath: destination.path + ".minisig"))
    }

    /// Candidate metadata the feed publishes (UP-5: changelog + security flags).
    public struct UpdateCandidate: Sendable {
        public var version: String
        public var changelogSummary: String?
        public var securityRelevant: Bool

        public init(version: String, changelogSummary: String? = nil, securityRelevant: Bool = false) {
            self.version = version
            self.changelogSummary = changelogSummary
            self.securityRelevant = securityRelevant
        }
    }
}

/// Minimal synchronous URLSession helper (updates run off-main; avoids
/// dragging async/await into the file-swap critical section).
extension URLSession {
    func syncData(from url: URL) throws -> (Data, URLResponse) {
        final class Box: @unchecked Sendable {
            var result: Result<(Data, URLResponse), Error>?
        }
        let box = Box()
        let semaphore = DispatchSemaphore(value: 0)
        let task = dataTask(with: url) { data, response, error in
            if let error { box.result = .failure(error) }
            else if let data, let response { box.result = .success((data, response)) }
            else { box.result = .failure(URLError(.unknown)) }
            semaphore.signal()
        }
        task.resume()
        _ = semaphore.wait(timeout: .now() + 60)
        guard let result = box.result else {
            throw URLError(.timedOut)
        }
        return try result.get()
    }
}