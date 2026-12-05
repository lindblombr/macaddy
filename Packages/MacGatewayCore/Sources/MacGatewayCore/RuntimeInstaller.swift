import Foundation
import CommonCrypto

/// One-click enablement state machine (SPEC OC-1/OC-2, §7 UP-1).
///
/// M1 scope: install an artifact that was BUILT AND VERIFIED LOCALLY
/// (`make runtime` / `make verify` produce dist/ + provenance). Fetching
/// from a remote feed with checksum+signature verification over the network
/// is M5 (UP-1 semantics live here; the feed URL is configurable per §12.5).
public struct RuntimeInstaller: Sendable {
    public let paths: GatewayPaths

    public init(paths: GatewayPaths = .live) {
        self.paths = paths
    }

    public enum InstallError: Error, LocalizedError, Equatable {
        case artifactMissing(String)
        case checksumMismatch
        case signatureInvalid
        case binaryNotExecutable

        public var errorDescription: String? {
            switch self {
            case .artifactMissing(let path):
                return "Runtime artifact not found at \(path). Run 'make runtime' first."
            case .checksumMismatch:
                return "Runtime artifact failed SHA-256 verification — refusing to install (UP-1)."
            case .signatureInvalid:
                return "Runtime artifact failed signature verification — refusing to install (UP-1)."
            case .binaryNotExecutable:
                return "Installed runtime is not executable."
            }
        }
    }

    /// Install from a locally built dist/ artifact: verify checksum + signature
    /// against the committed public key, then copy into runtimeDir.
    public func installVerified(artifactURL: URL, signingPublicKey: URL, checksumURL: URL? = nil) async throws {
        try paths.ensureDirectories()

        let artifact = artifactURL.standardizedFileURL
        guard FileManager.default.isExecutableFile(atPath: artifact.path) else {
            throw InstallError.artifactMissing(artifact.path)
        }

        // 1. SHA-256 (UP-1). Sidecar is "<artifact path>.sha256" — note we
        // append, never deletingPathExtension(): version strings contain dots.
        let shaURL = checksumURL ?? URL(fileURLWithPath: artifact.path + ".sha256")
        guard let expected = try? String(contentsOf: shaURL, encoding: .utf8) else {
            throw InstallError.checksumMismatch
        }
        let actual = try Self.sha256(of: artifact)
        let expectedHash = expected.split(separator: " ").first.map(String.init) ?? ""
        guard actual == expectedHash else {
            throw InstallError.checksumMismatch
        }

        // 2. minisign signature (UP-1). Requires the minisign CLI; absent →
        //    fail closed rather than skip. minisign defaults to <file>.minisig.
        guard FileManager.default.isExecutableFile(atPath: "/opt/homebrew/bin/minisign")
                || FileManager.default.isExecutableFile(atPath: "/usr/local/bin/minisign") else {
            throw InstallError.signatureInvalid
        }
        let verifier = Process()
        verifier.executableURL = URL(fileURLWithPath: Self.minisignPath)
        verifier.arguments = ["-Vm", artifact.path, "-p", signingPublicKey.path]
        let pipe = Pipe()
        verifier.standardOutput = pipe
        verifier.standardError = pipe
        try verifier.run()
        verifier.waitUntilExit()
        guard verifier.terminationStatus == 0 else {
            throw InstallError.signatureInvalid
        }

        // 3. Install: atomic-ish copy into runtimeDir.
        let dest = paths.caddyBinary
        try FileManager.default.removeItemIfExists(at: dest)
        try FileManager.default.copyItem(at: artifact, to: dest)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: dest.path)

        // 4. Provenance travels with the artifact (UP-2).
        let provSrc = artifactURL.deletingLastPathComponent().appendingPathComponent("provenance.json")
        if FileManager.default.fileExists(atPath: provSrc.path) {
            try? FileManager.default.removeItemIfExists(at: paths.provenance)
            try FileManager.default.copyItem(at: provSrc, to: paths.provenance)
        }

        guard FileManager.default.isExecutableFile(atPath: dest.path) else {
            throw InstallError.binaryNotExecutable
        }
    }

    /// OC-2: is the runtime already installed and executable?
    public var isInstalled: Bool {
        FileManager.default.isExecutableFile(atPath: paths.caddyBinary.path)
    }

    // MARK: - Embedded runtime (SPEC OC-1, §12.7)

    /// Locate the runtime staged inside the app bundle (Resources/runtime/).
    public static func embeddedRuntimeURL(in bundle: Bundle = .main) -> URL? {
        let url = bundle.resourceURL?.appendingPathComponent("runtime/caddy")
        guard let url, FileManager.default.isExecutableFile(atPath: url.path) else { return nil }
        return url
    }

    /// Install the runtime embedded in the app bundle into app storage.
    ///
    /// Trust model: the artifact's integrity is guaranteed by the app's code
    /// signature over the whole bundle. The embedded SHA-256 sidecar is a
    /// *corruption* guard (bad copy, partial extract) — not a supply-chain
    /// check; there is nothing to verify against a trusted key because nothing
    /// crossed a network.
    public func installEmbedded(bundle: Bundle = .main) async throws {
        guard let embedded = Self.embeddedRuntimeURL(in: bundle) else {
            throw InstallError.artifactMissing("no embedded runtime in app bundle")
        }
        try paths.ensureDirectories()

        // Corruption guard: SHA-256 against the embedded sidecar.
        let shaURL = bundle.resourceURL!.appendingPathComponent("runtime/caddy.sha256")
        if let expected = try? String(contentsOf: shaURL, encoding: .utf8) {
            let actual = try Self.sha256(of: embedded)
            let expectedHash = expected.split(separator: " ").first.map(String.init) ?? ""
            guard actual == expectedHash else {
                throw InstallError.checksumMismatch
            }
        }

        // Copy into app storage; re-set exec bit after move.
        let dest = paths.caddyBinary
        try FileManager.default.removeItemIfExists(at: dest)
        try FileManager.default.copyItem(at: embedded, to: dest)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: dest.path)

        // Provenance travels with the artifact (UP-2).
        let provSrc = bundle.resourceURL!.appendingPathComponent("runtime/provenance.json")
        if FileManager.default.fileExists(atPath: provSrc.path) {
            try? FileManager.default.removeItemIfExists(at: paths.provenance)
            try FileManager.default.copyItem(at: provSrc, to: paths.provenance)
        }

        guard FileManager.default.isExecutableFile(atPath: dest.path) else {
            throw InstallError.binaryNotExecutable
        }
    }

    // MARK: - Helpers

    public static var minisignPath: String {
        for candidate in ["/opt/homebrew/bin/minisign", "/usr/local/bin/minisign"] {
            if FileManager.default.isExecutableFile(atPath: candidate) { return candidate }
        }
        return "/usr/bin/env"
    }

    static func sha256(of url: URL) throws -> String {
        let data = try Data(contentsOf: url)
        var hasher = SHA256Hasher()
        hasher.update(data: data)
        return hasher.finalize().map { String(format: "%02x", $0) }.joined()
    }
}

extension FileManager {
    func removeItemIfExists(at url: URL) throws {
        if fileExists(atPath: url.path) {
            try removeItem(at: url)
        }
    }
}

/// Minimal CommonCrypto-backed SHA-256 (no third-party deps).
struct SHA256Hasher {
    private var context = CC_SHA256_CTX()
    private var started = false

    mutating func update(data: Data) {
        if !started {
            CC_SHA256_Init(&context)
            started = true
        }
        data.withUnsafeBytes { raw in
            guard let base = raw.bindMemory(to: UInt8.self).baseAddress else { return }
            _ = CC_SHA256_Update(&context, base, CC_LONG(data.count))
        }
    }

    mutating func finalize() -> [UInt8] {
        var digest = [UInt8](repeating: 0, count: Int(CC_SHA256_DIGEST_LENGTH))
        _ = CC_SHA256_Final(&digest, &context)
        return digest
    }
}