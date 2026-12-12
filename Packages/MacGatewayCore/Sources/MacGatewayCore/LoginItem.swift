import Foundation
#if canImport(ServiceManagement)
import ServiceManagement
#endif

/// Issue #13: login-item registration for the Macaddy app.
///
/// Wraps `SMAppService.mainApp` so the app can register/unregister itself as
/// a macOS login item (System Settings → General → Login Items). The app then
/// starts at login, and — with the proxy auto-start decoupled from window
/// render — brings the gateway up without any user interaction beyond the
/// one-time Login Items approval.
///
/// Why `SMAppService.mainApp` and not a hand-rolled LaunchAgent plist:
/// - It is the system-blessed, non-sandboxed login-item API (macOS 13+).
/// - Registration points at the CURRENT bundle, so re-installing via
///   `make install` (which launches /Applications/Macaddy.app by explicit
///   path) keeps the login item aimed at the live copy instead of a stale
///   DerivedData ghost.
/// - No root, no admin dialog — the standard macOS consent flow.
///
/// Testability: the protocol lets the App target inject a fake; the default
/// implementation talks to the real SMAppService.
public protocol LoginItemManaging: Sendable {
    /// Current registration status, if known.
    var status: LoginItemStatus { get }
    /// Register (or re-register) the app as a login item.
    func register() throws
    /// Unregister the app from login items.
    func unregister() throws
}

public enum LoginItemStatus: Sendable, Equatable {
    case notFound
    case notRegistered
    case requiresApproval   // registered but the user must approve in System Settings
    case notApproved
}

/// Default implementation backed by SMAppService.mainApp.
public struct SMAppServiceLoginItem: LoginItemManaging {
    public init() {}

    public var status: LoginItemStatus {
        #if canImport(ServiceManagement) && compiler(>=5.9)
        if #available(macOS 13.0, *) {
            switch SMAppService.mainApp.status {
            case .notFound:      return .notFound
            case .notRegistered: return .notRegistered
            case .requiresApproval: return .requiresApproval
            @unknown default:    return .notRegistered
            }
        }
        #endif
        return .notRegistered
    }

    public func register() throws {
        #if canImport(ServiceManagement)
        if #available(macOS 13.0, *) {
            try SMAppService.mainApp.register()
            return
        }
        #endif
        throw LoginItemError.unavailable
    }

    public func unregister() throws {
        #if canImport(ServiceManagement)
        if #available(macOS 13.0, *) {
            try SMAppService.mainApp.unregister()
            return
        }
        #endif
        throw LoginItemError.unavailable
    }
}

public enum LoginItemError: Error, LocalizedError {
    case unavailable
    case registrationFailed(String)

    public var errorDescription: String? {
        switch self {
        case .unavailable:
            return "Login items require macOS 13 or later."
        case .registrationFailed(let reason):
            return "Login item registration failed: \(reason)"
        }
    }
}