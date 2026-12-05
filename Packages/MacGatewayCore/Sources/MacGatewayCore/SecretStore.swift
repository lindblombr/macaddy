import Foundation
import Security

/// Keychain-backed secret storage (SPEC A-7, TLS-2/DNS-01 credentials).
///
/// Secrets never ride in the model JSON. Instead, the model carries a
/// `SecretRef` (a stable key name); the actual value lives in the login
/// keychain under service "mac-gateway" + that key. ConfigEngine resolves
/// refs at render time by calling the store.
///
/// Keychain items are created with `kSecAttrAccessibleAfterFirstUnlock` so
/// the proxy can read them after a reboot without user interaction (the app
/// itself is user-launched, but the runtime child process needs the secret
/// during ACME challenges / OIDC flows).
public protocol SecretStore: Sendable {
    /// Store a secret. Replaces any existing value for the same key.
    func set(_ value: String, forKey key: String) throws
    /// Read a secret. Returns nil if not found.
    func get(forKey key: String) throws -> String?
    /// Delete a secret. No-op if not found.
    func delete(forKey key: String) throws
    /// List all keys managed by this store (for migration/cleanup).
    func allKeys() throws -> [String]
}

public enum SecretStoreError: Error, LocalizedError, Equatable {
    case unexpectedStatus(OSStatus)
    case encodingFailed

    public var errorDescription: String? {
        switch self {
        case .unexpectedStatus(let status):
            return "Keychain error: \(status)"
        case .encodingFailed:
            return "Failed to encode secret data"
        }
    }
}

/// Production implementation: macOS login keychain.
public struct KeychainSecretStore: SecretStore {
    public let service: String

    public init(service: String = "mac-gateway") {
        self.service = service
    }

    public func set(_ value: String, forKey key: String) throws {
        guard let data = value.data(using: .utf8) else {
            throw SecretStoreError.encodingFailed
        }

        // Delete any existing item first (keychain doesn't have upsert).
        try? delete(forKey: key)

        var query = baseQuery(forKey: key)
        query[kSecValueData as String] = data
        query[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlock

        let status = SecItemAdd(query as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw SecretStoreError.unexpectedStatus(status)
        }
    }

    public func get(forKey key: String) throws -> String? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: key,
            kSecReturnData as String: kCFBooleanTrue!,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]

        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)

        switch status {
        case errSecSuccess:
            guard let data = result as? Data,
                  let string = String(data: data, encoding: .utf8) else {
                return nil
            }
            return string
        case errSecItemNotFound:
            return nil
        default:
            throw SecretStoreError.unexpectedStatus(status)
        }
    }

    public func delete(forKey key: String) throws {
        let query = baseQuery(forKey: key)
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw SecretStoreError.unexpectedStatus(status)
        }
    }

    public func allKeys() throws -> [String] {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecMatchLimit as String: kSecMatchLimitAll,
            kSecReturnAttributes as String: kCFBooleanTrue!,
        ]

        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)

        guard status == errSecSuccess else {
            if status == errSecItemNotFound { return [] }
            throw SecretStoreError.unexpectedStatus(status)
        }

        guard let items = result as? [[String: Any]] else { return [] }
        return items.compactMap { $0[kSecAttrAccount as String] as? String }
    }

    private func baseQuery(forKey key: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: key,
        ]
    }
}

/// In-memory implementation for tests and previews. Lock-protected class
/// (not an actor) because SecretStore's methods are synchronous.
public final class InMemorySecretStore: SecretStore, @unchecked Sendable {
    private let lock = NSLock()
    private var storage: [String: String] = [:]

    public init() {}

    public func set(_ value: String, forKey key: String) throws {
        lock.lock(); defer { lock.unlock() }
        storage[key] = value
    }

    public func get(forKey key: String) throws -> String? {
        lock.lock(); defer { lock.unlock() }
        return storage[key]
    }

    public func delete(forKey key: String) throws {
        lock.lock(); defer { lock.unlock() }
        storage.removeValue(forKey: key)
    }

    public func allKeys() throws -> [String] {
        lock.lock(); defer { lock.unlock() }
        return Array(storage.keys)
    }

    /// Test helper: wipe all stored secrets.
    public func removeAll() {
        lock.lock(); defer { lock.unlock() }
        storage.removeAll()
    }
}