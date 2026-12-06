import Foundation

// MARK: - Kubeconfig (SPEC VH-10)
//
// Minimal, zero-dependency kubeconfig reader. Supports exactly the auth
// shapes home-lab clusters actually use: static client certificates (inline
// base64 data or file paths) with optional CA data. Exec plugins, token
// files, and auth-provider blocks are REJECTED with a typed error — v1 fails
// loudly rather than half-supporting them (EKS/GKE are out of scope).
//
// Security: this type holds certificate/key material in memory only for the
// duration of a resolve. It must never be written to app storage, logged, or
// rendered into Caddy config.

/// One non-empty kubeconfig line: indentation + trimmed content.
struct KubeLine: Sendable { let indent: Int; let text: String }

public enum KubeConfigError: Error, Equatable, CustomStringConvertible {
    case contextNotFound(String)
    case clusterNotFound(String)
    case userNotFound(String)
    case unsupportedAuth(String)      // user name
    case missingServer(String)        // cluster name
    case malformed(String)

    public var description: String {
        switch self {
        case .contextNotFound(let c): return "kubeconfig: context '\(c)' not found"
        case .clusterNotFound(let c): return "kubeconfig: cluster '\(c)' not found"
        case .userNotFound(let u): return "kubeconfig: user '\(u)' not found"
        case .unsupportedAuth(let u):
            return "kubeconfig: user '\(u)' uses exec/token auth — unsupported (v1 supports static client certificates only)"
        case .missingServer(let c): return "kubeconfig: cluster '\(c)' has no server URL"
        case .malformed(let why): return "kubeconfig: malformed — \(why)"
        }
    }
}

/// One `contexts:` entry.
public struct KubeContext: Sendable, Equatable {
    public var cluster: String
    public var user: String
    public init(cluster: String, user: String) {
        self.cluster = cluster
        self.user = user
    }
}

/// One `clusters:` entry.
public struct KubeCluster: Sendable, Equatable {
    public var server: String
    /// Raw (still-base64-or-PEM) CA material, decoded lazily by the client.
    public var certificateAuthorityData: String?
    public var certificateAuthorityFile: String?
    public init(server: String, certificateAuthorityData: String? = nil,
                certificateAuthorityFile: String? = nil) {
        self.server = server
        self.certificateAuthorityData = certificateAuthorityData
        self.certificateAuthorityFile = certificateAuthorityFile
    }
}

/// One `users:` entry — static client cert only.
public struct KubeUser: Sendable, Equatable {
    public var clientCertificateData: String?
    public var clientKeyData: String?
    public var clientCertificateFile: String?
    public var clientKeyFile: String?
    public init(clientCertificateData: String? = nil, clientKeyData: String? = nil,
                clientCertificateFile: String? = nil, clientKeyFile: String? = nil) {
        self.clientCertificateData = clientCertificateData
        self.clientKeyData = clientKeyData
        self.clientCertificateFile = clientCertificateFile
        self.clientKeyFile = clientKeyFile
    }
}

/// A fully resolved (context → cluster + user) connection target.
public struct KubeTarget: Sendable, Equatable {
    public var server: String
    public var certificateAuthorityData: String?
    public var certificateAuthorityFile: String?
    public var clientCertificateData: String?
    public var clientKeyData: String?
    public var clientCertificateFile: String?
    public var clientKeyFile: String?
}

/// Parsed kubeconfig. `parse` is pure (string in, struct out); `load` reads
/// from disk with `~` expansion.
public struct KubeConfig: Sendable, Equatable {
    public var currentContext: String?
    public var contexts: [String: KubeContext]
    public var clusters: [String: KubeCluster]
    public var users: [String: KubeUser]

    public init(currentContext: String? = nil,
                contexts: [String: KubeContext] = [:],
                clusters: [String: KubeCluster] = [:],
                users: [String: KubeUser] = [:]) {
        self.currentContext = currentContext
        self.contexts = contexts
        self.clusters = clusters
        self.users = users
    }

    public static func load(from url: URL) throws -> KubeConfig {
        let text: String
        do {
            text = try String(contentsOf: url, encoding: .utf8)
        } catch {
            throw KubeConfigError.malformed("cannot read \(url.path): \(error.localizedDescription)")
        }
        return try parse(text)
    }

    /// Resolve a context into its cluster + user material.
    public func target(context: String) throws -> KubeTarget {
        guard let ctx = contexts[context] else { throw KubeConfigError.contextNotFound(context) }
        guard let cluster = clusters[ctx.cluster] else { throw KubeConfigError.clusterNotFound(ctx.cluster) }
        guard !cluster.server.isEmpty else { throw KubeConfigError.missingServer(ctx.cluster) }
        guard let user = users[ctx.user] else { throw KubeConfigError.userNotFound(ctx.user) }
        return KubeTarget(server: cluster.server,
                          certificateAuthorityData: cluster.certificateAuthorityData,
                          certificateAuthorityFile: cluster.certificateAuthorityFile,
                          clientCertificateData: user.clientCertificateData,
                          clientKeyData: user.clientKeyData,
                          clientCertificateFile: user.clientCertificateFile,
                          clientKeyFile: user.clientKeyFile)
    }

    /// Expand a leading `~` to the home directory.
    public static func expandTilde(_ path: String) -> String {
        guard path.hasPrefix("~/") || path == "~" else { return path }
        return NSHomeDirectory() + String(path.dropFirst())
    }

    // MARK: - Parsing
    //
    // Targeted YAML-subset parser for the kubeconfig shape kubectl writes:
    // top-level scalar keys, and lists of `- name: x` items whose remaining
    // keys are nested one level (cluster:/user:/context: maps). No anchors,
    // no multi-line scalars, no flow style — anything else fails loudly.

    static func parse(_ text: String) throws -> KubeConfig {
        var currentContext: String?
        var contexts: [String: KubeContext] = [:]
        var clusters: [String: KubeCluster] = [:]
        var users: [String: KubeUser] = [:]

        // Raw line model: (indent, content), comments/blank skipped.
        var lines: [KubeLine] = []
        for raw in text.split(separator: "\n", omittingEmptySubsequences: false) {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if line.isEmpty || line.hasPrefix("#") { continue }
            let indent = raw.count - raw.drop(while: { $0 == " " }).count
            lines.append(KubeLine(indent: indent, text: line))
        }

        // Split into top-level sections by zero-indent `key:` lines.
        var i = 0
        while i < lines.count {
            let line = lines[i]
            if line.indent != 0 {
                throw KubeConfigError.malformed("expected top-level key at line \(i + 1)")
            }
            guard let colon = line.text.firstIndex(of: ":") else {
                throw KubeConfigError.malformed("expected 'key:' at line \(i + 1)")
            }
            let key = String(line.text[..<colon]).trimmingCharacters(in: .whitespaces)
            let inline = String(line.text[line.text.index(after: colon)...]).trimmingCharacters(in: .whitespaces)

            // Collect the section body: deeper-indented lines PLUS zero-indent
            // list items (kubectl writes `- name:` at the parent key's indent).
            // Stops at the next zero-indent non-list line (the next section).
            var body: [KubeLine] = []
            var j = i + 1
            while j < lines.count {
                let b = lines[j]
                if b.indent > 0 || b.text.hasPrefix("- ") {
                    body.append(b); j += 1
                } else {
                    break
                }
            }

            switch key {
            case "current-context":
                currentContext = inline.isEmpty ? nil : unquote(inline)
            case "contexts":
                for name in try listNames(body, section: "contexts") {
                    let map = try mapFor(body: body, itemName: name, innerKey: "context")
                    guard let cluster = map["cluster"], let user = map["user"] else {
                        throw KubeConfigError.malformed("context '\(name)' missing cluster/user")
                    }
                    contexts[name] = KubeContext(cluster: unquote(cluster), user: unquote(user))
                }
            case "clusters":
                for name in try listNames(body, section: "clusters") {
                    let map = try mapFor(body: body, itemName: name, innerKey: "cluster")
                    clusters[name] = KubeCluster(
                        server: map["server"].map(unquote) ?? "",
                        certificateAuthorityData: map["certificate-authority-data"].map(unquote),
                        certificateAuthorityFile: map["certificate-authority"].map(unquote))
                }
            case "users":
                for name in try listNames(body, section: "users") {
                    let map = try mapFor(body: body, itemName: name, innerKey: "user")
                    if map["exec"] != nil { throw KubeConfigError.unsupportedAuth(name) }
                    if map["tokenFile"] != nil || map["token-file"] != nil {
                        throw KubeConfigError.unsupportedAuth(name)
                    }
                    if map["auth-provider"] != nil { throw KubeConfigError.unsupportedAuth(name) }
                    users[name] = KubeUser(
                        clientCertificateData: map["client-certificate-data"].map(unquote),
                        clientKeyData: map["client-key-data"].map(unquote),
                        clientCertificateFile: map["client-certificate"].map(unquote),
                        clientKeyFile: map["client-key"].map(unquote))
                }
            default:
                break // kind/apiVersion etc. — ignored
            }
            i = j
        }
        return KubeConfig(currentContext: currentContext, contexts: contexts,
                          clusters: clusters, users: users)
    }

    /// Group a section body into list items: each `- ` line starts an item;
    /// subsequent lines belong to it until the next `- ` line.
    private static func groupItems(_ body: [KubeLine]) -> [[KubeLine]] {
        var items: [[KubeLine]] = []
        var current: [KubeLine] = []
        for line in body {
            if line.text.hasPrefix("- ") {
                if !current.isEmpty { items.append(current) }
                current = [line]
            } else {
                current.append(line)
            }
        }
        if !current.isEmpty { items.append(current) }
        return items
    }

    /// Item names in a section body, in order. kubectl writes list items
    /// either as `- name: x` (first) or `- <innerkey>:` … `name: x` (last);
    /// both are accepted — `name:` may sit anywhere in the item.
    private static func listNames(_ body: [KubeLine], section: String) throws -> [String] {
        var names: [String] = []
        for item in groupItems(body) {
            var name: String?
            for line in item {
                let text = line.text.hasPrefix("- ") ? String(line.text.dropFirst(2)) : line.text
                guard let colon = text.firstIndex(of: ":") else { continue }
                let k = String(text[..<colon]).trimmingCharacters(in: .whitespaces)
                if k == "name" {
                    let v = String(text[text.index(after: colon)...]).trimmingCharacters(in: .whitespaces)
                    name = unquote(v)
                }
            }
            guard let n = name else {
                throw KubeConfigError.malformed("\(section): list item without a 'name:' key")
            }
            names.append(n)
        }
        return names
    }

    /// Extract the flat key→value map of an item's inner map (e.g. the keys
    /// under `cluster:` / `user:` / `context:`), selected by item name.
    /// Handles both `- name: X` first and `name: X` last orderings.
    private static func mapFor(body: [KubeLine], itemName: String, innerKey: String) throws -> [String: String] {
        for item in groupItems(body) {
            // Does this item belong to itemName? (name: may be first or last)
            var belongs = false
            for line in item {
                let text = line.text.hasPrefix("- ") ? String(line.text.dropFirst(2)) : line.text
                guard let colon = text.firstIndex(of: ":") else { continue }
                let k = String(text[..<colon]).trimmingCharacters(in: .whitespaces)
                if k == "name", unquote(String(text[text.index(after: colon)...]).trimmingCharacters(in: .whitespaces)) == itemName {
                    belongs = true
                }
            }
            guard belongs else { continue }

            // Find the inner-map header line (`cluster:` / `user:` / `context:`
            // with an empty inline value) and capture everything deeper.
            var map: [String: String] = [:]
            var innerIndent = -1
            for line in item {
                let text = line.text.hasPrefix("- ") ? String(line.text.dropFirst(2)) : line.text
                let lineIndent = line.text.hasPrefix("- ") ? line.indent + 2 : line.indent
                guard let colon = text.firstIndex(of: ":") else { continue }
                let k = String(text[..<colon]).trimmingCharacters(in: .whitespaces)
                let v = String(text[text.index(after: colon)...]).trimmingCharacters(in: .whitespaces)
                if k == innerKey, v.isEmpty || v == "{}" {
                    if v == "{}" { break } // inline empty map — nothing deeper
                    innerIndent = lineIndent
                    continue
                }
                if innerIndent >= 0, lineIndent > innerIndent {
                    map[k] = v
                }
            }
            return map
        }
        return [:]
    }

    private static func unquote(_ s: String) -> String {
        if s.count >= 2, let first = s.first, first == "\"" || first == "'", s.last == first {
            return String(s.dropFirst().dropLast())
        }
        return s
    }
}