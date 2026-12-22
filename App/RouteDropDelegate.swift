import SwiftUI
import UniformTypeIdentifiers
import MacGatewayCore

/// Drop delegate for route rows. The installed macOS SDK exposes item loading
/// through completion handlers, so the UUID is read asynchronously and the
/// model callback is always delivered on the main thread.
struct RouteDropDelegate: DropDelegate {
    let onDrop: (UUID) -> Void

    func performDrop(info: DropInfo) -> Bool {
        let providers = info.itemProviders(for: [UTType.plainText])
        guard let provider = providers.first else { return false }
        provider.loadDataRepresentation(forTypeIdentifier: UTType.plainText.identifier) { data, _ in
            guard let data, let uuid = UUID(uuidString: String(decoding: data, as: UTF8.self)) else { return }
            DispatchQueue.main.async { onDrop(uuid) }
        }
        return true
    }
}
