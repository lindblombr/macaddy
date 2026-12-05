import SwiftUI

/// M0 skeleton placeholder. The real Overview surface (runtime status,
/// health, doctor checks) lands in M1 — see SPEC.md §11.
struct ContentView: View {
    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("mac-gateway")
                .font(.largeTitle.bold())
            Text("M0 skeleton — runtime lifecycle UI lands in M1.")
                .foregroundStyle(.secondary)
            Divider()
            Label("Runtime artifacts are built and verified via 'make runtime' / 'make verify'.",
                  systemImage: "shippingbox")
                .font(.callout)
        }
        .padding(24)
        .frame(minWidth: 480, minHeight: 320)
    }
}

#Preview {
    ContentView()
}