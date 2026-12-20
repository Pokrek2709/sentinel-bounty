import SwiftUI
// Safe: scheme and host validated before opening.
struct LinkHandler: View {
    private let allowedHosts: Set<String> = ["example.invalid"]
    var body: some View {
        Text("open").onOpenURL { url in
            guard url.scheme == "https",
                  let host = url.host, allowedHosts.contains(host) else { return }
            UIApplication.shared.open(url)
        }
    }
}
