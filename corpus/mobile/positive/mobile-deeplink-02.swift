import SwiftUI
// Synthetic fixture: incoming URL opened without validation.
struct LinkHandler: View {
    var body: some View {
        Text("open").onOpenURL { url in
            UIApplication.shared.open(url)
        }
    }
}
