import Foundation
// Synthetic fixture: session token in plaintext UserDefaults.
struct SessionStore {
    func save(sessionToken: String) {
        UserDefaults.standard.set(sessionToken, forKey: "session_token")
    }
}
