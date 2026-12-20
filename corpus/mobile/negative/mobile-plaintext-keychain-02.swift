import Foundation
// Safe: token stored in the Keychain, not UserDefaults.
struct SessionStore {
    func save(sessionToken: String) {
        Keychain.save(sessionToken, account: "session_token")
    }
    func theme() -> String? { UserDefaults.standard.string(forKey: "theme") }
}
