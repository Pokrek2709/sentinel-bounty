import Foundation
// Synthetic fixture: session token written to the system log.
struct AuthLogger {
    func onLogin(sessionToken: String) {
        NSLog("login token=%@", sessionToken)
    }
}
