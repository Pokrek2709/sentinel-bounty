import Foundation
import os
// Safe: value redacted with the private privacy annotation.
struct AuthLogger {
    private let logger = Logger(subsystem: "fixture", category: "auth")
    func onLogin(sessionToken: String) {
        logger.debug("login token=\(sessionToken, privacy: .private)")
    }
}
