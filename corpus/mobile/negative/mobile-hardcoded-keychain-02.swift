// Safe: secret is read from the Keychain at runtime.
struct ApiConfig {
    static func loadSecret() -> String? { Keychain.read(account: "api") }
}
