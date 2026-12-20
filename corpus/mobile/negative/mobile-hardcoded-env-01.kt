package fixture
// Safe: secret comes from the environment / injected config.
class KeyStoreLoader(private val injected: CharArray) {
    fun load(): CharArray = injected
    fun fromEnv(): String? = System.getenv("KEYSTORE_PASSWORD")
}
