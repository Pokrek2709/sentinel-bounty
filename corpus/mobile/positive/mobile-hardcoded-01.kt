package fixture
// Synthetic fixture: keystore password baked into the app.
class KeyStoreLoader {
    private val keystorePassword = "fixture-keystore-pass-01"
    fun load(): CharArray = keystorePassword.toCharArray()
}
