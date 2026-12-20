package fixture
import android.content.Context
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
// Safe: EncryptedSharedPreferences backed by a MasterKey.
class SessionStore(context: Context) {
    private val prefs = EncryptedSharedPreferences.create(
        context, "session", MasterKey.Builder(context).build(),
        EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
        EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM)
    fun save(authToken: String) {
        prefs.edit().putString("auth_token", authToken).apply()
    }
}
