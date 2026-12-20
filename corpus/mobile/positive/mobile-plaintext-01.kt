package fixture
import android.content.Context
// Synthetic fixture: auth token in plaintext SharedPreferences.
class SessionStore(context: Context) {
    private val prefs = context.getSharedPreferences("session", Context.MODE_PRIVATE)
    fun save(authToken: String) {
        prefs.edit().putString("auth_token", authToken).apply()
    }
}
