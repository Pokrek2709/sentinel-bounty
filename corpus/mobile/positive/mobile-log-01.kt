package fixture
import android.util.Log
// Synthetic fixture: auth token written to logcat.
class AuthLogger {
    fun onLogin(authToken: String) {
        Log.d("auth", "login token=" + authToken)
    }
}
