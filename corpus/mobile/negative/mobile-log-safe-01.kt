package fixture
import android.util.Log
// Safe: log line carries no credential material.
class AuthLogger {
    fun onLogin() {
        Log.d("auth", "login succeeded")
    }
}
