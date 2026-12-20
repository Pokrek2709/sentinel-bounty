package fixture
import android.content.Intent
import android.webkit.WebView
// Safe: deep-link host checked against an allowlist first.
class LinkActivity {
    private val allowedHosts = setOf("example.invalid")
    fun onCreate(intent: Intent, webView: WebView) {
        val uri = intent.data ?: return
        if (uri.scheme != "https" || uri.host !in allowedHosts) return
        webView.loadUrl(uri.toString())
    }
}
