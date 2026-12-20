package fixture
import android.content.Intent
import android.webkit.WebView
// Synthetic fixture: deep-link URL loaded without validation.
class LinkActivity {
    fun onCreate(intent: Intent, webView: WebView) {
        val target = intent.data?.getQueryParameter("url")
        webView.loadUrl(target ?: "about:blank")
    }
}
