package fixture
import android.webkit.WebView
// Safe: JavaScript disabled, no bridge, no file access.
class ReaderActivity {
    fun setup(webView: WebView) {
        webView.settings.javaScriptEnabled = false
        webView.settings.allowFileAccess = false
        webView.loadUrl("https://example.invalid/help")
    }
}
