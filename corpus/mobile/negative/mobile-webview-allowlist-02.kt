package fixture
import android.webkit.WebView
import android.webkit.WebViewClient
// Safe: JS on for first-party pages only, no bridge/file access,
// navigation pinned to an allowlisted host.
class HelpActivity {
    fun setup(webView: WebView) {
        webView.settings.javaScriptEnabled = true
        webView.settings.allowFileAccess = false
        webView.webViewClient = object : WebViewClient() {
            override fun shouldOverrideUrlLoading(view: WebView, url: String): Boolean {
                return !url.startsWith("https://example.invalid/")
            }
        }
    }
}
