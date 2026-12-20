package fixture
import android.webkit.WebView
// Synthetic fixture: JS bridge exposed to any loaded page.
class BridgeActivity {
    fun setup(webView: WebView) {
        webView.settings.javaScriptEnabled = true
        webView.addJavascriptInterface(WalletBridge(), "wallet")
        webView.loadUrl("https://example.invalid/app")
    }
}
