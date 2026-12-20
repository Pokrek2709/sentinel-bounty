package fixture;
import android.webkit.WebView;
// Synthetic fixture: JS plus file access in the WebView.
class FileWebView {
    void setup(WebView webView) {
        webView.getSettings().setJavaScriptEnabled(true);
        webView.getSettings().setAllowFileAccess(true);
        webView.getSettings().setAllowUniversalAccessFromFileURLs(true);
    }
}
