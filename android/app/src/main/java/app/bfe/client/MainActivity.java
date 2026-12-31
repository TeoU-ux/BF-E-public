package app.bfe.client;

import android.content.Intent;
import android.os.Bundle;
import android.webkit.ServiceWorkerController;
import android.webkit.ServiceWorkerWebSettings;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebSettings;
import android.webkit.WebView;
import androidx.activity.EdgeToEdge;
import androidx.activity.OnBackPressedCallback;
import androidx.core.graphics.Insets;
import androidx.core.view.ViewCompat;
import androidx.core.view.WindowInsetsCompat;
import com.getcapacitor.Bridge;
import com.getcapacitor.BridgeActivity;
import com.getcapacitor.BridgeWebViewClient;
import com.getcapacitor.CapConfig;
import com.getcapacitor.Plugin;
import com.getcapacitor.ServerPath;
import com.getcapacitor.annotation.CapacitorPlugin;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import java.util.regex.Pattern;

public class MainActivity extends BridgeActivity {
    private static final String HOME = "https://localhost/";
    private static final Pattern ASSET = Pattern.compile("https://localhost/assets/[A-Za-z0-9_-]+\\.[A-Za-z0-9]+");

    // Capacitor 9.2 registers WebView unconditionally. Replace it before JS export
    // so the built-in server path getters, setters and persistence are absent.
    @CapacitorPlugin(name = "WebView")
    public static final class BundledWebView extends Plugin {}

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        setIntent(Intent.makeMainActivity(getComponentName()));
        super.onCreate(savedInstanceState);
        EdgeToEdge.enable(this);
        ViewCompat.setOnApplyWindowInsetsListener(findViewById(android.R.id.content), (view, insets) -> {
            Insets padding = insets.getInsets(WindowInsetsCompat.Type.systemBars()
                | WindowInsetsCompat.Type.displayCutout() | WindowInsetsCompat.Type.ime());
            view.setPadding(padding.left, padding.top, padding.right, padding.bottom);
            return WindowInsetsCompat.CONSUMED;
        });
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(Intent.makeMainActivity(getComponentName()));
    }

    @Override
    protected void load() {
        config = CapConfig.loadDefault(this);
        if (config.getServerUrl() != null || config.getStartPath() != null || !"https".equals(config.getAndroidScheme())
            || !"localhost".equals(config.getHostname()) || config.getAllowNavigation() == null
            || config.getAllowNavigation().length != 0 || config.isLoggingEnabled()
            || config.isResolveServiceWorkerRequests() || config.isWebContentsDebuggingEnabled()
            || !config.getPluginConfiguration("CapacitorHttp").getBoolean("disabled", false)
            || !config.getPluginConfiguration("CapacitorCookies").getBoolean("disabled", false)) {
            throw new IllegalStateException("Unsafe Capacitor configuration; sync the APK assets");
        }

        // Override plugin discovery and any saved server path. In 9.2 ASSET_PATH
        // posts the first load to the UI queue, after the restrictions below.
        bridgeBuilder.setPlugins(new ArrayList<>());
        bridgeBuilder.addPluginInstance(new BundledWebView());
        bridgeBuilder.setServerPath(new ServerPath(ServerPath.PathType.ASSET_PATH, Bridge.DEFAULT_WEB_ASSET_DIR));
        super.load();

        // This build has no server-bound plugin operations.
        bridge.registerInterceptor("message", message -> {});
        PcCheckDialog check = new PcCheckDialog(this);
        getLifecycle().addObserver(check);
        findViewById(R.id.check_pc).setOnClickListener(v -> check.show());
        PairingDialog pairing = new PairingDialog(this, findViewById(R.id.live_files));
        getLifecycle().addObserver(pairing);
        findViewById(R.id.pair_pc).setOnClickListener(v -> pairing.showPair());
        findViewById(R.id.live_files).setOnClickListener(v -> pairing.openBrowser());
        bridge.setWebViewClient(new AssetClient(bridge));
        WebView view = bridge.getWebView();
        view.setWebChromeClient(new WebChromeClient()); // No Capacitor file picker or media permissions.
        harden(view.getSettings());
        getOnBackPressedDispatcher().addCallback(this, new OnBackPressedCallback(true) {
            @Override
            public void handleOnBackPressed() {
                if (view.getUrl() == null || view.getProgress() < 100) {
                    moveTaskToBack(true);
                    return;
                }
                view.evaluateJavascript(
                    "window.dispatchEvent(new Event('bfeBack', {cancelable:true}))",
                    result -> {
                        if (!"false".equals(result) && !isDestroyed()) moveTaskToBack(true);
                    });
            }
        });
    }

    @SuppressWarnings("deprecation")
    private static void harden(WebSettings settings) {
        settings.setSafeBrowsingEnabled(true);
        settings.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
        settings.setAllowFileAccess(false);
        settings.setAllowContentAccess(false);
        settings.setAllowFileAccessFromFileURLs(false);
        settings.setAllowUniversalAccessFromFileURLs(false);
        settings.setJavaScriptCanOpenWindowsAutomatically(false);
        settings.setSupportMultipleWindows(false);
        settings.setGeolocationEnabled(false);
        ServiceWorkerWebSettings workers = ServiceWorkerController.getInstance().getServiceWorkerWebSettings();
        workers.setAllowContentAccess(false);
        workers.setAllowFileAccess(false);
        workers.setBlockNetworkLoads(true);
    }

    private static final class AssetClient extends BridgeWebViewClient {
        AssetClient(Bridge bridge) {
            super(bridge);
        }

        @Override
        public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
            return !HOME.equals(request.getUrl().toString());
        }

        @Override
        public WebResourceResponse shouldInterceptRequest(WebView view, WebResourceRequest request) {
            String url = request.getUrl().toString();
            boolean allowed = request.isForMainFrame() ? HOME.equals(url) : ASSET.matcher(url).matches();
            // Never fall through to the network or Capacitor's file/content/HTTP proxies.
            if ("GET".equals(request.getMethod()) && allowed) {
                WebResourceResponse response = super.shouldInterceptRequest(view, request);
                if (response != null) {
                    if (request.isForMainFrame()) {
                        Map<String, String> headers = new HashMap<>(response.getResponseHeaders());
                        headers.put("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; "
                            + "img-src 'self' data:; font-src 'self'; worker-src 'none'; connect-src 'none'; "
                            + "base-uri 'none'; form-action 'none'; frame-ancestors 'none'");
                        response.setResponseHeaders(headers);
                    }
                    return response;
                }
            }
            return new WebResourceResponse("text/plain", "UTF-8", 403, "Forbidden", Collections.emptyMap(), null);
        }
    }
}
