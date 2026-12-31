package app.bfe.client;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.ComponentInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.res.XmlResourceParser;
import android.net.Uri;
import android.os.SystemClock;
import android.security.NetworkSecurityPolicy;
import android.webkit.ServiceWorkerController;
import android.webkit.WebResourceRequest;
import android.webkit.WebSettings;
import android.webkit.WebView;
import androidx.test.core.app.ActivityScenario;
import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;
import com.getcapacitor.Bridge;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import org.junit.Test;
import org.junit.runner.RunWith;

@RunWith(AndroidJUnit4.class)
public class ShellSecurityTest {
    @Test
    @SuppressWarnings("deprecation")
    public void installedPackageOnlyExportsLauncherAndForbidsBackupAndCleartext() throws Exception {
        Context context = InstrumentationRegistry.getInstrumentation().getTargetContext();
        PackageManager pm = context.getPackageManager();
        PackageInfo info = pm.getPackageInfo(context.getPackageName(), PackageManager.GET_ACTIVITIES
            | PackageManager.GET_PROVIDERS | PackageManager.GET_RECEIVERS | PackageManager.GET_SERVICES
            | PackageManager.MATCH_DISABLED_COMPONENTS);
        assertEquals(0, info.applicationInfo.flags & ApplicationInfo.FLAG_ALLOW_BACKUP);
        assertFalse(NetworkSecurityPolicy.getInstance().isCleartextTrafficPermitted());
        assertEquals(MainActivity.class.getName(), pm.getLaunchIntentForPackage(info.packageName).getComponent().getClassName());
        Set<String> exported = new HashSet<>();
        for (ComponentInfo[] group : new ComponentInfo[][] {info.activities, info.providers, info.receivers, info.services}) {
            if (group == null) continue;
            for (ComponentInfo component : group) {
                if (component.exported) exported.add(component.name);
            }
        }
        assertEquals(Collections.singleton(MainActivity.class.getName()), exported);
        checkExclusions(context, R.xml.backup_rules, "full-backup-content");
        checkExclusions(context, R.xml.data_extraction_rules, "cloud-backup", "device-transfer");
    }

    private static void checkExclusions(Context context, int resource, String... sections) throws Exception {
        Set<String> expected = new HashSet<>();
        for (String section : sections) {
            for (String domain : Arrays.asList("root", "file", "database", "sharedpref", "external",
                    "device_root", "device_file", "device_database", "device_sharedpref")) {
                expected.add(section + "/" + domain);
            }
        }
        try (XmlResourceParser xml = context.getResources().getXml(resource)) {
            String section = null;
            while (xml.next() != XmlResourceParser.END_DOCUMENT) {
                if (xml.getEventType() != XmlResourceParser.START_TAG) continue;
                if ("exclude".equals(xml.getName())) {
                    assertEquals(".", xml.getAttributeValue(null, "path"));
                    assertTrue(expected.remove(section + "/" + xml.getAttributeValue(null, "domain")));
                } else {
                    assertFalse("include".equals(xml.getName()));
                    assertFalse("cross-platform-transfer".equals(xml.getName()));
                    section = xml.getName();
                }
            }
        }
        assertTrue(expected.toString(), expected.isEmpty());
    }

    @Test
    @SuppressWarnings("deprecation")
    public void webViewRejectsRemoteNavigationAndInternalProxies() {
        try (ActivityScenario<MainActivity> scenario = ActivityScenario.launch(MainActivity.class)) {
            scenario.onActivity(activity -> {
                Bridge bridge = activity.getBridge();
                WebView view = bridge.getWebView();
                WebSettings settings = view.getSettings();
                assertTrue(settings.getSafeBrowsingEnabled());
                assertEquals(WebSettings.MIXED_CONTENT_NEVER_ALLOW, settings.getMixedContentMode());
                assertFalse(settings.getAllowFileAccess());
                assertFalse(settings.getAllowContentAccess());
                assertFalse(settings.getAllowFileAccessFromFileURLs());
                assertFalse(settings.getAllowUniversalAccessFromFileURLs());
                assertFalse(settings.getJavaScriptCanOpenWindowsAutomatically());
                assertFalse(settings.supportMultipleWindows());
                assertTrue(ServiceWorkerController.getInstance().getServiceWorkerWebSettings().getBlockNetworkLoads());
                assertFalse(bridge.getConfig().isResolveServiceWorkerRequests());
                assertEquals(Collections.singleton("https://localhost"), bridge.getAllowedOriginRules());
                assertNull(bridge.getIntentUri());
                assertNull(bridge.getPlugin("CapacitorHttp"));
                assertNull(bridge.getPlugin("CapacitorCookies"));
                assertNull(bridge.getPlugin("Filesystem"));
                assertEquals(MainActivity.BundledWebView.class, bridge.getPlugin("WebView").getPluginClass());
                for (String url : new String[] {"https://example.invalid/", "https://localhost:9000/assets/example.js",
                        "file:///example", "content://example", "https://localhost/_capacitor_file_/example",
                        "https://localhost/_capacitor_content_/example", "https://localhost/_capacitor_http_interceptor_?u=x"}) {
                    WebResourceRequest request = new WebResourceRequest() {
                        public Uri getUrl() { return Uri.parse(url); }
                        public boolean isForMainFrame() { return false; }
                        public boolean isRedirect() { return false; }
                        public boolean hasGesture() { return false; }
                        public String getMethod() { return "GET"; }
                        public Map<String, String> getRequestHeaders() { return Collections.emptyMap(); }
                    };
                    assertTrue(url, view.getWebViewClient().shouldOverrideUrlLoading(view, request));
                    assertEquals(url, 403, view.getWebViewClient().shouldInterceptRequest(view, request).getStatusCode());
                }
            });
        }
    }

    @Test
    public void bundledAppRendersAndConsumesAndroidBackForOpenDialog() throws Exception {
        try (ActivityScenario<MainActivity> scenario = ActivityScenario.launch(MainActivity.class)) {
            awaitJs(scenario, "location.href === 'https://localhost/' && document.readyState === 'complete'"
                + " && !!document.querySelector('.apk #app .sample-title button.primary') && document.styleSheets.length > 0");
            assertEquals("true", js(scenario, "Capacitor.isNativePlatform() && !Capacitor.Plugins.Bfe"
                + " && !window.CapacitorHttpAndroidInterface && !window.CapacitorCookiesAndroidInterface"
                + " && Capacitor.PluginHeaders.every(p => (p.name === 'WebView'"
                + " && !p.methods.some(m => /Server.*Path/.test(m.name))))"));
            assertEquals("true", js(scenario, "document.querySelector('.sample-title button.primary').click();"
                + "window.addEventListener('bfeBack', e => window.handled = e.cancelable && e.defaultPrevented, {once:true});"
                + "!!document.querySelector('dialog[open]')"));
            scenario.onActivity(activity -> activity.getOnBackPressedDispatcher().onBackPressed());
            awaitJs(scenario, "window.handled === true && !document.querySelector('dialog[open]')");
        }
    }

    private static String js(ActivityScenario<MainActivity> scenario, String script) throws Exception {
        CompletableFuture<String> result = new CompletableFuture<>();
        scenario.onActivity(activity -> activity.getBridge().getWebView().evaluateJavascript(script, result::complete));
        return result.get(5, TimeUnit.SECONDS);
    }

    private static void awaitJs(ActivityScenario<MainActivity> scenario, String condition) throws Exception {
        long deadline = SystemClock.elapsedRealtime() + 10_000;
        while (!"true".equals(js(scenario, condition))) {
            assertTrue("Timed out: " + condition, SystemClock.elapsedRealtime() < deadline);
            SystemClock.sleep(50);
        }
    }
}
