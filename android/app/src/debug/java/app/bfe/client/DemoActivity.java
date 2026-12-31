package app.bfe.client;

import android.app.Activity;
import android.os.Bundle;
import android.util.Log;
import android.widget.TextView;
import java.nio.charset.StandardCharsets;

/**
 * Debug-only emulator demo screen. It is excluded from release builds. The URL and
 * pin arrive as adb instrumentation extras for a disposable scratch server; this
 * activity never handles device credentials.
 */
public class DemoActivity extends Activity {
    private static final String TAG = "BfeDemo";
    private TextView status;
    private volatile BfeTransport transport;
    private volatile boolean destroyed;

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        status = new TextView(this);
        status.setId(android.R.id.text1);
        status.setTextSize(18);
        int padding = (int) (24 * getResources().getDisplayMetrics().density);
        status.setPadding(padding, padding, padding, padding);
        status.setText("BF&E Android demo\nConnecting…");
        setContentView(status);

        final String url = getIntent().getStringExtra("bfeDemoUrl");
        final String pin = getIntent().getStringExtra("bfeDemoPin");
        new Thread(() -> {
            String result;
            try (BfeTransport active = BfeTransport.forIpOrigin(url, pin)) {
                transport = active;
                BfeTransport.Response response = active.get("/api/v1/health");
                String body = new String(response.body, StandardCharsets.UTF_8);
                result = "BF&E Android demo\nHTTP " + response.status + "\n" + response.protocol + "\n" + response.group + "\n" + body;
                Log.i(TAG, "RESULT http=" + response.status + " protocol=" + response.protocol + " group=" + response.group);
            } catch (Exception e) {
                result = "BF&E Android demo\nFailed: " + e.getClass().getSimpleName() + ": " + String.valueOf(e.getMessage());
                Log.i(TAG, "RESULT failed=" + e.getClass().getSimpleName());
            }
            final String text = result;
            if (!destroyed) runOnUiThread(() -> { if (!destroyed) status.setText(text); });
        }).start();
    }

    @Override protected void onDestroy() {
        destroyed = true;
        if (transport != null) transport.close();
        super.onDestroy();
    }
}
