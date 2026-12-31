package app.bfe.client;

import android.app.Activity;
import android.app.Application;
import android.content.Intent;
import android.os.Bundle;
import java.io.File;

// Keep the launcher and release WebView unaware of emulator snapshots.
public final class DemoApplication extends Application implements Application.ActivityLifecycleCallbacks {
    private String launch;

    @Override public void onCreate() {
        super.onCreate();
        registerActivityLifecycleCallbacks(this);
    }

    @Override public void onActivityPreCreated(Activity activity, Bundle state) {
        if (activity instanceof MainActivity && state == null) {
            String action = activity.getIntent().getAction();
            if (action != null && action.matches("bfe\\.names\\.[a-f0-9]{32}")) launch = action;
        }
    }

    @Override public void onActivityResumed(Activity activity) {
        if (!(activity instanceof MainActivity)) return;
        File[] pending = getCacheDir().listFiles((dir, name) -> name.matches("bfe\\.names\\.[a-f0-9]{32}\\.(json|part|ok|sock)"));
        if (pending == null) return;
        for (File file : pending) {
            if (launch != null && file.getName().equals(launch + ".json")) {
                activity.startActivity(new Intent(activity, NamesActivity.class).setAction(launch));
            } else {
                file.delete();
            }
        }
        launch = null;
    }

    @Override public void onActivityCreated(Activity a, Bundle b) {}
    @Override public void onActivityStarted(Activity a) {}
    @Override public void onActivityPaused(Activity a) {}
    @Override public void onActivityStopped(Activity a) {}
    @Override public void onActivitySaveInstanceState(Activity a, Bundle b) {}
    @Override public void onActivityDestroyed(Activity a) {}
}
