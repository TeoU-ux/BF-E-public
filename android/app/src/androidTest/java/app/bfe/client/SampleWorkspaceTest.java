package app.bfe.client;

import static androidx.test.espresso.Espresso.onView;
import static androidx.test.espresso.action.ViewActions.click;
import static androidx.test.espresso.matcher.RootMatchers.isDialog;
import static androidx.test.espresso.matcher.ViewMatchers.withText;
import static org.junit.Assert.assertEquals;

import android.os.SystemClock;
import androidx.test.core.app.ActivityScenario;
import androidx.test.ext.junit.runners.AndroidJUnit4;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import org.junit.Test;
import org.junit.runner.RunWith;

@RunWith(AndroidJUnit4.class)
public class SampleWorkspaceTest {
    private static String evaluate(ActivityScenario<MainActivity> app, String script) throws Exception {
        CompletableFuture<String> result = new CompletableFuture<>();
        app.onActivity(activity -> activity.getBridge().getWebView().evaluateJavascript(script, result::complete));
        return result.get(5, TimeUnit.SECONDS);
    }

    private static void await(ActivityScenario<MainActivity> app, String condition) throws Exception {
        long end = SystemClock.elapsedRealtime() + 15000;
        do {
            if ("true".equals(evaluate(app, condition))) return;
            SystemClock.sleep(100);
        } while (SystemClock.elapsedRealtime() < end);
        throw new AssertionError("WebView did not reach: " + condition);
    }

    @Test
    public void editOrganizeRestoreAndOpenNativeCheck() throws Exception {
        try (ActivityScenario<MainActivity> app = ActivityScenario.launch(MainActivity.class)) {
            await(app, "document.querySelectorAll('.sample-row').length === 5");
            assertEquals("\"ok\"", evaluate(app, """
                (() => {
                  const q = s => document.querySelector(s);
                  const tap = label => {
                    const scope = [...document.querySelectorAll('dialog[open]')].pop() || document;
                    const button = [...scope.querySelectorAll('button')].find(b =>
                      b.textContent === label || b.ariaLabel === label || b.querySelector('.name')?.firstChild.data === label);
                    if (!button || button.disabled) throw Error(label);
                    button.click();
                  };
                  const type = (selector, value) => {
                    const field = q(selector);
                    field.value = value;
                    field.dispatchEvent(new Event('input'));
                  };
                  try {
                    tap('New'); tap('New folder'); type('dialog[open] input', 'Trips'); tap('Create');
                    tap('New'); tap('New file'); type('dialog[open] input', 'Test.txt'); tap('Create');
                    type('dialog[open] textarea', 'Sample <b>text</b>'); tap('Save');
                    if (!document.activeElement.textContent.startsWith('Test.txt')) return 'save focus';
                    tap('Actions for Test.txt'); tap('Rename'); type('dialog[open] input', 'Trail.txt'); tap('Rename');
                    tap('Actions for Trail.txt'); tap('Move'); type('dialog[open] select', 'Trips'); tap('Move');
                    if (q('h1').textContent !== 'Trips') return 'move';
                    tap('Actions for Trail.txt'); tap('Move to recycle bin'); tap('Recycle');
                    if (q('.sample-row')) return 'recycle';
                    tap('Recycle bin'); tap('Restore'); tap('Restore'); tap('Files');
                    type('input[type=search]', 'TRAIL'); tap('Trail.txt');
                    if (q('dialog[open] textarea').value !== 'Sample <b>text</b>') return 'restore';
                    type('dialog[open] textarea', 'Unsaved');
                    return 'ok';
                  } catch (e) { return e.message; }
                })()
                """));
            app.onActivity(activity -> activity.getOnBackPressedDispatcher().onBackPressed());
            await(app, "!!document.querySelector('dialog[open].sheet')");
            assertEquals("true", evaluate(app, """
                (() => {
                  document.querySelector('.sheet[open] button').click();
                  if (document.querySelector('dialog[open] textarea').value !== 'Unsaved') return false;
                  document.querySelector('[aria-label="Close editor"]').click();
                  document.querySelector('.sheet[open] .primary').click();
                  return !document.querySelector('dialog[open]');
                })()
                """));
            onView(withText("Check PC")).perform(click());
            onView(withText("Cancel")).inRoot(isDialog()).perform(click());
        }
    }
}
