package app.bfe.client;

import static androidx.test.espresso.Espresso.onView;
import static androidx.test.espresso.Espresso.pressBack;
import static androidx.test.espresso.action.ViewActions.click;
import static androidx.test.espresso.assertion.ViewAssertions.matches;
import static androidx.test.espresso.matcher.ViewMatchers.isDisplayed;
import static androidx.test.espresso.matcher.ViewMatchers.withText;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import android.content.Context;
import android.content.Intent;
import android.view.WindowManager;
import androidx.test.core.app.ActivityScenario;
import androidx.test.platform.app.InstrumentationRegistry;
import java.io.File;
import java.nio.file.Files;
import org.junit.Test;

public class NamesActivityTest {
    private final Context context = InstrumentationRegistry.getInstrumentation().getTargetContext();
    private final String launch = "bfe.names." + java.util.UUID.randomUUID().toString().replace("-", "");

    @Test
    public void normalLaunchDiscardsInterruptedTransfers() throws Exception {
        File stale = new File(context.getCacheDir(), launch + ".json");
        File part = new File(context.getCacheDir(), launch + ".part");
        assertTrue(stale.createNewFile());
        assertTrue(part.createNewFile());
        try (ActivityScenario<MainActivity> app = ActivityScenario.launch(MainActivity.class)) {
            app.onActivity(activity -> {
                assertFalse(stale.exists());
                assertFalse(part.exists());
            });
        } finally {
            Files.deleteIfExists(stale.toPath());
            Files.deleteIfExists(part.toPath());
        }
    }

    @Test
    public void consumesPrivateSnapshotAndNavigatesWithoutOpeningFiles() throws Exception {
        File input = new File(context.getCacheDir(), launch + ".json");
        File receipt = new File(context.getCacheDir(), launch + ".ok");
        assertTrue(input.createNewFile());
        try {
            Files.write(input.toPath(), ("{\"partial\":false,\"rows\":[[0,\"Résumé\",\"dir\"],"
                + "[1,\"notes.txt\",\"file\"]]}").getBytes(java.nio.charset.StandardCharsets.UTF_8));
            try (ActivityScenario<NamesActivity> app = ActivityScenario.launch(new Intent(context, NamesActivity.class).setAction(launch))) {
                app.onActivity(activity -> {
                    assertFalse(input.exists());
                    assertTrue(receipt.isFile());
                    assertTrue((activity.getWindow().getAttributes().flags & WindowManager.LayoutParams.FLAG_SECURE) != 0);
                });
                onView(withText("Résumé")).perform(click());
                onView(withText("notes.txt")).perform(click()).check(matches(isDisplayed()));
                pressBack();
                onView(withText("Résumé")).check(matches(isDisplayed()));
            }
        } finally {
            Files.deleteIfExists(input.toPath());
            Files.deleteIfExists(receipt.toPath());
        }
    }

    @Test
    public void rejectsPathsAndDocumentsWithNonDirectoryParents() throws Exception {
        for (String rows : new String[] {"[[0,\"C:/files\",\"file\"]]", "[[0,\"a\",\"file\"],[1,\"b\",\"file\"]]"}) {
            File input = new File(context.getCacheDir(), launch + ".json");
            assertTrue(input.createNewFile());
            try {
                Files.write(input.toPath(), ("{\"partial\":false,\"rows\":" + rows + "}").getBytes(java.nio.charset.StandardCharsets.UTF_8));
                try (ActivityScenario<NamesActivity> app = ActivityScenario.launch(new Intent(context, NamesActivity.class).setAction(launch))) {
                    onView(withText(R.string.names_error)).check(matches(isDisplayed()));
                    assertFalse(input.exists());
                }
            } finally {
                Files.deleteIfExists(input.toPath());
            }
        }
    }
}
