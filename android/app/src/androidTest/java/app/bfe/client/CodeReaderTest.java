package app.bfe.client;

import static androidx.test.espresso.Espresso.onView;
import static androidx.test.espresso.Espresso.pressBack;
import static androidx.test.espresso.action.ViewActions.click;
import static androidx.test.espresso.action.ViewActions.replaceText;
import static androidx.test.espresso.action.ViewActions.typeText;
import static androidx.test.espresso.assertion.ViewAssertions.matches;
import static androidx.test.espresso.matcher.ViewMatchers.withId;
import static androidx.test.espresso.matcher.ViewMatchers.withText;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import android.content.Context;
import android.content.Intent;
import android.net.LocalSocket;
import android.net.LocalSocketAddress;
import android.text.style.ForegroundColorSpan;
import androidx.test.core.app.ActivityScenario;
import androidx.test.platform.app.InstrumentationRegistry;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Base64;
import java.util.Locale;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import org.junit.Test;

public class CodeReaderTest {
    @Test public void multilineUndoAndReplacementPreserveTheEntireDocument() {
        InstrumentationRegistry.getInstrumentation().runOnMainSync(() -> {
            Context context = InstrumentationRegistry.getInstrumentation().getTargetContext();
            CodeField field = new CodeField(new android.view.ContextThemeWrapper(context, R.style.NamesTheme), null);
            String side = "a".repeat(9000);
            String document = side + "\n" + side;
            field.load("Rust", document);
            field.setFilters(new android.text.InputFilter[]{field.limits(() -> {})});
            field.getText().replace(9000, 9001, "\n\n");
            field.onTextContextMenuItem(android.R.id.undo);
            assertEquals(document, field.getText().toString());
            field.onTextContextMenuItem(android.R.id.redo);
            assertEquals(side + "\n\n" + side, field.getText().toString());
            field.setText("x\n".repeat(12000));
            field.setText("y\n".repeat(12000));
            assertEquals("y\n".repeat(12000), field.getText().toString());
        });
    }

    @Test public void opensOnlyOnTapHighlightsAndKeepsEditsInMemory() throws Exception {
        Context context = InstrumentationRegistry.getInstrumentation().getTargetContext();
        String launch = "bfe.names." + UUID.randomUUID().toString().replace("-", "");
        File input = new File(context.getCacheDir(), launch + ".json");
        Files.write(input.toPath(), ("{\"reader\":true,\"partial\":false,\"rows\":[[0,\"Cargo.toml\",\"text\"],"
            + "[0,\"main.rs\",\"text\"],[0,\"large.txt\",\"text\"]]}").getBytes(StandardCharsets.UTF_8));
        try (ActivityScenario<NamesActivity> app = ActivityScenario.launch(new Intent(context, NamesActivity.class).setAction(launch));
             LocalSocket peer = new LocalSocket()) {
            File socket = new File(context.getCacheDir(), launch + ".sock");
            peer.connect(new LocalSocketAddress(socket.getPath(), LocalSocketAddress.Namespace.FILESYSTEM));
            peer.setSoTimeout(60000);
            DataInputStream requests = new DataInputStream(peer.getInputStream());
            DataOutputStream replies = new DataOutputStream(peer.getOutputStream());
            assertEquals(0x42464532, requests.readInt());
            replies.writeBytes("BFE2");
            assertEquals(0, requests.available());
            assertFalse(socket.exists());
            String toml = "[package]\nname = \"demo\"\n";
            CompletableFuture<Void> host = CompletableFuture.runAsync(() -> {
                try {
                    for (int id = 1; id <= 3; id++) {
                        assertEquals(0x30303030 + id, requests.readInt());
                        String fixture = switch (id) {
                            case 1 -> "\uFEFF" + toml.replace("\n", "\r\n");
                            case 2 -> "fn main() {}\n";
                            default -> "x\n".repeat(12000);
                        };
                        byte[] bytes = fixture.getBytes(StandardCharsets.UTF_8);
                        replies.writeBytes(String.format(Locale.ROOT, "%04x%08x", id, bytes.length));
                        replies.write(Base64.getEncoder().encode(bytes));
                    }
                } catch (Exception e) { throw new AssertionError(e); }
            });
            onView(withText("Cargo.toml")).perform(click());
            await(app, toml, true);
            onView(withId(R.id.code_query)).perform(replaceText("demo"));
            onView(withId(R.id.code_next)).perform(click());
            app.onActivity(activity -> {
                CodeField field = activity.findViewById(R.id.code_body);
                assertEquals(toml.indexOf("demo") + 4, field.getSelectionEnd());
                assertTrue(field.findNext("a"));
                assertTrue(field.findNext("ack"));
                assertTrue(field.findNext("a"));
                assertEquals(toml.indexOf('a') + 1, field.getSelectionEnd());
            });
            onView(withId(R.id.code_action)).perform(click());
            app.onActivity(activity -> {
                CodeField field = activity.findViewById(R.id.code_body);
                assertFalse(field.isSuggestionsEnabled());
                assertNotNull(field.getKeyListener());
                field.getText().append("x".repeat(16385));
                field.getText().append("\n".repeat(20000));
                android.os.Bundle invalid = new android.os.Bundle();
                invalid.putCharSequence(android.view.accessibility.AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE,
                    "x".repeat(16385));
                assertFalse(field.performAccessibilityAction(android.view.accessibility.AccessibilityNodeInfo.ACTION_SET_TEXT, invalid));
                assertEquals(toml, field.getText().toString());
            });
            onView(withId(R.id.code_body)).perform(typeText("z"));
            onView(withId(R.id.code_undo)).perform(click());
            onView(withId(R.id.code_body)).check(matches(withText(toml)));
            onView(withId(R.id.code_redo)).perform(click());
            app.onActivity(activity -> {
                CodeField field = activity.findViewById(R.id.code_body);
                assertTrue(field.getText().toString().contains("z"));
            });
            onView(withId(R.id.code_body)).perform(replaceText("changed"));
            onView(withId(R.id.code_action)).perform(click());
            app.recreate();
            onView(withId(R.id.code_body)).check(matches(withText("changed")));
            pressBack();
            onView(withText("Cargo.toml")).perform(click());
            onView(withId(R.id.code_body)).check(matches(withText("changed")));
            pressBack();
            onView(withText("main.rs")).perform(click());
            await(app, "fn main() {}\n", true);
            onView(withId(R.id.code_action)).perform(click());
            onView(withId(R.id.code_body)).perform(replaceText("discard"));
            app.recreate();
            onView(withId(R.id.code_body)).check(matches(withText("discard")));
            onView(withId(R.id.code_back)).perform(click());
            onView(withText(R.string.code_discard)).perform(click());
            onView(withText("large.txt")).perform(click());
            host.get(10, TimeUnit.SECONDS);
            await(app, "x\n".repeat(12000), false);
            onView(withId(R.id.code_action)).perform(click());
            app.onActivity(activity -> {
                CodeField field = activity.findViewById(R.id.code_body);
                field.getText().append("end");
            });
            app.recreate();
            app.onActivity(activity -> {
                CodeField field = activity.findViewById(R.id.code_body);
                assertEquals("x\n".repeat(12000) + "end", field.getText().toString());
            });
            assertEquals(0, requests.available());
        } finally {
            for (String ext : new String[]{".ok", ".json", ".sock"}) Files.deleteIfExists(new File(context.getCacheDir(), launch + ext).toPath());
        }
    }

    private static void await(ActivityScenario<NamesActivity> app, String text, boolean expectColors) throws Exception {
        CompletableFuture<Void> ready = new CompletableFuture<>();
        long end = android.os.SystemClock.elapsedRealtime() + 10000;
        while (!ready.isDone() && android.os.SystemClock.elapsedRealtime() < end) {
            app.onActivity(activity -> {
                CodeField field = activity.findViewById(R.id.code_body);
                if (field == null || !field.getText().toString().equals(text)) return;
                assertFalse(field.isSaveEnabled());
                assertNull(field.getKeyListener());
                if (expectColors && field.getText().getSpans(0, text.length(), ForegroundColorSpan.class).length == 0) return;
                ready.complete(null);
            });
            if (!ready.isDone()) Thread.sleep(50);
        }
        assertTrue("Editor did not show the selected file", ready.isDone());
    }
}
