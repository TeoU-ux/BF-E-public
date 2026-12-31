package app.bfe.client;

import static androidx.test.espresso.Espresso.onView;
import static androidx.test.espresso.Espresso.pressBack;
import static androidx.test.espresso.action.ViewActions.click;
import static androidx.test.espresso.action.ViewActions.pressImeActionButton;
import static androidx.test.espresso.action.ViewActions.replaceText;
import static androidx.test.espresso.matcher.ViewMatchers.isAssignableFrom;
import static androidx.test.espresso.assertion.ViewAssertions.matches;
import static androidx.test.espresso.matcher.ViewMatchers.isDisplayed;
import static androidx.test.espresso.matcher.ViewMatchers.withText;
import static androidx.test.espresso.matcher.ViewMatchers.withHint;
import static org.hamcrest.Matchers.containsString;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.assertThrows;

import android.content.Context;
import android.os.CancellationSignal;
import androidx.test.core.app.ActivityScenario;
import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.concurrent.atomic.AtomicReference;
import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.Test;
import org.junit.runner.RunWith;

@RunWith(AndroidJUnit4.class)
public class LivePairingTest {
    private static final String[] TEST_FILES = {
        "bfe-test-invite.json", "bfe-test-code", "bfe-test-ready", "bfe-test-approve", "bfe-test-change",
        "bfe-test-search", "bfe-test-drop", "bfe-test-offline", "bfe-test-resume", "bfe-test-conflict",
        "bfe-test-review-drop", "bfe-test-review-resume",
        "bfe-test-gap", "bfe-test-resync", "bfe-test-verify", "bfe-test-verified",
        "bfe-test-rename", "bfe-test-rights-outage", "bfe-test-remove-rights", "bfe-test-regrant",
        "bfe-test-regranted", "bfe-test-revoke", "bfe-test-revoked"};

    @Test
    public void pairsOverPinnedTlsBrowsesSyntheticFilesAndLosesAccessOnRevoke() throws Exception {
        Context context = InstrumentationRegistry.getInstrumentation().getTargetContext();
        File cache = context.getCacheDir();
        LivePairing pairing = new LivePairing(context, true);
        pairing.forget();
        try {
            byte[] sample = new byte[32];
            new java.security.SecureRandom().nextBytes(sample);
            pairing.vault().save(sample);
            File record = new File(context.getNoBackupFilesDir(), "pairing-test.dat");
            byte[] stored = Files.readAllBytes(record.toPath());
            stored[stored.length - 1] ^= 1;
            Files.write(record.toPath(), stored);
            assertThrows(java.security.GeneralSecurityException.class, () -> pairing.vault().load());
            pairing.forget();
            File inviteFile = new File(cache, "bfe-test-invite.json");
            String inviteText = new String(Files.readAllBytes(inviteFile.toPath()), StandardCharsets.UTF_8);
            LivePairing.Invite invite = pairing.parseInvite(inviteText);
            assertThrows(Exception.class, () -> pairing.parseInvite(inviteText + "{}"));
            assertThrows(Exception.class, () -> pairing.parseInvite("{\"v\":1," + inviteText.substring(1)));
            assertThrows(Exception.class, () -> new LivePairing(context).parseInvite(inviteText));
            assertTrue(invite.serverId.equals(pairing.parseInvite(inviteText.replace(",", ",\n ")).serverId));
            CancellationSignal signal = new CancellationSignal();
            CancellationSignal cancelled = new CancellationSignal();
            cancelled.cancel();
            assertThrows(java.io.IOException.class, () -> pairing.begin(invite, cancelled));
            LivePairing.Invite wrongPin = pairing.parseInvite(inviteText.replace(invite.fpHex, "0".repeat(64)));
            assertThrows(java.io.IOException.class, () -> pairing.begin(wrongPin, signal));
            assertTrue(!pairing.vault().exists());
            String code = pairing.begin(invite, signal);
            pairing.closeMemory();
            assertTrue(code.equals(pairing.loadSaved().code));
            Files.createFile(new File(cache, "bfe-test-ready").toPath());

            String approvedCode = readWhenReady(new File(cache, "bfe-test-code"), 30000);
            assertTrue(code.equals(approvedCode));
            Files.createFile(new File(cache, "bfe-test-approve").toPath());

            LivePairing.Poll poll = LivePairing.Poll.PENDING;
            long deadline = System.currentTimeMillis() + 60000;
            while (poll != LivePairing.Poll.APPROVED && System.currentTimeMillis() < deadline) {
                if (signal.isCanceled()) break;
                poll = pairing.pollOnce(signal);
                if (poll == LivePairing.Poll.PENDING) Thread.sleep(2100);
            }
            assertEquals(LivePairing.Poll.APPROVED, poll);
            pairing.closeMemory();
            pairing.loadSaved();
            assertTrue(pairing.isConnected());
            assertThrows(IllegalStateException.class, pairing::source);

            JSONObject info = pairing.verifyInfo(signal);
            assertEquals(invite.serverId, info.getString("serverId"));

            LiveBrowser.Source source = pairing.source();
            JSONArray roots = source.roots(signal).getJSONArray("roots");
            assertEquals(1, roots.length());
            assertEquals("Projects", roots.getJSONObject(0).getString("label"));
            String rootId = roots.getJSONObject(0).getString("rootId");

            JSONArray entries = source.list(rootId, "", null, signal).getJSONArray("entries");
            assertTrue(hasEntry(entries, "Cargo.toml", "file"));
            assertTrue(hasEntry(entries, "src", "dir"));
            JSONArray srcEntries = source.list(rootId, "src", null, signal).getJSONArray("entries");
            assertTrue(hasEntry(srcEntries, "main.rs", "file"));
            assertEquals("src/main.rs", source.search(rootId, "main", null, signal)
                .getJSONArray("results").getJSONObject(0).getString("path"));

            JSONObject cargo = source.file(rootId, "Cargo.toml", signal);
            assertEquals("[package]\nname = \"demo\"\n", cargo.getString("content"));
            JSONObject rust = source.file(rootId, "src/main.rs", signal);
            assertTrue(rust.getString("content").contains("fn main"));

            try (ActivityScenario<MainActivity> scenario = ActivityScenario.launch(MainActivity.class)) {
                AtomicReference<LiveBrowser> browserRef = new AtomicReference<>();
                openBrowser(scenario, pairing, browserRef);
                awaitText("Cargo.toml");
                onView(withHint("Search all filenames in this root")).perform(click(), replaceText("main"), pressImeActionButton());
                awaitText("src/main.rs");
                Files.createFile(new File(cache, "bfe-test-search").toPath());
                awaitText("src/main_extra.rs");
                pressBack();
                awaitText("Cargo.toml");
                onView(withText("Cargo.toml")).perform(click());
                awaitText("name = \"demo\"");
                Files.createFile(new File(cache, "bfe-test-change").toPath());
                awaitText("changed-on-desktop");
                Files.createFile(new File(cache, "bfe-test-drop").toPath());
                awaitText("missed-during-disconnect");
                awaitText("Live · Windows read-only");
                awaitText("Drafts stay on this phone");
                onView(withText("Edit draft")).perform(click());
                Files.createFile(new File(cache, "bfe-test-offline").toPath());
                awaitText("Offline · Reconnecting");
                onView(isAssignableFrom(CodeField.class)).perform(replaceText("phone-only copy"));
                androidx.test.espresso.Espresso.closeSoftKeyboard();
                awaitText("Encrypted draft saved");
                Files.createFile(new File(cache, "bfe-test-resume").toPath());
                awaitText("Live · Windows read-only");
                awaitText("Base matches");
                onView(withText("Review")).perform(click());
                awaitText("Review draft update");
                awaitText("UTF-8 · 15 bytes");
                long nextReview = android.os.SystemClock.elapsedRealtime() + 6100;
                Files.createFile(new File(cache, "bfe-test-review-drop").toPath());
                awaitText("Offline · Reconnecting");
                awaitText("PC version unverified");
                onView(withText("phone-only copy")).check(matches(isDisplayed()));
                Files.createFile(new File(cache, "bfe-test-review-resume").toPath());
                awaitText("Live · Windows read-only");
                awaitText("Base matches");
                Thread.sleep(Math.max(0, nextReview - android.os.SystemClock.elapsedRealtime()));
                onView(withText("Review")).perform(click());
                awaitText("Review draft update");
                nextReview = android.os.SystemClock.elapsedRealtime() + 6100;
                Files.createFile(new File(cache, "bfe-test-gap").toPath());
                awaitText("Checking missed changes");
                awaitText("PC version unverified");
                Files.createFile(new File(cache, "bfe-test-resync").toPath());
                awaitText("Live · Windows read-only");
                awaitText("Base matches");
                Thread.sleep(Math.max(0, nextReview - android.os.SystemClock.elapsedRealtime()));
                onView(withText("Review")).perform(click());
                awaitText("Review draft update");
                Files.createFile(new File(cache, "bfe-test-verify").toPath());
                onView(withText("Verify")).perform(click());
                waitFor(new File(cache, "bfe-test-verified"), 10000);
                Files.delete(new File(cache, "bfe-test-verify").toPath());
                awaitText("Base matches");
                Files.createFile(new File(cache, "bfe-test-conflict").toPath());
                awaitText("PC changed");
                onView(withText("Compare")).perform(click());
                awaitText("Compare changes");
                awaitText("conflicting-desktop-version");
                awaitText("phone-only copy");
                onView(withText("Close")).perform(click());
                onView(withText("phone-only copy")).check(matches(isDisplayed()));
                onView(withText("Done")).perform(click());
                awaitText("conflicting-desktop-version");
                awaitText("Open draft");
                pressBack();
                awaitText("Cargo.toml");
                scenario.onActivity(activity -> browserRef.get().close());
                pairing.closeMemory();
                pairing.loadSaved();
                pairing.verifyInfo(signal);
                openBrowser(scenario, pairing, browserRef);
                awaitText("Cargo.toml");
                onView(withText("Cargo.toml")).perform(click());
                awaitText("Open draft");
                onView(withText("Open draft")).perform(click());
                awaitText("phone-only copy");
                androidx.test.espresso.Espresso.closeSoftKeyboard();
                onView(withText("Done")).perform(click());
                awaitText("conflicting-desktop-version");
                pressBack();
                awaitText("Cargo.toml");
                Files.createFile(new File(cache, "bfe-test-rename").toPath());
                awaitText("renamed.toml");
                onView(withText("Drafts")).perform(click());
                awaitText("Drafts on this phone");
                onView(withText("Cargo.toml")).perform(click());
                awaitText("phone-only copy");
                awaitText("Couldn’t refresh");
                PairingVault drafts = pairing.vault().draftVault();
                Files.createFile(new File(cache, "bfe-test-rights-outage").toPath());
                awaitText("Offline · Reconnecting");
                assertTrue(drafts.exists());
                Files.createFile(new File(cache, "bfe-test-remove-rights").toPath());
                awaitClosedAndPurged(browserRef, drafts);
                assertTrue(pairing.isConnected());
                assertTrue(pairing.loadSaved().connected);
                pairing.verifyInfo(signal);
                assertEquals(0, pairing.source().roots(signal).getJSONArray("roots").length());

                Files.createFile(new File(cache, "bfe-test-regrant").toPath());
                waitFor(new File(cache, "bfe-test-regranted"), 30000);
                assertTrue(pairing.loadSaved().connected);
                pairing.verifyInfo(signal);
                JSONArray restored = pairing.source().roots(signal).getJSONArray("roots");
                assertEquals(1, restored.length());
                assertEquals(rootId, restored.getJSONObject(0).getString("rootId"));
                assertTrue(!restored.getJSONObject(0).getBoolean("writable"));
                openBrowser(scenario, pairing, browserRef);
                awaitText("renamed.toml");
                onView(withText("renamed.toml")).perform(click());
                awaitText("Drafts stay on this phone");
                assertTrue(drafts.exists());
                Files.createFile(new File(cache, "bfe-test-revoke").toPath());
                waitFor(new File(cache, "bfe-test-revoked"), 30000);
                awaitClosedAndPurged(browserRef, drafts);
            }
            assertTrue(!pairing.isConnected());
            assertTrue(!pairing.loadSaved().connected);
        } finally {
            try { pairing.forget(); }
            finally { deleteTestFiles(cache); }
        }
    }

    private static void openBrowser(ActivityScenario<MainActivity> scenario, LivePairing pairing,
            AtomicReference<LiveBrowser> browserRef) throws Exception {
        scenario.onActivity(activity -> {
            LiveBrowser browser = new LiveBrowser(activity, activity.findViewById(android.R.id.content),
                pairing.source(), () -> browserRef.set(null));
            browserRef.set(browser);
            browser.show();
        });
        assertNotNull(browserRef.get());
        awaitText("Live · Windows read-only");
    }

    private static void awaitClosedAndPurged(AtomicReference<LiveBrowser> browserRef, PairingVault drafts)
            throws InterruptedException {
        long until = android.os.SystemClock.elapsedRealtime() + 20000;
        while (android.os.SystemClock.elapsedRealtime() < until) {
            if (browserRef.get() == null && !drafts.exists()) {
                // The wrapped key can disappear before the encrypted slots are deleted.
                String[] remaining = drafts.directory().list();
                assertNotNull(remaining);
                if (remaining.length == 0) return;
            }
            Thread.sleep(100);
        }
        throw new AssertionError("Browser did not close or encrypted drafts remained");
    }

    private static void awaitText(String text) throws Exception {
        long deadline = android.os.SystemClock.elapsedRealtime() + 15000;
        while (true) {
            try {
                onView(withText(containsString(text))).check(matches(isDisplayed()));
                return;
            } catch (androidx.test.espresso.NoMatchingViewException missing) {
                if (android.os.SystemClock.elapsedRealtime() >= deadline) throw missing;
                Thread.sleep(150);
            }
        }
    }

    private static boolean hasEntry(JSONArray entries, String name, String type) throws Exception {
        for (int i = 0; i < entries.length(); i++) {
            JSONObject entry = entries.getJSONObject(i);
            if (name.equals(entry.getString("name")) && type.equals(entry.getString("type"))) return true;
        }
        return false;
    }

    private static String readWhenReady(File file, long timeoutMs) throws Exception {
        long deadline = System.currentTimeMillis() + timeoutMs;
        while (System.currentTimeMillis() < deadline) {
            if (file.isFile()) {
                String text = new String(Files.readAllBytes(file.toPath()), StandardCharsets.UTF_8).trim();
                if (!text.isEmpty()) return text;
            }
            Thread.sleep(100);
        }
        throw new AssertionError("fixture code file never appeared");
    }

    private static void waitFor(File file, long timeoutMs) throws Exception {
        long deadline = System.currentTimeMillis() + timeoutMs;
        while (System.currentTimeMillis() < deadline) {
            if (file.isFile()) return;
            Thread.sleep(100);
        }
        throw new AssertionError("fixture signal never appeared");
    }

    private static void deleteTestFiles(File cache) throws Exception {
        for (String name : TEST_FILES) Files.deleteIfExists(new File(cache, name).toPath());
    }
}
