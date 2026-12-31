package app.bfe.client;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertNotNull;

import androidx.test.platform.app.InstrumentationRegistry;
import org.junit.Test;

/** Run in two instrumentation processes, with only the test vault shared. */
public class DraftRestartTest {
    @Test public void persistedDraft() throws Exception {
        var instrumentation = InstrumentationRegistry.getInstrumentation();
        PairingVault vault = PairingVault.forInstrumentation(instrumentation.getTargetContext());
        String phase = InstrumentationRegistry.getArguments().getString("bfeDraftPhase");
        org.junit.Assume.assumeNotNull(phase);
        if (phase.equals("write")) {
            DraftStore.purge(vault);
            // End this process without a close callback. Only committed ciphertext can survive.
            DraftStore store = DraftStore.open(vault, "pc", "device", 1, 1);
            store.put("root", "test.rs", "ab".repeat(32), true, "crlf", "draft\n" + android.os.Process.myPid());
            return;
        }
        try (DraftStore store = DraftStore.open(vault, "pc", "device", 1, 1)) {
            assertEquals("read", phase);
            DraftStore.Draft draft = store.get("root", "test.rs");
            assertNotNull(draft);
            assertEquals("draft", draft.text.split("\n")[0]);
            assertNotEquals(android.os.Process.myPid(), Integer.parseInt(draft.text.split("\n")[1]));
            assertEquals("crlf", draft.newline);
            assertEquals(true, draft.bom);
        } finally {
            if (phase.equals("read")) DraftStore.purge(vault);
        }
    }
}
