package app.bfe.client;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import android.content.Context;
import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;
import java.io.File;
import java.io.IOException;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;

@RunWith(AndroidJUnit4.class)
public class DraftStoreTest {
    private static final String HASH = "ab".repeat(32);
    private static final String ROOT = "private-root";
    private static final String PATH = "src/private.txt";
    private static final String TEXT = "private draft\n🌲";
    private PairingVault vault;
    private File directory;

    @Before public void setup() throws Exception {
        Context context = InstrumentationRegistry.getInstrumentation().getTargetContext();
        vault = PairingVault.forInstrumentation(context);
        directory = new File(context.getNoBackupFilesDir(), "drafts-test");
        DraftStore.purge(vault);
    }

    @After public void cleanup() throws Exception {
        DraftStore.purge(vault);
    }

    private DraftStore open() throws Exception {
        return DraftStore.open(vault, "private-server", "private-device", 1, 2);
    }

    @Test public void encryptedRoundTripAndRemoval() throws Exception {
        try (DraftStore store = open()) {
            assertNull(store.get(ROOT, PATH));
            store.put(ROOT, PATH, HASH, true, "crlf", TEXT);
            store.put("other", PATH, HASH, false, "none", "");
        }
        for (File file : directory.listFiles()) {
            String stored = new String(Files.readAllBytes(file.toPath()), StandardCharsets.ISO_8859_1);
            assertFalse(file.getName().contains("private"));
            assertFalse(stored.contains("private"));
            assertFalse(stored.contains(HASH));
        }
        try (DraftStore store = open()) {
            DraftStore.Draft draft = store.get(ROOT, PATH);
            assertEquals(TEXT, draft.text);
            assertArrayEquals(new String[]{PATH}, store.paths(ROOT));
            assertEquals(0, store.paths("missing").length);
            assertEquals(HASH, draft.baseHash);
            assertEquals("crlf", draft.newline);
            assertTrue(draft.bom);
            store.remove(ROOT, PATH);
        }
        try (DraftStore store = open()) {
            assertNull(store.get(ROOT, PATH));
            assertEquals("", store.get("other", PATH).text);
        }
    }

    @Test public void encodedLimitIncludesBomCrlfAndMultibyteCharacters() throws Exception {
        assertArrayEquals("\uFEFF🌲\r\n".getBytes(StandardCharsets.UTF_8), DraftStore.encode("🌲\n", true, "crlf"));
        assertArrayEquals(new byte[]{10}, DraftStore.encode("\n", false, "none"));
        String exact = "a".repeat(1_048_571) + "\n";
        assertEquals(1_048_576, DraftStore.encode(exact, true, "crlf").length);
        assertThrows(IllegalArgumentException.class, () -> DraftStore.encode(exact + "x", true, "crlf"));
        assertThrows(IllegalArgumentException.class, () -> DraftStore.encode("🌲".repeat(262145), false, "lf"));
        assertThrows(CharacterCodingException.class, () -> DraftStore.encode("\uD800", false, "lf"));
        assertThrows(IllegalArgumentException.class, () -> DraftStore.encode("\r", false, "lf"));
        assertThrows(IllegalArgumentException.class, () -> DraftStore.encode(TEXT, false, "mixed"));
        String text = "a\n🌲é水";
        assertEquals(DraftStore.encode(text, false, "crlf").length, LiveEditor.bytes(text, 0, text.length(), true));
        assertEquals(-1, LiveEditor.bytes(text, 2, 3, true));
        assertEquals(-1, LiveEditor.bytes(text, 3, 4, true));
    }

    @Test public void refusesFullStoreWithoutEvictionAndStillAllowsReplacement() throws Exception {
        try (DraftStore store = open()) {
            String full = "a".repeat(1_048_576);
            for (int i = 0; i < 20; i++) store.put(ROOT, PATH + i, HASH, false, "lf", full);
            assertTrue(store.full());
            assertThrows(IOException.class, () -> store.put(ROOT, PATH, HASH, false, "lf", TEXT));
            for (int i = 0; i < 20; i++) assertEquals(1_048_576, store.get(ROOT, PATH + i).text.length());
            store.put(ROOT, PATH + 1, HASH, false, "lf", "updated");
            assertEquals("updated", store.get(ROOT, PATH + 1).text);
            store.remove(ROOT, PATH + 1);
            assertFalse(store.full());
            store.put(ROOT, PATH, HASH, false, "lf", TEXT);
        }
    }

    @Test public void failedReplacementPreservesLastCommit() throws Exception {
        try (DraftStore store = open()) {
            store.put(ROOT, PATH, HASH, false, "lf", TEXT);
            Path blocked = Files.createDirectory(directory.toPath().resolve("write.tmp"));
            try {
                assertThrows(IOException.class, () -> store.put(ROOT, PATH, HASH, false, "lf", "replacement"));
            } finally {
                Files.delete(blocked);
            }
        }
        try (DraftStore store = open()) {
            assertEquals(TEXT, store.get(ROOT, PATH).text);
        }
    }

    @Test public void failedFinalFlushRetriesOnlyAfterAuthorizedReopen() throws Exception {
        try (DraftStore store = open()) {
            store.put(ROOT, PATH, HASH, false, "lf", TEXT);
            Path blocked = Files.createDirectory(directory.toPath().resolve("write.tmp"));
            Path fallback = directory.toPath().resolve("flush.tmp");
            try {
                store.put(ROOT, PATH, HASH, false, "lf", "durable", true);
                Files.createDirectory(fallback);
                assertThrows(IOException.class, () -> store.put(ROOT, PATH, HASH, false, "lf", "latest", true));
                assertEquals("durable", store.get(ROOT, PATH).text);
            } finally { Files.delete(blocked); Files.deleteIfExists(fallback); }
        }
        try (DraftStore recovered = open()) {
            assertEquals("latest", recovered.get(ROOT, PATH).text);
            Path blocked = Files.createDirectory(directory.toPath().resolve("write.tmp"));
            Path fallback = Files.createDirectory(directory.toPath().resolve("flush.tmp"));
            try {
                assertThrows(IOException.class, () -> recovered.put(ROOT, PATH, HASH, false, "lf", "revoked", true));
            } finally { Files.delete(blocked); Files.delete(fallback); }
        }
        try (DraftStore changed = DraftStore.open(vault, "private-server", "private-device", 1, 3)) {
            assertNull(changed.get(ROOT, PATH));
        }
    }

    @Test public void damagedWrappedKeyCannotResetStorage() throws Exception {
        try (DraftStore store = open()) {
            store.put(ROOT, PATH, HASH, false, "lf", TEXT);
        }
        Path file = directory.toPath().resolve("key.dat");
        byte[] data = Files.readAllBytes(file);
        data[data.length - 1] ^= 1;
        Files.write(file, data);
        assertThrows(GeneralSecurityException.class, this::open);
        assertArrayEquals(data, Files.readAllBytes(file));
        Files.delete(file);
        assertThrows(IOException.class, this::open);
    }

    @Test public void tamperingCannotBeReadOrSilentlyOverwritten() throws Exception {
        try (DraftStore store = open()) {
            store.put(ROOT, PATH, HASH, false, "lf", TEXT);
            Path file = directory.toPath().resolve("0");
            byte[] data = Files.readAllBytes(file);
            data[data.length - 1] ^= 1;
            Files.write(file, data);
            assertThrows(GeneralSecurityException.class, () -> store.get(ROOT, PATH));
            assertThrows(GeneralSecurityException.class, () -> store.put(ROOT, PATH, HASH, false, "lf", ""));
            assertThrows(GeneralSecurityException.class, this::open);
            assertArrayEquals(data, Files.readAllBytes(file));
        }
    }

    @Test public void scopeChangesPurgeAndInvalidateOldWriters() throws Exception {
        String server = "private-server", device = "private-device";
        for (int i = 0; i < 4; i++) {
            try (DraftStore old = open()) {
                old.put(ROOT, PATH, HASH, false, "lf", TEXT);
                try (DraftStore current = DraftStore.open(vault, i == 0 ? "other" : server,
                        i == 1 ? "other" : device, i == 2 ? 2 : 1, i == 3 ? 3 : 2)) {
                    assertNull(current.get(ROOT, PATH));
                    assertThrows(IllegalStateException.class, () -> old.put(ROOT, PATH, HASH, false, "lf", TEXT));
                }
            }
        }
    }

    @Test public void purgeAndCloseBlockDelayedWrites() throws Exception {
        DraftStore closed = open();
        closed.close();
        assertThrows(IllegalStateException.class, () -> closed.put(ROOT, PATH, HASH, false, "lf", TEXT));
        try (DraftStore old = open()) {
            old.put(ROOT, PATH, HASH, false, "lf", TEXT);
            DraftStore.purge(vault);
            try (DraftStore current = open()) {
                assertThrows(IllegalStateException.class, () -> old.put(ROOT, PATH, HASH, false, "lf", TEXT));
                assertNull(current.get(ROOT, PATH));
            }
        }
    }
}
