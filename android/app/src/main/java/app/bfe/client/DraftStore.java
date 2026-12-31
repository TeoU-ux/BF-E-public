package app.bfe.client;

import android.util.Pair;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** One native editor session per vault. Only opening a session needs recent device authentication. */
final class DraftStore implements AutoCloseable {
    // At most 20 slots of at most 1 MiB of encoded content each, including BOM and CRLF.
    private static final int SLOTS = 20;
    private static final int LIMIT = 1_048_576;
    private static final int KEY_BYTES = 32;
    private static final int IV_BYTES = 12;
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final Map<File, DraftStore> ACTIVE = new HashMap<>();
    // Keep only ciphertext across a failed background flush. A process kill still loses this retry.
    private record Retry(int slot, byte[] ciphertext) {}
    private static final Map<File, Retry> RETRIES = new HashMap<>();

    static final class Draft {
        final String baseHash, newline, text;
        final boolean bom;

        private Draft(String baseHash, boolean bom, String newline, String text) {
            this.baseHash = baseHash;
            this.bom = bom;
            this.newline = newline;
            this.text = text;
        }
    }

    private final File directory;
    private final byte[] key = new byte[KEY_BYTES];
    private final Map<Pair<String, String>, Integer> slots = new HashMap<>();

    private DraftStore(File directory) { this.directory = directory; }

    static synchronized DraftStore open(PairingVault vault, String serverId, String deviceId,
            int securityEpoch, long rightsEpoch) throws Exception {
        if (serverId.isEmpty() || deviceId.isEmpty() || securityEpoch < 1 || rightsEpoch < 1) {
            throw new IllegalArgumentException("invalid draft scope");
        }
        PairingVault wrapper = vault.draftVault();
        File directory = wrapper.directory();
        DraftStore previous = ACTIVE.get(directory);
        if (previous != null) previous.close();
        DraftStore store = new DraftStore(directory);
        byte[] record = wrapper.load();
        try {
            ByteArrayOutputStream scope = new ByteArrayOutputStream();
            DataOutputStream out = new DataOutputStream(scope);
            out.writeUTF(serverId);
            out.writeUTF(deviceId);
            out.writeInt(securityEpoch);
            out.writeLong(rightsEpoch);
            if (record != null) {
                if (record.length <= KEY_BYTES) throw new IOException("invalid draft key");
                if (!Arrays.equals(scope.toByteArray(), Arrays.copyOf(record, record.length - KEY_BYTES))) {
                    Arrays.fill(record, (byte) 0);
                    purge(vault);
                    record = null;
                }
            }
            Files.createDirectories(directory.toPath());
            if (record == null) {
                if (RETRIES.containsKey(directory)) throw new IOException("missing draft key");
                for (int i = 0; i < SLOTS; i++) {
                    if (store.file(i).exists()) throw new IOException("missing draft key");
                }
                RANDOM.nextBytes(store.key);
                record = ByteBuffer.allocate(scope.size() + KEY_BYTES).put(scope.toByteArray()).put(store.key).array();
                wrapper.save(record);
            } else {
                System.arraycopy(record, record.length - KEY_BYTES, store.key, 0, KEY_BYTES);
                for (int i = 0; i < SLOTS; i++) {
                    if (store.file(i).exists()) store.read(i, null);
                }
                Retry pending = RETRIES.get(directory);
                if (pending != null) {
                    store.decode(pending.slot, pending.ciphertext, null);
                    store.commit(pending.slot, pending.ciphertext);
                    RETRIES.remove(directory);
                }
            }
            ACTIVE.put(directory, store);
            return store;
        } finally {
            if (record != null) Arrays.fill(record, (byte) 0);
            if (ACTIVE.get(directory) != store) store.close();
        }
    }

    static synchronized void purge(PairingVault vault) throws Exception {
        PairingVault wrapper = vault.draftVault();
        File directory = wrapper.directory();
        DraftStore current = ACTIVE.get(directory);
        if (current != null) current.close();
        RETRIES.remove(directory);
        try {
            wrapper.clear();
        } finally {
            for (int i = 0; i < SLOTS; i++) Files.deleteIfExists(new File(directory, Integer.toString(i)).toPath());
            Files.deleteIfExists(new File(directory, "write.tmp").toPath());
            Files.deleteIfExists(new File(directory, "flush.tmp").toPath());
        }
    }

    @Override public void close() {
        synchronized (DraftStore.class) {
            ACTIVE.remove(directory, this);
            Arrays.fill(key, (byte) 0);
            slots.clear();
        }
    }

    static byte[] encode(String text, boolean bom, String newline) throws Exception {
        if (text.length() > LIMIT || text.indexOf('\r') >= 0 ||
                !("lf".equals(newline) || "crlf".equals(newline) || "none".equals(newline))) {
            throw new IllegalArgumentException("invalid draft text");
        }
        if ("crlf".equals(newline)) text = text.replace("\n", "\r\n");
        ByteBuffer bytes = StandardCharsets.UTF_8.newEncoder().encode(CharBuffer.wrap(bom ? "\uFEFF" + text : text));
        if (bytes.remaining() > LIMIT) throw new IllegalArgumentException("draft too large");
        byte[] result = new byte[bytes.remaining()];
        bytes.get(result);
        return result;
    }

    private File file(int slot) { return new File(directory, Integer.toString(slot)); }

    private Integer lookup(Pair<String, String> id) {
        if (ACTIVE.get(directory) != this) throw new IllegalStateException("draft session ended");
        if (id.first.isEmpty() || id.first.length() > 256 || id.second.isEmpty() || id.second.length() > 4096) {
            throw new IllegalArgumentException("invalid draft identity");
        }
        return slots.get(id);
    }

    Draft get(String rootId, String path) throws Exception {
        synchronized (DraftStore.class) {
            Pair<String, String> id = Pair.create(rootId, path);
            Integer slot = lookup(id);
            return slot == null ? null : read(slot, id);
        }
    }

    String[] paths(String rootId) {
        synchronized (DraftStore.class) {
            if (ACTIVE.get(directory) != this) throw new IllegalStateException("draft session ended");
            return slots.keySet().stream().filter(id -> id.first.equals(rootId))
                .map(id -> id.second).sorted().toArray(String[]::new);
        }
    }

    boolean full() {
        synchronized (DraftStore.class) { return slots.size() == SLOTS; }
    }

    void remove(String rootId, String path) throws Exception {
        synchronized (DraftStore.class) {
            Pair<String, String> id = Pair.create(rootId, path);
            Integer slot = lookup(id);
            if (slot == null) {
                RETRIES.remove(directory);
                return;
            }
            read(slot, id);
            Files.delete(file(slot).toPath());
            slots.remove(id);
            RETRIES.remove(directory);
        }
    }

    void put(String rootId, String path, String baseHash, boolean bom, String newline, String text) throws Exception {
        put(rootId, path, baseHash, bom, newline, text, false);
    }

    void put(String rootId, String path, String baseHash, boolean bom, String newline, String text,
            boolean retainOnFailure) throws Exception {
        synchronized (DraftStore.class) {
            Pair<String, String> id = Pair.create(rootId, path);
            Integer slot = lookup(id);
            if (slot == null) {
                slot = 0;
                while (slot < SLOTS && slots.containsValue(slot)) slot++;
                if (slot == SLOTS) throw new IOException("draft storage full");
                if (file(slot).exists()) throw new IOException("unexpected draft");
            } else {
                read(slot, id);
            }
            if (!baseHash.matches("[0-9a-fA-F]{64}")) throw new IllegalArgumentException("invalid base hash");
            byte[] content = encode(text, bom, newline);
            ByteArrayOutputStream metadata = new ByteArrayOutputStream();
            DataOutputStream out = new DataOutputStream(metadata);
            out.writeUTF(rootId);
            out.writeUTF(path);
            out.writeUTF(baseHash);
            out.writeBoolean(bom);
            out.writeUTF(newline);
            byte[] iv = new byte[IV_BYTES];
            RANDOM.nextBytes(iv);
            Cipher cipher = cipher(Cipher.ENCRYPT_MODE, slot, iv);
            byte[] sealed = cipher.doFinal(ByteBuffer.allocate(metadata.size() + content.length)
                .put(metadata.toByteArray()).put(content).array());
            byte[] data = ByteBuffer.allocate(iv.length + sealed.length).put(iv).put(sealed).array();
            try {
                commit(slot, data);
            } catch (IOException failure) {
                if (!retainOnFailure) throw failure;
                try { commit(slot, data, "flush.tmp"); }
                catch (IOException retryFailed) {
                    RETRIES.put(directory, new Retry(slot, data));
                    throw retryFailed;
                }
            }
            RETRIES.remove(directory);
            slots.put(id, slot);
        }
    }

    private void commit(int slot, byte[] data) throws IOException {
        commit(slot, data, "write.tmp");
    }

    private void commit(int slot, byte[] data, String staging) throws IOException {
        File temp = new File(directory, staging);
        try (FileOutputStream stream = new FileOutputStream(temp)) {
            stream.write(data);
            stream.getFD().sync();
        }
        Files.move(temp.toPath(), file(slot).toPath(), StandardCopyOption.ATOMIC_MOVE,
            StandardCopyOption.REPLACE_EXISTING);
    }

    private Cipher cipher(int mode, int slot, byte[] iv) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(mode, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, iv));
        cipher.updateAAD(new byte[]{(byte) slot});
        return cipher;
    }

    private Draft read(int slot, Pair<String, String> expected) throws Exception {
        File file = file(slot);
        if (file.length() < IV_BYTES + 16 || file.length() > LIMIT + 16_384) throw new IOException("invalid draft");
        return decode(slot, Files.readAllBytes(file.toPath()), expected);
    }

    private Draft decode(int slot, byte[] data, Pair<String, String> expected) throws Exception {
        Cipher cipher = cipher(Cipher.DECRYPT_MODE, slot, Arrays.copyOf(data, IV_BYTES));
        byte[] plain = cipher.doFinal(data, IV_BYTES, data.length - IV_BYTES);
        try {
            DataInputStream in = new DataInputStream(new ByteArrayInputStream(plain));
            Pair<String, String> id = Pair.create(in.readUTF(), in.readUTF());
            if (expected == null) {
                if (!Integer.valueOf(slot).equals(slots.get(id)) &&
                        (slots.containsValue(slot) || slots.containsKey(id))) throw new IOException("duplicate draft");
                slots.put(id, slot);
                return null;
            }
            if (!expected.equals(id)) throw new IOException("draft identity changed");
            String hash = in.readUTF();
            boolean bom = in.readBoolean();
            String newline = in.readUTF();
            int start = plain.length - in.available() + (bom ? 3 : 0);
            String text = StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(plain, start, plain.length - start)).toString();
            return new Draft(hash, bom, newline, text.replace("\r\n", "\n"));
        } finally {
            Arrays.fill(plain, (byte) 0);
        }
    }
}
