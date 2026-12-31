package app.bfe.client;

import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;

/** Native update review only. No transport or authority to write to the PC. */
final class SaveReview {
    private static final SecureRandom RANDOM = new SecureRandom();
    private static SaveReview pending;
    private static long nextPrompt;
    private final byte[] nonce = new byte[16];
    private final byte[] bytes;
    private final String serverId, rootId, rootLabel, path, oldHash, newHash;
    private final int removed, added;
    private long expires;

    SaveReview(String serverId, String rootId, String rootLabel, String path, String baseHash,
            String original, String draft, boolean bom, String newline) throws Exception {
        this.serverId = serverId;
        this.rootId = rootId;
        this.rootLabel = rootLabel;
        this.path = path;
        oldHash = baseHash;
        if (draft.startsWith("\uFEFF") || original.startsWith("\uFEFF") || draft.indexOf(0) >= 0 ||
                !hash(DraftStore.encode(original, bom, newline)).equals(oldHash)) {
            throw new IllegalArgumentException("invalid update base");
        }
        bytes = DraftStore.encode(draft, bom, newline);
        newHash = hash(bytes);
        ChangedRange range = new ChangedRange(original, draft);
        removed = range.removed;
        added = range.added;
        RANDOM.nextBytes(nonce);
    }

    private static String hash(byte[] bytes) throws Exception {
        StringBuilder hex = new StringBuilder(64);
        for (byte b : MessageDigest.getInstance("SHA-256").digest(bytes)) {
            hex.append(Character.forDigit((b & 255) >>> 4, 16)).append(Character.forDigit(b & 15, 16));
        }
        return hex.toString();
    }

    String summary() {
        return "PC " + serverId + "\n" + rootLabel + " / " + path + "\n\nUTF-8 · " + bytes.length +
            " bytes\nSHA-256: " + oldHash.substring(0, 16) + " → " + newHash.substring(0, 16) +
            "\nReplacement range: −" + removed + " / +" + added +
            " lines\n\nVerify checks the PC version again. Windows saving is disabled.";
    }

    // Main looper only. No nonce or captured bytes leave native code.
    byte[] begin(long now) {
        if (pending != null && pending.expires <= now) pending.cancel();
        if (pending != null || expires != 0 || now < nextPrompt) return null;
        pending = this;
        nextPrompt = now + 6_000;
        expires = now + 60_000;
        return nonce.clone();
    }

    boolean consume(byte[] token, long now, String server, String root, String file, String hash) {
        boolean valid = pending == this && now < expires && MessageDigest.isEqual(nonce, token)
            && serverId.equals(server) && rootId.equals(root) && path.equals(file) && oldHash.equals(hash);
        cancel();
        return valid;
    }

    void cancel() {
        if (pending == this) pending = null;
        expires = -1;
        Arrays.fill(bytes, (byte) 0);
        Arrays.fill(nonce, (byte) 0);
    }
}
