package app.bfe.client;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.os.Build;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.security.keystore.UserNotAuthenticatedException;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.Key;
import java.security.KeyStore;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * Single saved pairing record, encrypted with a non-exportable Android
 * Keystore AES-GCM key. Only explicit instrumentation uses a separate test
 * slot without device authentication. The normal UI in both builds requires
 * recent biometric/device-credential authentication. Tampering, a rotated
 * key, or a permanently invalidated key fails closed instead of returning
 * empty or plaintext data.
 */
final class PairingVault {
    /** A timed key requires fresh cipher initialization after system authentication. */
    static final class AuthenticationRequired extends Exception {
        AuthenticationRequired() {
            super("vault locked");
        }
    }

    private static final String ALIAS_PROD = "bfe-pairing-v1";
    private static final String ALIAS_TEST = "bfe-pairing-test-v1";
    private static final byte[] MAGIC = "BFE1".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] AAD = "bfe-pairing-v1".getBytes(StandardCharsets.UTF_8);
    private static final int MAX_PLAIN = 16_384;
    private static final int MAX_STORED = MAX_PLAIN + 4096;

    private final File file;
    private final File temp;
    private final String alias;
    private final boolean requireAuth;

    PairingVault(Context context) {
        this(context, false);
    }

    private PairingVault(Context context, boolean debuggable) {
        alias = debuggable ? ALIAS_TEST : ALIAS_PROD;
        requireAuth = !debuggable;
        file = new File(context.getNoBackupFilesDir(), debuggable ? "pairing-test.dat" : "pairing.dat");
        temp = new File(context.getNoBackupFilesDir(), debuggable ? "pairing-test.tmp" : "pairing.tmp");
    }

    // Same authentication policy, independent key so purging drafts preserves pairing.
    private PairingVault(PairingVault pairing) {
        requireAuth = pairing.requireAuth;
        alias = requireAuth ? "bfe-drafts-v1" : "bfe-drafts-test-v1";
        File directory = new File(pairing.directory(), requireAuth ? "drafts" : "drafts-test");
        file = new File(directory, "key.dat");
        temp = new File(directory, "key.tmp");
    }

    PairingVault draftVault() { return new PairingVault(this); }
    File directory() { return file.getParentFile(); }

    static PairingVault forInstrumentation(Context context) {
        if ((context.getApplicationInfo().flags & ApplicationInfo.FLAG_DEBUGGABLE) == 0) {
            throw new IllegalStateException("instrumentation vault requires a debuggable build");
        }
        return new PairingVault(context, true);
    }

    boolean exists() {
        return file.isFile();
    }

    /** Returns the decrypted record, or null when nothing was ever saved. */
    byte[] load() throws Exception {
        if (!file.isFile()) return null;
        Stored stored = readStored();
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        try {
            cipher.init(Cipher.DECRYPT_MODE, getKey(), new GCMParameterSpec(128, stored.iv));
        } catch (UserNotAuthenticatedException locked) {
            throw new AuthenticationRequired();
        }
        return finishDecrypt(cipher, stored.ciphertext);
    }

    void save(byte[] plain) throws Exception {
        if (plain == null || plain.length > MAX_PLAIN) throw new IllegalArgumentException("record too large");
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        try {
            cipher.init(Cipher.ENCRYPT_MODE, getKey());
        } catch (UserNotAuthenticatedException locked) {
            throw new AuthenticationRequired();
        }
        persist(cipher, plain);
    }

    void clear() throws Exception {
        try {
            KeyStore store = KeyStore.getInstance("AndroidKeyStore");
            store.load(null);
            if (store.containsAlias(alias)) store.deleteEntry(alias);
        } finally {
            java.nio.file.Files.deleteIfExists(file.toPath());
            java.nio.file.Files.deleteIfExists(temp.toPath());
        }
    }

    private byte[] finishDecrypt(Cipher cipher, byte[] ciphertext) throws Exception {
        cipher.updateAAD(AAD);
        byte[] plain = cipher.doFinal(ciphertext);
        if (plain.length > MAX_PLAIN) throw new IOException("vault record too large");
        return plain;
    }

    private void persist(Cipher cipher, byte[] plain) throws Exception {
        cipher.updateAAD(AAD);
        byte[] ciphertext = cipher.doFinal(plain);
        byte[] iv = cipher.getIV();
        if (iv == null || iv.length != 12) throw new IOException("missing IV");
        ByteBuffer buffer = ByteBuffer.allocate(MAGIC.length + 4 + iv.length + ciphertext.length);
        buffer.put(MAGIC);
        buffer.putInt(iv.length);
        buffer.put(iv);
        buffer.put(ciphertext);
        try (FileOutputStream out = new FileOutputStream(temp, false)) {
            out.write(buffer.array());
            out.flush();
            out.getFD().sync();
        }
        java.nio.file.Files.move(temp.toPath(), file.toPath(),
            java.nio.file.StandardCopyOption.ATOMIC_MOVE, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        byte[] check = load();
        try {
            if (!java.security.MessageDigest.isEqual(plain, check)) throw new IOException("vault verification failed");
        } finally {
            if (check != null) java.util.Arrays.fill(check, (byte) 0);
        }
    }

    private Stored readStored() throws Exception {
        if (file.length() > MAX_STORED) throw new IOException("vault corrupt");
        byte[] data = java.nio.file.Files.readAllBytes(file.toPath());
        if (data.length < MAGIC.length + 4 + 12 + 16 || data.length > MAX_STORED) throw new IOException("vault corrupt");
        for (int i = 0; i < MAGIC.length; i++) if (data[i] != MAGIC[i]) throw new IOException("vault corrupt");
        ByteBuffer buffer = ByteBuffer.wrap(data);
        buffer.position(MAGIC.length);
        int ivLength = buffer.getInt();
        if (ivLength != 12) throw new IOException("vault corrupt");
        byte[] iv = new byte[ivLength];
        buffer.get(iv);
        byte[] ciphertext = new byte[buffer.remaining()];
        buffer.get(ciphertext);
        return new Stored(iv, ciphertext);
    }

    private SecretKey getKey() throws Exception {
        KeyStore store = KeyStore.getInstance("AndroidKeyStore");
        store.load(null);
        KeyStore.Entry entry = store.getEntry(alias, null);
        if (entry instanceof KeyStore.SecretKeyEntry) return ((KeyStore.SecretKeyEntry) entry).getSecretKey();
        if (entry != null || file.exists()) throw new IOException("vault key unavailable");
        KeyGenerator generator = KeyGenerator.getInstance("AES", "AndroidKeyStore");
        KeyGenParameterSpec.Builder builder = new KeyGenParameterSpec.Builder(alias,
            KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setUserAuthenticationRequired(requireAuth);
        if (requireAuth) {
            if (Build.VERSION.SDK_INT >= 28) builder.setUnlockedDeviceRequired(true);
            if (Build.VERSION.SDK_INT >= 30) {
                builder.setUserAuthenticationParameters(300,
                    KeyProperties.AUTH_BIOMETRIC_STRONG | KeyProperties.AUTH_DEVICE_CREDENTIAL);
            } else {
                builder.setUserAuthenticationValidityDurationSeconds(300);
            }
        }
        generator.init(builder.build());
        Key key = generator.generateKey();
        if (!(key instanceof SecretKey)) throw new IOException("vault key invalid");
        return (SecretKey) key;
    }

    private static final class Stored {
        final byte[] iv;
        final byte[] ciphertext;

        Stored(byte[] iv, byte[] ciphertext) {
            this.iv = iv;
            this.ciphertext = ciphertext;
        }
    }
}
