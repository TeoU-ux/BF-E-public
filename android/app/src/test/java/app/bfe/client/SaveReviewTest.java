package app.bfe.client;

import static org.junit.Assert.*;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HexFormat;
import org.junit.Test;

public class SaveReviewTest {
    @Test public void exactBytesOnePromptCooldownAndExpiry() throws Exception {
        String old = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
            .digest("\uFEFFabc\r\n".getBytes(StandardCharsets.UTF_8)));
        assertThrows(IllegalArgumentException.class, () ->
            new SaveReview("pc", "root", "Projects", "x", old, "abc\n", "", false, "crlf"));
        SaveReview first = new SaveReview("pc", "root", "Projects", "x", old, "abc\n", "Δ\n", true, "crlf");
        assertTrue(first.summary().contains("7 bytes"));
        assertTrue(first.summary().contains("−1 / +1"));
        byte[] nonce = first.begin(1000);
        assertEquals(16, nonce.length);
        SaveReview second = new SaveReview("pc", "root", "Projects", "x", old, "abc\n", "Δ\n", true, "crlf");
        assertNull(second.begin(2000));
        assertTrue(first.consume(nonce, 3000, "pc", "root", "x", old));
        assertFalse(first.consume(nonce, 3001, "pc", "root", "x", old));
        assertNull(second.begin(6999));
        assertFalse(second.consume(second.begin(7000), 67000, "pc", "root", "x", old));
        SaveReview third = new SaveReview("pc", "root", "Projects", "x", old, "abc\n", "Δ\n", true, "crlf");
        assertFalse(third.consume(third.begin(68000), 68001, "pc", "other", "x", old));
    }
}
