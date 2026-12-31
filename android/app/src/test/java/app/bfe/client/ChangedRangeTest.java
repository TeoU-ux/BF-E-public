package app.bfe.client;

import static org.junit.Assert.*;
import org.junit.Test;

public class ChangedRangeTest {
    @Test public void trimsOnlyCommonEdges() {
        ChangedRange range = new ChangedRange("a\npc\nsame\nx\nend", "a\nphone\nsame\ny\nend");
        assertEquals(2, range.line);
        assertEquals(3, range.removed);
        assertEquals("pc\nsame\nx\n", range.pc);
        assertEquals("phone\nsame\ny\n", range.phone);
    }

    @Test public void insertionDeletionAndFinalNewline() {
        assertEquals(0, new ChangedRange("", "x").removed);
        assertEquals(0, new ChangedRange("x", "").added);
        assertEquals(0, new ChangedRange("x\n", "x\n").added);
        assertEquals("x\n", new ChangedRange("x\n", "x").pc);
    }

    @Test public void boundsPreviewWithoutSplittingEmoji() {
        String prefix = "x".repeat(4095);
        assertEquals(prefix + "\n… (preview truncated)", new ChangedRange(prefix + "😀", "").pc);
        assertThrows(IllegalArgumentException.class, () -> new ChangedRange("\n".repeat(20001), ""));
    }
}
