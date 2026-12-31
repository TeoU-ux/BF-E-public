package app.bfe.client;

/** One contiguous range, including unchanged lines between separate edits. */
final class ChangedRange {
    final int line, removed, added;
    final String pc, phone;

    ChangedRange(String original, String draft) {
        String[] before = lines(original), after = lines(draft);
        int first = 0, end = before.length, last = after.length;
        while (first < end && first < last && before[first].equals(after[first])) first++;
        while (end > first && last > first && before[end - 1].equals(after[last - 1])) { end--; last--; }
        line = first + 1;
        removed = end - first;
        added = last - first;
        pc = excerpt(before, first, end);
        phone = excerpt(after, first, last);
    }

    private static String[] lines(String text) {
        if (text.isEmpty()) return new String[0];
        String[] parts = text.split("(?<=\n)", 20_001);
        if (parts.length > 20_000) throw new IllegalArgumentException("too many lines");
        return parts[parts.length - 1].isEmpty() ? java.util.Arrays.copyOf(parts, parts.length - 1) : parts;
    }

    private static String excerpt(String[] lines, int start, int end) {
        StringBuilder text = new StringBuilder();
        for (int i = start; i < end; i++) {
            int space = 4096 - text.length();
            if (lines[i].length() > space) {
                if (space > 0 && Character.isHighSurrogate(lines[i].charAt(space - 1))) space--;
                return text.append(lines[i], 0, space).append("\n… (preview truncated)").toString();
            }
            text.append(lines[i]);
        }
        return text.toString();
    }
}
