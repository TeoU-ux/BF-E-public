package app.bfe.client;

import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Paint;
import android.os.Bundle;
import android.text.Editable;
import android.text.InputFilter;
import android.text.Layout;
import android.text.Spanned;
import android.text.style.BackgroundColorSpan;
import android.text.style.ForegroundColorSpan;
import android.util.AttributeSet;
import android.view.accessibility.AccessibilityNodeInfo;
import java.util.Arrays;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Shared native editor. Color only the visible page and number logical lines. */
public final class CodeField extends PrivateInput {
    private static final Pattern TOKENS = Pattern.compile(
        "(//[^\\n]*+|#[^\\n]*+|--[^\\n]*+)|(\"(?:[^\"\\\\\\n]++|\\\\.)*+\"?|'[^'\\n]*+'?)"
        + "|(\\b(?:fn|let|mut|pub|mod|impl|use|crate|struct|enum|trait|match|self|as|in|if|else|for|loop|while|return|break|continue|const|static|ref|type|where|async|await|unsafe|move|dyn|true|false|class|function|var|def|from|import|export|new|void|int|bool|str|String|Option|Result|Some|None|Ok|Err|null|select|insert|update|delete|create|table)\\b)"
        + "|(\\b\\d[\\d._]*+\\b)|(^[ \\t]*+\\[[^\\]\\n]++\\]|(?<![\\w.-])[\\w.-]++[ \\t]*+(?==))",
        Pattern.MULTILINE | Pattern.CASE_INSENSITIVE);
    private static final int[] COLORS = {0xff536c7c, 0xff08734b, 0xff7936a2, 0xffa8490a, 0xff145fbb};
    private final Paint gutter = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final BackgroundColorSpan match = new BackgroundColorSpan(0xffffdf80);
    private int[] lines = new int[128];
    private int lineCount = 1;
    private String previousQuery = "";
    private boolean colors;
    private boolean replaying;
    private int paintedFrom = -1;
    private int paintedTo = -1;
    private final Runnable paintPage = this::highlight;

    public CodeField(Context context, AttributeSet attrs) {
        super(context, attrs);
        gutter.setTextAlign(Paint.Align.RIGHT);
        gutter.setColor(0xff59728c);
        gutter.setTextSize(getTextSize() * .85f);
        gutter.setTypeface(getTypeface());
        setPadding((int) gutter.measureText("0000000  "), getPaddingTop(), dp(10), getPaddingBottom());
        setHorizontallyScrolling(false);
    }

    private int dp(int value) { return Math.round(value * getResources().getDisplayMetrics().density); }

    static String language(String name) {
        String lower = name.toLowerCase(Locale.ROOT);
        if (lower.equals("cargo.lock")) return "TOML";
        return switch (lower.substring(lower.lastIndexOf('.') + 1)) {
            case "rs" -> "Rust";
            case "toml", "json", "jsonc", "yaml", "yml", "html", "xml", "css", "sql", "ini", "csv", "php" ->
                lower.substring(lower.lastIndexOf('.') + 1).toUpperCase(Locale.ROOT);
            case "js", "mjs", "cjs", "jsx" -> "JavaScript";
            case "ts", "tsx" -> "TypeScript";
            case "py" -> "Python";
            case "md", "markdown" -> "Markdown";
            case "java" -> "Java";
            case "kt", "kts" -> "Kotlin";
            case "cs" -> "C#";
            case "c", "h", "cc", "cpp", "hpp" -> "C / C++";
            case "sh", "ps1", "bat", "cmd" -> "Shell";
            case "go" -> "Go";
            case "txt", "log", "tsv", "license", "readme" -> "Text";
            default -> "Code";
        };
    }

    void load(String language, String value) {
        colors = !language.equals("Text");
        setText(value);
        setSelection(0);
    }

    @Override protected void onTextChanged(CharSequence value, int start, int before, int count) {
        super.onTextChanged(value, start, before, count);
        if (lines == null) return; // TextView can call this during construction.
        if (value instanceof Editable editable) editable.removeSpan(match);
        int first = after(start);
        int end = after(start + before);
        int added = 0;
        for (int i = start; i < start + count; i++) if (value.charAt(i) == '\n') added++;
        int updated = lineCount + added - (end - first);
        if (updated > lines.length) lines = Arrays.copyOf(lines, Math.max(lines.length * 2, updated));
        System.arraycopy(lines, end, lines, first + added, lineCount - end);
        lineCount = updated;
        if (before != count) {
            for (int i = first + added; i < lineCount; i++) lines[i] += count - before;
        }
        for (int i = start; i < start + count; i++) if (value.charAt(i) == '\n') lines[first++] = i + 1;
        paintedFrom = -1;
    }

    private int after(int offset) {
        int index = Arrays.binarySearch(lines, 0, lineCount, offset);
        return index < 0 ? ~index : index + 1;
    }

    InputFilter limits(Runnable refused) {
        return (source, start, end, dest, left, right) -> {
            if (replaying) return null;
            // TextView.setText supplies a fresh empty destination, independent of the old line index.
            boolean fresh = dest.length() == 0;
            int first = after(left);
            int last = after(right);
            int count = fresh ? 1 : lineCount - (last - first);
            int column = left - lines[first - 1];
            boolean valid = dest.length() - (right - left) + end - start <= 1_048_576;
            for (int i = start; valid && i < end; i++) {
                char ch = source.charAt(i);
                if (ch == '\n') {
                    column = 0;
                    valid = ++count <= 20_000;
                } else valid = ch != '\r' && ch != 0 && ++column <= 16_384;
            }
            int next = fresh || last == lineCount ? dest.length() : lines[last] - 1;
            if (valid && column + next - right <= 16_384) return null;
            refused.run();
            return dest.subSequence(left, right);
        };
    }

    @Override public boolean onTextContextMenuItem(int id) {
        if (id != android.R.id.undo && id != android.R.id.redo) return super.onTextContextMenuItem(id);
        if (getKeyListener() == null) return false;
        // Android replays an already validated replacement as a delete followed by an insert.
        replaying = true;
        try {
            return super.onTextContextMenuItem(id);
        } finally {
            replaying = false;
        }
    }

    void anchorCaret() {
        Layout layout = getLayout();
        if (layout == null) return;
        int top = layout.getLineForVertical(getScrollY());
        int cursor = layout.getLineForOffset(Math.max(0, getSelectionEnd()));
        if (cursor < top || layout.getLineBottom(cursor) > getScrollY() + getHeight()) setSelection(layout.getLineStart(top));
    }

    @Override public void onInitializeAccessibilityNodeInfo(AccessibilityNodeInfo info) {
        super.onInitializeAccessibilityNodeInfo(info);
        if (getKeyListener() == null) {
            info.setEditable(false);
            info.removeAction(AccessibilityNodeInfo.AccessibilityAction.ACTION_SET_TEXT);
        }
    }

    @Override public boolean performAccessibilityAction(int action, Bundle args) {
        if (action == AccessibilityNodeInfo.ACTION_SET_TEXT) {
            if (getKeyListener() == null || args == null) return false;
            CharSequence replacement = args.getCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE);
            if (replacement == null) return false;
            // Validate before setText clears the old buffer and its undo history.
            for (InputFilter filter : getFilters()) {
                if (filter.filter(replacement, 0, replacement.length(), getText(), 0, length()) != null) return false;
            }
        }
        return super.performAccessibilityAction(action, args);
    }

    @Override protected void onDraw(Canvas canvas) {
        Layout layout = getLayout();
        if (layout == null) { super.onDraw(canvas); return; }
        int first = layout.getLineForVertical(Math.max(0, getScrollY() - getTotalPaddingTop()));
        int last = layout.getLineForVertical(getScrollY() + getHeight());
        int left = getScrollX();
        gutter.setColor(0xfff1f5fb);
        canvas.drawRect(left, getScrollY(), left + getPaddingLeft() - dp(7), getScrollY() + getHeight(), gutter);
        gutter.setColor(0xff526883);
        for (int i = first; i <= last; i++) {
            int line = Arrays.binarySearch(lines, 0, lineCount, layout.getLineStart(i));
            if (line >= 0) canvas.drawText(Integer.toString(line + 1), left + getPaddingLeft() - dp(14),
                getTotalPaddingTop() + layout.getLineBaseline(i), gutter);
        }
        super.onDraw(canvas);
        int from = layout.getLineStart(first);
        int to = Math.min(from + 16384, layout.getLineEnd(last));
        if (colors && (from != paintedFrom || to != paintedTo)) {
            paintedFrom = from;
            paintedTo = to;
            removeCallbacks(paintPage);
            post(paintPage);
        }
    }

    private void highlight() {
        Editable text = getText();
        if (paintedFrom < 0 || paintedTo > text.length()) return;
        for (ForegroundColorSpan span : text.getSpans(0, text.length(), ForegroundColorSpan.class)) text.removeSpan(span);
        String page = text.subSequence(paintedFrom, paintedTo).toString();
        int start = 0;
        for (int i = 0; i < page.length(); i++) {
            if (page.charAt(i) == '\n') start = i + 1;
            if (i - start >= 1024) return;
        }
        Matcher tokens = TOKENS.matcher(page);
        for (int limit = 0; limit < 1024 && tokens.find(); limit++) {
            for (int i = 0; i < COLORS.length; i++) {
                if (tokens.start(i + 1) == -1) continue;
                text.setSpan(new ForegroundColorSpan(COLORS[i]), paintedFrom + tokens.start(),
                    paintedFrom + tokens.end(), Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
                break;
            }
        }
    }

    boolean findNext(String query) {
        Editable text = getText();
        int from = query.equals(previousQuery) ? Math.max(0, text.getSpanEnd(match)) : 0;
        previousQuery = query;
        text.removeSpan(match);
        if (query.isEmpty()) return false;
        String source = text.toString();
        int at = source.indexOf(query, from);
        if (at < 0) at = source.indexOf(query);
        if (at < 0) return false;
        text.setSpan(match, at, at + query.length(), Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
        setSelection(at + query.length());
        bringPointIntoView(at);
        return true;
    }
}
