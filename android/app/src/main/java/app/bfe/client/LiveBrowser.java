package app.bfe.client;

import androidx.activity.ComponentActivity;
import android.graphics.Color;
import android.os.CancellationSignal;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowManager;
import android.widget.BaseAdapter;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ListView;
import android.widget.TextView;
import androidx.activity.OnBackPressedCallback;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * Live folder browser shown over the sample workspace. All PC data
 * arrives through the native Source (pinned TLS, vault-held token); this
 * view has no WebView, clipboard/share actions, or write operations.
 */
final class LiveBrowser implements LiveBridge.Listener {
    interface Source extends LiveBridge.Connector {
        String serverId();
        DraftStore openDrafts() throws Exception;
        void purgeDrafts() throws Exception;
        JSONObject roots(CancellationSignal signal) throws Exception;
        JSONObject list(String rootId, String path, String cursor, CancellationSignal signal) throws Exception;
        JSONObject file(String rootId, String path, CancellationSignal signal) throws Exception;
        JSONObject search(String rootId, String name, String cursor, CancellationSignal signal) throws Exception;
    }

    private interface Fn { JSONObject run(CancellationSignal signal) throws Exception; }
    private interface Success { void apply(JSONObject value) throws Exception; }

    private static final class Row {
        String title;
        String hint;
        String kind;
        String rootId;
        String path;
    }

    private final ComponentActivity activity;
    private final ViewGroup container;
    private final Source source;
    private final Runnable exit;
    private final ExecutorService executor = Executors.newSingleThreadExecutor();
    private final List<View> hidden = new ArrayList<>();
    private final List<Row> rows = new ArrayList<>();

    private LinearLayout rootView;
    private TextView title;
    private TextView status;
    private TextView pathLabel;
    private ListView list;
    private Button more;
    private Button upButton;
    private LiveEditor editor;
    private final LiveBridge bridge;
    private TextView connection;
    private Button drafts;
    private boolean loading, refreshQueued, closed;
    private boolean synced;
    private int pcRevision;
    private final Runnable refresh = () -> {
        refreshQueued = false;
        if (closed) return;
        if (loading) scheduleRefresh();
        else reload();
    };
    private Adapter adapter;
    private OnBackPressedCallback backCallback;

    private boolean shown;
    private int generation;
    private CancellationSignal signal;
    private String rootId;
    private String rootLabel = "";
    private String currentPath = "";
    private String nextCursor;
    private boolean fileOpen;
    private boolean singleRoot;
    private android.widget.EditText search;
    private String query;
    private String currentFilePath;
    private String currentFileName;

    LiveBrowser(ComponentActivity activity, ViewGroup container, Source source, Runnable exit) {
        this.activity = activity;
        this.container = container;
        this.source = source;
        this.bridge = new LiveBridge(source, this);
        this.exit = exit;
    }

    boolean isOpen() { return shown && !closed; }

    void show() {
        if (shown) return;
        shown = true;
        activity.getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        rootView = build();
        container.addView(rootView, new ViewGroup.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        for (int i = 0; i < container.getChildCount(); i++) {
            View child = container.getChildAt(i);
            if (child != rootView && child.getVisibility() == View.VISIBLE) {
                child.setVisibility(View.GONE);
                hidden.add(child);
            }
        }
        backCallback = new OnBackPressedCallback(true) {
            @Override public void handleOnBackPressed() {
                if (!handleBack()) closeBrowser();
            }
        };
        activity.getOnBackPressedDispatcher().addCallback(activity, backCallback);
        loadRoots();
        bridge.start();
    }

    private void reload() {
        if (fileOpen) openFile(currentFilePath, currentFileName);
        else if (query != null) searchFiles(query, null);
        else if (rootId == null) loadRoots();
        else loadList(currentPath, null, false);
    }

    private void chooseDraft() {
        String root = rootId;
        if (closed || fileOpen || root == null) return;
        editor.chooseDraft(root, (path, draft) -> {
            if (closed || fileOpen || !root.equals(rootId)) return;
            generation++;
            if (signal != null) signal.cancel();
            loading = false;
            currentFilePath = path;
            currentFileName = path.substring(path.lastIndexOf('/') + 1);
            fileOpen = true;
            list.setVisibility(View.GONE);
            more.setVisibility(View.GONE);
            updateHeader();
            editor.recover(root, path, draft);
            bridge.watch(root, path, draft.baseHash);
            reload();
        });
    }

    private void scheduleRefresh() {
        if (refreshQueued || closed) return;
        refreshQueued = true;
        rootView.postDelayed(refresh, query != null && !fileOpen ? 3200 : 550);
    }

    @Override public void offline() {
        if (closed) return;
        synced = false;
        invalidateReview();
        connection.setTextColor(0xff9a3412);
        connection.setText("Offline · Reconnecting…");
    }

    @Override public void resyncing() {
        if (closed) return;
        synced = false;
        invalidateReview();
        connection.setTextColor(0xff9a3412);
        connection.setText("Checking missed changes…");
    }

    @Override public void incompatible() {
        if (closed) return;
        synced = false;
        invalidateReview();
        connection.setTextColor(0xff9a3412);
        connection.setText("Live updates stopped · Incompatible server version");
    }

    @Override public void synced(boolean stale) {
        if (closed) return;
        synced = true;
        if (stale) invalidateReview();
        connection.setTextColor(0xff215c49);
        connection.setText("Live · Windows read-only");
        scheduleRefresh();
    }

    @Override public void changed(String root, String path) {
        if (closed || !root.equals(rootId)) return;
        if (fileOpen && path.equalsIgnoreCase(currentFilePath)) invalidateReview();
        if (!fileOpen || path.equalsIgnoreCase(currentFilePath) || loading) scheduleRefresh();
    }

    private void invalidateReview() {
        pcRevision++;
        if (editor.editing()) editor.unverified();
    }

    @Override public void denied(boolean revoked) {
        if (closed) return;
        editor.close(true);
        closeBrowser();
        android.widget.Toast.makeText(activity, revoked ? "Access revoked. Pair again."
            : "Permissions changed. Reopen Live files.", android.widget.Toast.LENGTH_LONG).show();
    }

    void close() {
        closeBrowser();
    }

    private void closeBrowser() {
        if (closed) return;
        closed = true;
        generation++;
        rootView.removeCallbacks(refresh);
        bridge.close();
        editor.close(false);
        if (signal != null) signal.cancel();
        executor.shutdownNow();
        if (backCallback != null) backCallback.remove();
        if (rootView != null && rootView.getParent() == container) container.removeView(rootView);
        for (View view : hidden) view.setVisibility(View.VISIBLE);
        hidden.clear();
        activity.getWindow().clearFlags(WindowManager.LayoutParams.FLAG_SECURE);
        shown = false;
        exit.run();
    }

    private boolean handleBack() {
        if (fileOpen) {
            if (editor.editing()) {
                editor.leave(this::reload);
                return true;
            }
            generation++;
            loading = false;
            if (signal != null) signal.cancel();
            editor.reset();
            bridge.watch(null, null, null);
            fileOpen = false;
            list.setVisibility(View.VISIBLE);
            more.setVisibility(nextCursor != null ? View.VISIBLE : View.GONE);
            updateHeader();
            status.setText(query == null ? rootLabel : "Search results");
            scheduleRefresh();
            return true;
        }
        if (query != null) {
            query = null;
            search.setText("");
            rows.clear();
            adapter.notifyDataSetChanged();
            nextCursor = null;
            more.setVisibility(View.GONE);
            loadList(currentPath, null, false);
            return true;
        }
        if (rootId != null && !currentPath.isEmpty()) {
            int slash = currentPath.lastIndexOf('/');
            loadList(slash < 0 ? "" : currentPath.substring(0, slash), null, false);
            return true;
        }
        if (rootId != null) {
            if (singleRoot) return false;
            rootId = null;
            loadRoots();
            return true;
        }
        return false;
    }

    private LinearLayout build() {
        LinearLayout root = new LinearLayout(activity);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(Color.WHITE);
        root.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS);
        if (android.os.Build.VERSION.SDK_INT >= 30)
            root.setImportantForContentCapture(View.IMPORTANT_FOR_CONTENT_CAPTURE_NO_EXCLUDE_DESCENDANTS);

        LinearLayout header = new LinearLayout(activity);
        header.setGravity(Gravity.CENTER_VERTICAL);
        upButton = headerButton("Up");
        upButton.setOnClickListener(v -> {
            if (!handleBack()) closeBrowser();
        });
        header.addView(upButton);
        title = new TextView(activity);
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 17);
        title.setTypeface(title.getTypeface(), android.graphics.Typeface.BOLD);
        title.setTextColor(0xff17243b);
        title.setMaxLines(2);
        LinearLayout.LayoutParams titleParams = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1);
        header.addView(title, titleParams);
        Button reload = headerButton("Reload");
        reload.setOnClickListener(v -> reload());
        header.addView(reload);
        Button close = headerButton("Close");
        close.setOnClickListener(v -> {
            if (editor.editing()) editor.leave(this::closeBrowser);
            else closeBrowser();
        });
        header.addView(close);
        root.addView(header);
        connection = new TextView(activity);
        connection.setPadding(dp(12), dp(3), dp(12), dp(3));
        connection.setTextColor(0xff435774);
        connection.setText("Connecting…");
        LinearLayout connectionRow = new LinearLayout(activity);
        connectionRow.setGravity(Gravity.CENTER_VERTICAL);
        connectionRow.addView(connection, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
        drafts = headerButton("Drafts");
        drafts.setVisibility(View.GONE);
        drafts.setOnClickListener(v -> chooseDraft());
        connectionRow.addView(drafts);
        root.addView(connectionRow);

        status = new TextView(activity);
        status.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        status.setTextColor(0xff2057cb);
        status.setBackgroundColor(0xffeef4ff);
        status.setPadding(dp(12), dp(7), dp(12), dp(7));
        status.setSaveEnabled(false);
        root.addView(status);

        pathLabel = new TextView(activity);
        pathLabel.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        pathLabel.setTextColor(0xff435774);
        pathLabel.setPadding(dp(12), dp(6), dp(12), dp(6));
        pathLabel.setSaveEnabled(false);
        root.addView(pathLabel);
        search = new android.widget.EditText(activity);
        search.setHint("Search all filenames in this root");
        search.setSingleLine(true);
        search.setSaveEnabled(false);
        search.setFilters(new android.text.InputFilter[]{new android.text.InputFilter.LengthFilter(255)});
        search.setImeOptions(android.view.inputmethod.EditorInfo.IME_ACTION_SEARCH
            | android.view.inputmethod.EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING);
        search.setVisibility(View.GONE);
        search.setOnEditorActionListener((view, action, event) -> {
            if (action != android.view.inputmethod.EditorInfo.IME_ACTION_SEARCH || rootId == null) return false;
            String name = view.getText().toString().trim();
            if (name.length() < 2) view.setError("Enter at least two characters");
            else {
                activity.getSystemService(android.view.inputmethod.InputMethodManager.class)
                    .hideSoftInputFromWindow(view.getWindowToken(), 0);
                searchFiles(name, null);
            }
            return true;
        });
        root.addView(search);

        list = new ListView(activity);
        list.setSaveEnabled(false);
        list.setDividerHeight(dp(1));
        adapter = new Adapter();
        list.setAdapter(adapter);
        list.setOnItemClickListener((parent, view, index, id) -> {
            if (index < 0 || index >= rows.size()) return;
            Row row = rows.get(index);
            if ("root".equals(row.kind)) {
                rootId = row.rootId;
                rootLabel = row.title;
                updateHeader();
                loadList("", null, false);
            } else if ("dir".equals(row.kind)) {
                loadList(row.path, null, false);
            } else if ("file".equals(row.kind)) {
                openFile(row.path, row.title);
            }
        });
        root.addView(list, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1));

        editor = new LiveEditor(activity, source, this::reload, () -> openFile(currentFilePath, currentFileName, true));
        root.addView(editor, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1));

        more = headerButton("Load more");
        more.setVisibility(View.GONE);
        more.setOnClickListener(v -> {
            if (nextCursor != null && rootId != null) {
                if (query != null) searchFiles(query, nextCursor);
                else loadList(currentPath, nextCursor, true);
            }
        });
        root.addView(more);
        return root;
    }

    private Button headerButton(String label) {
        Button button = new Button(activity);
        button.setText(label);
        button.setMinHeight(dp(48));
        button.setMinWidth(dp(48));
        button.setTextColor(0xff2057cb);
        button.setBackground(null);
        button.setSaveEnabled(false);
        button.setFilterTouchesWhenObscured(true);
        return button;
    }

    private int dp(int value) {
        return Math.round(value * activity.getResources().getDisplayMetrics().density);
    }

    private void updateHeader() {
        search.setVisibility(rootId == null || fileOpen ? View.GONE : View.VISIBLE);
        drafts.setVisibility(search.getVisibility());
        if (fileOpen) {
            title.setText(currentFileName);
            upButton.setText("Back");
            pathLabel.setText(currentFilePath);
        } else {
            title.setText(rootId == null ? "BF&E folders" : rootLabel);
            upButton.setText("Up");
            pathLabel.setText(rootId == null ? "" : (currentPath.isEmpty() ? rootLabel : rootLabel + " / " + currentPath));
        }
    }

    private void request(Fn fn, Success success, String errorText) {
        if (closed) return;
        int myGeneration = ++generation;
        if (signal != null) signal.cancel();
        CancellationSignal requestSignal = new CancellationSignal();
        signal = requestSignal;
        loading = true;
        status.setText("Loading…");
        executor.execute(() -> {
            JSONObject result;
            try {
                result = fn.run(requestSignal);
            } catch (Exception error) {
                activity.runOnUiThread(() -> {
                    if (closed) return;
                    if (error instanceof LivePairing.RightsChanged || error instanceof LivePairing.Revoked) {
                        denied(error instanceof LivePairing.Revoked);
                        return;
                    }
                    if (myGeneration != generation) return;
                    loading = false;
                    if (error instanceof LivePairing.Incompatible) {
                        bridge.close();
                        incompatible();
                        status.setText("Update the BF&E server before reopening Live files.");
                        return;
                    }
                    if (error instanceof PairingVault.AuthenticationRequired) {
                        closeBrowser();
                        android.widget.Toast.makeText(activity, "Connection ended. Tap Pair PC to reconnect.",
                            android.widget.Toast.LENGTH_LONG).show();
                        return;
                    }
                    failed(errorText);
                });
                return;
            }
            activity.runOnUiThread(() -> {
                if (closed || myGeneration != generation) return;
                loading = false;
                try {
                    success.apply(result);
                } catch (Exception error) {
                    failed(errorText);
                }
            });
        });
    }

    private void failed(String text) {
        if (fileOpen) invalidateReview();
        // Done or Discard may have closed a draft whose PC original no longer exists.
        if (fileOpen && editor.getVisibility() == View.GONE) handleBack();
        status.setText(text);
    }

    private void loadRoots() {
        request(s -> source.roots(s), result -> {
            LivePairing.exactKeys(result, "roots");
            JSONArray array = result.getJSONArray("roots");
            if (array.length() > 100) throw new IllegalArgumentException("too many roots");
            List<Row> parsed = new ArrayList<>();
            for (int i = 0; i < array.length(); i++) {
                JSONObject item = array.getJSONObject(i);
                Row row = new Row();
                row.kind = "root";
                row.rootId = LivePairing.jsonString(item, "rootId");
                row.title = cleanText(LivePairing.jsonString(item, "label"), 128);
                row.hint = "Folder";
                if (row.rootId.isEmpty() || row.rootId.length() > 64 || row.title == null) {
                    throw new IllegalArgumentException("bad root");
                }
                parsed.add(row);
            }
            rootId = null;
            currentPath = "";
            nextCursor = null;
            fileOpen = false;
            singleRoot = parsed.size() == 1;
            if (parsed.isEmpty()) {
                rows.clear();
                status.setText("No folders are shared with this phone.");
            } else if (parsed.size() == 1) {
                Row only = parsed.get(0);
                rootId = only.rootId;
                rootLabel = only.title;
                updateHeader();
                loadList("", null, false);
                return;
            } else {
                rows.clear();
                rows.addAll(parsed);
                status.setText("Select a folder");
            }
            list.setVisibility(View.VISIBLE);
            more.setVisibility(View.GONE);
            adapter.notifyDataSetChanged();
            updateHeader();
        }, "Couldn’t load folders. Check the PC connection and tap Reload.");
    }

    private void loadList(String path, String cursor, boolean append) {
        String root = rootId;
        if (root == null) return;
        request(s -> source.list(root, path, cursor, s), result -> {
            LivePairing.exactKeys(result, "entries", "nextCursor");
            JSONArray array = result.getJSONArray("entries");
            if (array.length() > 1000) throw new IllegalArgumentException("page too large");
            List<Row> parsed = new ArrayList<>();
            for (int i = 0; i < array.length(); i++) {
                JSONObject item = array.getJSONObject(i);
                Row row = new Row();
                row.title = cleanText(LivePairing.jsonString(item, "name"), 255);
                row.kind = LivePairing.jsonString(item, "type");
                if (row.title == null || row.title.contains("/") || row.title.contains("\\")
                        || (!"file".equals(row.kind) && !"dir".equals(row.kind))) {
                    throw new IllegalArgumentException("bad entry");
                }
                Object rawSize = item.get("size");
                if (!(rawSize instanceof Integer || rawSize instanceof Long)) throw new IllegalArgumentException("bad entry size");
                long size = ((Number) rawSize).longValue();
                if (size < 0 || size > 9_007_199_254_740_991L) throw new IllegalArgumentException("bad entry size");
                String modified = item.has("modifiedAt") ? String.valueOf(item.get("modifiedAt")) : "";
                row.hint = "dir".equals(row.kind) ? "Folder" : (size + " bytes" + (modified.length() >= 10 ? " · " + modified.substring(0, 10) : ""));
                row.path = path.isEmpty() ? row.title : path + "/" + row.title;
                parsed.add(row);
            }
            Object cursorValue = result.get("nextCursor");
            if (cursorValue == JSONObject.NULL) nextCursor = null;
            else if (cursorValue instanceof String) nextCursor = cleanText((String) cursorValue, 512);
            else throw new IllegalArgumentException("bad cursor");
            if (!append) {
                currentPath = path;
                rows.clear();
            }
            rows.addAll(parsed);
            fileOpen = false;
            list.setVisibility(View.VISIBLE);
            more.setVisibility(nextCursor != null ? View.VISIBLE : View.GONE);
            status.setText(rows.isEmpty() ? "This folder is empty." : rootLabel);
            adapter.notifyDataSetChanged();
            updateHeader();
        }, "Couldn’t load this folder. Check the PC connection and tap Reload.");
    }

    private void searchFiles(String name, String cursor) {
        String root = rootId;
        request(s -> source.search(root, name, cursor, s), result -> {
            LivePairing.exactKeys(result, "results", "partial", "visited", "nextCursor");
            JSONArray entries = result.getJSONArray("results");
            if (entries.length() > 100) throw new IllegalArgumentException("page too large");
            List<Row> matches = new ArrayList<>();
            for (int i = 0; i < entries.length(); i++) {
                Row row = new Row();
                row.kind = "file";
                row.path = cleanText(LivePairing.jsonString(entries.getJSONObject(i), "path"), 4096);
                if (row.path == null || row.path.contains("\\")) throw new IllegalArgumentException("invalid path");
                for (String part : row.path.split("/", -1)) {
                    if (part.isEmpty() || part.equals(".") || part.equals("..")) throw new IllegalArgumentException("invalid path");
                }
                row.title = row.path.substring(row.path.lastIndexOf('/') + 1);
                row.hint = row.path;
                matches.add(row);
            }
            boolean partial = result.getBoolean("partial");
            nextCursor = result.isNull("nextCursor") ? null : LivePairing.jsonString(result, "nextCursor");
            query = name;
            if (cursor == null) rows.clear();
            rows.addAll(matches);
            adapter.notifyDataSetChanged();
            more.setVisibility(nextCursor == null ? View.GONE : View.VISIBLE);
            status.setText(rows.size() + " matches in " + rootLabel + (partial ? " (partial search)" : ""));
            updateHeader();
        }, "Search failed. Check the PC connection and try again.");
    }

    private void openFile(String path, String name) {
        openFile(path, name, false);
    }

    private void openFile(String path, String name, boolean review) {
        String root = rootId;
        if (root == null) return;
        if (review && !synced) {
            status.setText("Wait for live updates to reconnect before reviewing.");
            return;
        }
        int requestedRevision = pcRevision;
        request(s -> source.file(root, path, s), result -> {
            LivePairing.exactKeys(result, "content", "bomPresent", "newline", "encoding", "size", "modifiedAt", "hash", "editable");
            String content = LivePairing.jsonString(result, "content");
            if (content.length() > 1_048_576 || LivePairing.jsonInt(result, "size") > 1_048_576) {
                failed("This file is too large to open (1 MiB limit).");
                return;
            }
            if (!"utf-8".equals(LivePairing.jsonString(result, "encoding"))) throw new IllegalArgumentException("bad encoding");
            Object bom = result.get("bomPresent");
            if (!(bom instanceof Boolean)) throw new IllegalArgumentException("bad file metadata");
            String newline = LivePairing.jsonString(result, "newline");
            if (!newline.equals("lf") && !newline.equals("crlf") && !newline.equals("cr")
                    && !newline.equals("mixed") && !newline.equals("none")) {
                throw new IllegalArgumentException("bad newline metadata");
            }
            int size = LivePairing.jsonInt(result, "size");
            if (size < 0 || !LivePairing.jsonString(result, "hash").matches("[0-9a-fA-F]{64}")) {
                throw new IllegalArgumentException("bad file metadata");
            }
            String hash = LivePairing.jsonString(result, "hash");
            if (editor.editing()) {
                if (!synced || requestedRevision != pcRevision) {
                    status.setText("Local draft · PC version unverified");
                    return;
                }
                editor.checked(hash);
                if (review) editor.review(rootLabel, content.replace("\r\n", "\n"), (Boolean) bom, newline);
                status.setText("Local draft · Windows saving disabled");
                return;
            }
            String shown = content.replace("\r\n", "\n").replace('\r', '\n');
            currentFilePath = path;
            currentFileName = name;
            fileOpen = true;
            editor.showFile(root, path, hash, shown, (Boolean) bom, newline);
            bridge.watch(root, path, hash);
            list.setVisibility(View.GONE);
            more.setVisibility(View.GONE);
            String modified = result.has("modifiedAt") ? String.valueOf(result.get("modifiedAt")) : "";
            String meta = name + " · " + size + " bytes · UTF-8" + ((Boolean) bom ? " BOM" : "")
                + (newline.equals("mixed") || newline.equals("cr") ? " · read-only (line endings)" : " · read-only")
                + (modified.length() >= 10 ? " · " + modified.substring(0, 10) : "");
            status.setText(meta);
            updateHeader();
        }, fileOpen ? "Couldn’t refresh. The displayed version may be out of date."
            : "Couldn’t open this file. It may be binary, over the size limit, or not valid UTF-8.");
    }

    private static String cleanText(String value, int max) {
        if (value == null || value.isEmpty() || value.length() > max) return null;
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c < 0x20 || c == 0x7f) return null;
        }
        return value;
    }

    private final class Adapter extends BaseAdapter {
        @Override public int getCount() { return rows.size(); }
        @Override public Row getItem(int position) { return rows.get(position); }
        @Override public long getItemId(int position) { return position; }
        @Override public View getView(int position, View view, ViewGroup parent) {
            LinearLayout rowView;
            TextView label;
            TextView hint;
            if (view == null) {
                rowView = new LinearLayout(activity);
                rowView.setGravity(Gravity.CENTER_VERTICAL);
                rowView.setPadding(dp(12), dp(10), dp(12), dp(10));
                rowView.setMinimumHeight(dp(56));
                label = new TextView(activity);
                label.setTextSize(TypedValue.COMPLEX_UNIT_SP, 16);
                label.setTextColor(0xff17243b);
                label.setLayoutParams(new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
                hint = new TextView(activity);
                hint.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
                hint.setTextColor(0xff495f7c);
                rowView.addView(label);
                rowView.addView(hint);
                rowView.setTag(new TextView[]{label, hint});
            } else {
                rowView = (LinearLayout) view;
                TextView[] parts = (TextView[]) rowView.getTag();
                label = parts[0];
                hint = parts[1];
            }
            Row row = rows.get(position);
            label.setText(row.title);
            hint.setText(row.hint);
            return rowView;
        }
    }
}
