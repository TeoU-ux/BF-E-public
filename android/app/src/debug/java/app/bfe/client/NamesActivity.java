package app.bfe.client;

import android.app.AlertDialog;
import android.os.Build;
import android.os.Bundle;
import android.text.InputType;
import android.text.method.KeyListener;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowManager;
import android.view.inputmethod.InputMethodManager;
import android.widget.BaseAdapter;
import android.widget.Button;
import android.widget.ImageView;
import android.widget.ListView;
import android.widget.TextView;
import androidx.activity.ComponentActivity;
import androidx.activity.EdgeToEdge;
import androidx.activity.OnBackPressedCallback;
import androidx.core.graphics.Insets;
import androidx.core.view.ViewCompat;
import androidx.core.view.WindowInsetsCompat;
import androidx.lifecycle.MutableLiveData;
import androidx.lifecycle.ViewModel;
import androidx.lifecycle.ViewModelProvider;
import java.io.File;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.regex.Pattern;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

/** Non-exported debug viewer. Session copies have no write path to the host. */
public final class NamesActivity extends ComponentActivity {
    private static final Pattern UNSAFE = Pattern.compile("[/\\\\:\\p{Cf}\\p{Cc}\\p{Cs}\\u2028\\u2029]");
    private static final class Entry {
        final Entry parent;
        final String name;
        final String kind;
        int id;
        final ArrayList<Entry> children = new ArrayList<>();

        Entry(Entry parent, String name, String kind) {
            this.parent = parent;
            this.name = name;
            this.kind = kind;
        }
    }

    public static final class Session extends ViewModel {
        final HashMap<Integer, String> copies = new HashMap<>();
        final MutableLiveData<Boolean> connected = new MutableLiveData<>();
        ReaderPipe reader;
        Entry folder;
        boolean partial;
        boolean loading;
        Entry selected;
        String raw;
        String pending;
        int cursor;

        @Override protected void onCleared() {
            if (reader != null) reader.close();
            copies.clear();
            raw = pending = null;
        }
    }

    private Session session;
    private Entry current;
    private ListView list;
    private Button navigation;
    private View browser;
    private View editor;
    private TextView status;
    private ReaderPipe reader;
    private boolean ready;
    private boolean active;
    private HashMap<Integer, String> copies;
    private String original;
    private CodeField body;

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        EdgeToEdge.enable(this);
        browser = getLayoutInflater().inflate(R.layout.names, findViewById(android.R.id.content), false);
        setContentView(browser);
        if (Build.VERSION.SDK_INT >= 30) {
            findViewById(android.R.id.content).setImportantForContentCapture(View.IMPORTANT_FOR_CONTENT_CAPTURE_NO_EXCLUDE_DESCENDANTS);
        }
        ViewCompat.setOnApplyWindowInsetsListener(findViewById(android.R.id.content), (v, insets) -> {
            Insets padding = insets.getInsets(WindowInsetsCompat.Type.systemBars() | WindowInsetsCompat.Type.displayCutout()
                | WindowInsetsCompat.Type.ime());
            v.setPadding(padding.left, padding.top, padding.right, padding.bottom);
            return WindowInsetsCompat.CONSUMED;
        });
        navigation = findViewById(R.id.names_navigation);
        navigation.setText(R.string.names_close);
        navigation.setOnClickListener(v -> back());
        getOnBackPressedDispatcher().addCallback(this, new OnBackPressedCallback(true) {
            @Override public void handleOnBackPressed() { back(); }
        });
        list = findViewById(R.id.names_list);
        status = findViewById(R.id.names_status);
        session = new ViewModelProvider(this).get(Session.class);
        copies = session.copies;
        try {
            String launch = getIntent().getAction();
            if (launch == null || !launch.matches("bfe\\.names\\.[a-f0-9]{32}")) throw new IOException();
            boolean first = session.folder == null;
            if (first) {
                JSONObject snapshot = consume(new File(getCacheDir(), launch + ".json"));
                session.folder = parse(snapshot.getJSONArray("rows"));
                session.partial = snapshot.getBoolean("partial");
                if (snapshot.optBoolean("reader")) {
                    if (Build.VERSION.SDK_INT < 30) throw new IOException();
                    session.reader = new ReaderPipe(new File(getCacheDir(), launch + ".sock"), session.connected::postValue);
                }
            }
            reader = session.reader;
            status.setText(session.partial ? R.string.names_partial : R.string.names_readonly);
            if (reader != null) {
                status.setText(R.string.reader_connecting);
                session.connected.observe(this, connected -> {
                    ready = connected && !reader.isClosed();
                    updateStatus();
                    list.invalidateViews();
                });
            }
            list.setEmptyView(findViewById(R.id.names_empty));
            list.setOnItemClickListener((parent, view, index, id) -> {
                Entry entry = current.children.get(index);
                if ("dir".equals(entry.kind)) show(entry);
                else if ("text".equals(entry.kind)) open(entry);
            });
            show(session.folder);
            if (first) Files.createFile(new File(getCacheDir(), launch + ".ok").toPath());
            if (session.selected != null) {
                edit(session.selected, session.raw);
                if (session.pending != null) {
                    editor.findViewById(R.id.code_action).performClick();
                    body.setText(session.pending);
                    session.pending = null;
                }
                body.setSelection(Math.min(body.length(), session.cursor));
            }
        } catch (IOException | JSONException | IllegalArgumentException ignored) {
            status.setText(R.string.names_error);
        }
    }

    private JSONObject consume(File input) throws IOException, JSONException {
        try (FileChannel channel = FileChannel.open(input.toPath(), StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS)) {
            Files.delete(input.toPath());
            long size = channel.size();
            if (size <= 0 || size > 1_048_576) throw new IOException();
            ByteBuffer data = ByteBuffer.allocate((int) size);
            while (data.hasRemaining()) if (channel.read(data) <= 0) throw new IOException();
            data.flip();
            return new JSONObject(StandardCharsets.UTF_8.newDecoder().decode(data).toString());
        }
    }

    private Entry parse(JSONArray rows) throws JSONException {
        if (rows.length() > 10_000) throw new IllegalArgumentException();
        ArrayList<Entry> entries = new ArrayList<>();
        entries.add(new Entry(null, getString(R.string.names_title), "dir"));
        for (int i = 0; i < rows.length(); i++) {
            JSONArray row = rows.getJSONArray(i);
            int index = row.getInt(0);
            String name = row.getString(1);
            String kind = row.getString(2);
            if (row.length() != 3 || index < 0 || index > i || !"dir".equals(entries.get(index).kind)
                || name.isEmpty() || name.length() > 255 || name.startsWith(".") || UNSAFE.matcher(name).find()
                || !("text".equals(kind) || "file".equals(kind) || "dir".equals(kind) || "omitted".equals(kind) || "excluded".equals(kind))) {
                throw new IllegalArgumentException();
            }
            Entry entry = new Entry(entries.get(index), name, kind);
            entry.id = i + 1;
            entry.parent.children.add(entry);
            entries.add(entry);
        }
        return entries.get(0);
    }

    private void back() {
        if (editor != null) {
            if (original.contentEquals(body.getText())) closeEditor();
            else confirm(R.string.code_dirty, R.string.code_discard, this::closeEditor);
        } else if (current == null || current.parent == null) {
            if (copies.isEmpty()) finish();
            else confirm(R.string.reader_exit, R.string.names_close, this::finish);
        }
        else show(current.parent);
    }

    private void confirm(int message, int action, Runnable yes) {
        new AlertDialog.Builder(this).setMessage(message).setNegativeButton(android.R.string.cancel, null)
            .setPositiveButton(action, (dialog, which) -> yes.run()).show();
    }

    private void updateStatus() {
        if (reader == null) return;
        status.setText(!ready ? R.string.reader_failed : session.partial ? R.string.names_partial : R.string.reader_ready);
    }

    private void open(Entry entry) {
        if (session.loading || editor != null) return;
        if (copies.containsKey(entry.id)) {
            edit(entry, copies.get(entry.id));
            return;
        }
        if (!ready) return;
        session.loading = true;
        status.setText(R.string.reader_loading);
        reader.read(entry.id, value -> runOnUiThread(() -> {
            session.loading = false;
            if (isDestroyed() || isFinishing()) return;
            if (reader.isClosed()) ready = false;
            updateStatus();
            if (!active || current != entry.parent) return;
            if (value == null) {
                status.setText(reader.isClosed() ? R.string.reader_failed : R.string.reader_denied);
                return;
            }
            edit(entry, value);
        }));
    }

    private void edit(Entry entry, String raw) {
        session.selected = entry;
        session.raw = raw;
        boolean bom = raw.startsWith("\uFEFF");
        String text = bom ? raw.substring(1) : raw;
        boolean crlf = text.contains("\r\n");
        String rest = text.replace("\r\n", "");
        boolean readOnly = rest.contains("\r") || (crlf && rest.contains("\n"));
        original = text.replace("\r\n", "\n").replace('\r', '\n');
        ViewGroup container = findViewById(android.R.id.content);
        editor = LayoutInflater.from(this).inflate(R.layout.code_reader, container, false);
        browser.setVisibility(View.GONE);
        container.addView(editor);
        ((TextView) editor.findViewById(R.id.code_title)).setText(entry.name);
        TextView info = editor.findViewById(R.id.code_status);
        Button action = editor.findViewById(R.id.code_action);
        Button undo = editor.findViewById(R.id.code_undo);
        Button redo = editor.findViewById(R.id.code_redo);
        PrivateInput query = editor.findViewById(R.id.code_query);
        body = editor.findViewById(R.id.code_body);
        String language = CodeField.language(entry.name);
        String label = language + " · UTF-8" + (bom ? " BOM" : "") + " · ";
        info.setText(getString(R.string.code_info, label, getString(readOnly ? R.string.code_readonly :
            copies.containsKey(entry.id) ? R.string.code_saved : R.string.code_session)));
        body.load(language, original);
        KeyListener keys = body.getKeyListener();
        int inputType = body.getInputType() | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS;
        body.setKeyListener(null);
        body.setFocusable(false);
        body.setFilters(new android.text.InputFilter[]{body.limits(() -> info.setText(R.string.code_limits))});
        action.setVisibility(readOnly ? View.GONE : View.VISIBLE);
        undo.setVisibility(View.GONE);
        redo.setVisibility(View.GONE);
        undo.setOnClickListener(v -> body.onTextContextMenuItem(android.R.id.undo));
        redo.setOnClickListener(v -> body.onTextContextMenuItem(android.R.id.redo));
        editor.findViewById(R.id.code_back).setOnClickListener(v -> back());
        editor.findViewById(R.id.code_next).setOnClickListener(v -> {
            if (!body.findNext(query.getText().toString())) {
                android.widget.Toast.makeText(this, R.string.code_nomatch, android.widget.Toast.LENGTH_SHORT).show();
            }
        });
        query.setOnEditorActionListener((v, id, key) -> editor.findViewById(R.id.code_next).performClick());
        action.setOnClickListener(v -> {
            if (body.getKeyListener() == null) {
                body.anchorCaret();
                body.setKeyListener(keys);
                body.setRawInputType(inputType);
                body.setFocusableInTouchMode(true);
                body.requestFocus();
                action.setText(R.string.code_save);
                undo.setVisibility(View.VISIBLE);
                redo.setVisibility(View.VISIBLE);
                info.setText(getString(R.string.code_info, label, getString(R.string.code_session)));
                getSystemService(InputMethodManager.class).showSoftInput(body, 0);
                return;
            }
            String edited = body.getText().toString();
            String value = (bom ? "\uFEFF" : "") + (crlf ? edited.replace("\n", "\r\n") : edited);
            int bytes = value.getBytes(StandardCharsets.UTF_8).length;
            if (bytes > 1_048_576 || edited.contains("\r") || edited.contains("\0")
                || !StandardCharsets.UTF_8.newEncoder().canEncode(value)) {
                info.setText(R.string.code_invalid);
                return;
            }
            for (var copy : copies.entrySet()) {
                if (copy.getKey() != entry.id) bytes += copy.getValue().getBytes(StandardCharsets.UTF_8).length;
            }
            if (bytes > 4_194_304 || (!copies.containsKey(entry.id) && copies.size() >= 20)) {
                info.setText(R.string.reader_limit);
                return;
            }
            copies.put(entry.id, value);
            session.raw = value;
            original = edited;
            hideKeyboard();
            body.setKeyListener(null);
            body.setFocusable(false);
            action.setText(R.string.code_edit);
            undo.setVisibility(View.GONE);
            redo.setVisibility(View.GONE);
            info.setText(getString(R.string.code_info, label, getString(R.string.code_saved)));
        });
    }

    private void hideKeyboard() {
        getSystemService(InputMethodManager.class).hideSoftInputFromWindow(body.getWindowToken(), 0);
    }

    private void closeEditor() {
        hideKeyboard();
        if (!isChangingConfigurations()) {
            session.selected = null;
            session.raw = session.pending = null;
        }
        body.setText("");
        ((ViewGroup) editor.getParent()).removeView(editor);
        body = null;
        original = null;
        editor = null;
        browser.setVisibility(View.VISIBLE);
        list.invalidateViews();
    }

    @Override protected void onStart() {
        super.onStart();
        active = true;
    }

    @Override protected void onStop() {
        // Keep session copies across app switching, but never accept a background selection.
        active = false;
        super.onStop();
    }

    @Override protected void onDestroy() {
        if (editor != null) {
            if (isChangingConfigurations()) {
                session.cursor = Math.max(0, body.getSelectionEnd());
                if (body.getKeyListener() != null) session.pending = body.getText().toString();
            }
            closeEditor();
        }
        super.onDestroy();
    }

    private void show(Entry folder) {
        session.folder = folder;
        current = folder;
        navigation.setText(folder.parent == null ? R.string.names_close : R.string.names_up);
        StringBuilder path = new StringBuilder(folder.name);
        for (Entry p = folder.parent; p != null; p = p.parent) path.insert(0, p.name + " / ");
        ((TextView) findViewById(R.id.names_path)).setText(path);
        int files = 0;
        for (Entry child : folder.children) if ("file".equals(child.kind) || "text".equals(child.kind)) files++;
        ((TextView) findViewById(R.id.names_count)).setText(
            getString(R.string.names_counts, folder.children.size() - files, files));
        list.setAdapter(new BaseAdapter() {
            @Override public int getCount() { return folder.children.size(); }
            @Override public Entry getItem(int position) { return folder.children.get(position); }
            @Override public long getItemId(int position) { return position; }
            @Override public boolean areAllItemsEnabled() { return false; }
            @Override public boolean isEnabled(int position) {
                Entry item = getItem(position);
                return "dir".equals(item.kind) || ("text".equals(item.kind) && (ready || copies.containsKey(item.id)));
            }
            @Override public View getView(int position, View view, ViewGroup parent) {
                if (view == null) view = getLayoutInflater().inflate(R.layout.name_row, parent, false);
                Entry entry = getItem(position);
                boolean file = "file".equals(entry.kind) || "text".equals(entry.kind);
                ImageView icon = view.findViewById(R.id.name_icon);
                icon.setImageResource(file ? R.drawable.names_file : R.drawable.bfe_folder);
                icon.setContentDescription(getString(file ? R.string.names_file : R.string.names_folder));
                ((TextView) view.findViewById(R.id.name_text)).setText(entry.name);
                TextView hint = view.findViewById(R.id.name_hint);
                hint.setText(switch (entry.kind) {
                    case "dir" -> "›";
                    case "text" -> copies.containsKey(entry.id) ? getString(R.string.reader_copy) : CodeField.language(entry.name);
                    case "omitted" -> getString(R.string.names_unavailable);
                    case "excluded" -> getString(R.string.names_build);
                    default -> "";
                });
                return view;
            }
        });
    }
}
