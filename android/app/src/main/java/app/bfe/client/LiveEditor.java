package app.bfe.client;

import android.os.Handler;
import android.os.Looper;
import android.text.Editable;
import android.text.InputFilter;
import android.text.InputType;
import android.text.TextWatcher;
import android.text.method.KeyListener;
import android.view.Gravity;
import android.view.View;
import android.view.inputmethod.EditorInfo;
import android.view.inputmethod.InputMethodManager;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;
import androidx.activity.ComponentActivity;
import androidx.appcompat.app.AlertDialog;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/** One local draft at a time. PC bytes are never replaced by a refresh while editing. */
final class LiveEditor extends LinearLayout {
    // Order final background flush, purge, and the next foreground open across activities.
    private static final ExecutorService IO = Executors.newSingleThreadExecutor();
    private final Handler main = new Handler(Looper.getMainLooper());
    private final ComponentActivity activity;
    private final LiveBrowser.Source source;
    private final Runnable reload;
    private final TextView message;
    private final Button edit;
    private final Button discard;
    private final Button check;
    private final Runnable autosave = () -> save(null, false);
    private boolean scheduled, saving;
    private DraftStore store; // IO thread only
    private CodeField body;
    private KeyListener keys;
    private DraftStore.Draft recovered;
    private String root, path, baseHash, newline;
    private boolean bom, editing, modified, conflict, busy, closed, checkpointed;
    private String checkedHash;
    private int generation, revision, encodedSize;
    private AlertDialog prompt;

    LiveEditor(ComponentActivity activity, LiveBrowser.Source source, Runnable reload, Runnable review) {
        super(activity);
        this.activity = activity;
        this.source = source;
        this.reload = reload;
        setOrientation(VERTICAL);
        setVisibility(GONE);
        message = new TextView(activity);
        message.setPadding(24, 6, 24, 6);
        addView(message);
        LinearLayout actions = new LinearLayout(activity);
        addView(actions);
        edit = button(actions, "Edit draft", v -> {
            if (editing) leave(reload);
            else startEditing();
        });
        check = button(actions, "Review", v -> review.run());
        discard = button(actions, "Discard", v -> confirmDiscard());
        IO.execute(() -> {
            try { store = source.openDrafts(); }
            catch (Exception unavailable) {
                store = null;
                warn("Draft storage unavailable. Free space or unlock, then reopen Live files before restarting.");
            }
        });
    }

    private void warn(String text) {
        main.post(() -> android.widget.Toast.makeText(activity.getApplicationContext(), text,
            android.widget.Toast.LENGTH_LONG).show());
    }

    void chooseDraft(String rootId, java.util.function.BiConsumer<String, DraftStore.Draft> selected) {
        if (closed || prompt != null) return;
        IO.execute(() -> {
            if (store == null) { warn("Draft storage unavailable."); return; }
            try {
                String[] files = store.paths(rootId);
                main.post(() -> {
                    if (closed || prompt != null) return;
                    if (files.length == 0) { warn("No drafts for this folder."); return; }
                    prompt = new AlertDialog.Builder(activity).setTitle("Drafts on this phone")
                        .setItems(files, (dialog, index) -> IO.execute(() -> {
                            try {
                                DraftStore.Draft draft = store.get(rootId, files[index]);
                                main.post(() -> {
                                    if (!closed && draft != null) selected.accept(files[index], draft);
                                });
                            } catch (Exception error) { warn("Couldn’t open draft."); }
                        })).setNegativeButton("Cancel", null).create();
                    prompt.getWindow().addFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE);
                    prompt.setOnDismissListener(d -> prompt = null);
                    prompt.show();
                });
            } catch (Exception error) { warn("Couldn’t list drafts."); }
        });
    }

    private Button button(LinearLayout bar, String label, OnClickListener listener) {
        Button button = new Button(activity);
        button.setAllCaps(false);
        button.setText(label);
        button.setBackground(null);
        button.setTextColor(0xff2057cb);
        button.setFilterTouchesWhenObscured(true);
        button.setOnClickListener(listener);
        bar.addView(button, new LayoutParams(0, LayoutParams.WRAP_CONTENT, 1));
        return button;
    }

    boolean editing() { return editing; }

    void showFile(String rootId, String file, String hash, String text, boolean hasBom, String endings) {
        if (closed || editing) return;
        load(rootId, file, hash, text, hasBom, endings);
        note("Reading encrypted drafts…", false);
        int page = generation;
        IO.execute(() -> {
            try {
                DraftStore.Draft draft = store.get(rootId, file);
                boolean full = store.full();
                main.post(() -> {
                    if (page != generation) return;
                    recovered = draft;
                    conflict = draft != null && !hash.equals(draft.baseHash);
                    boolean allowed = !endings.equals("mixed") && !endings.equals("cr");
                    edit.setEnabled(draft != null || allowed && !full);
                    if (draft != null) {
                        edit.setText("Open draft");
                        discard.setVisibility(VISIBLE);
                        note(conflict ? "PC changed. Your earlier draft is separate." : "Encrypted draft available on this phone.", conflict);
                    } else if (full) note("20 drafts saved. Discard one before starting another.", true);
                    else note(allowed ? "PC preview · Drafts stay on this phone" : "Read-only · Unsupported line endings", false);
                });
            } catch (Exception error) {
                main.post(() -> {
                    if (page == generation) note("Drafts unavailable. Unlock and reopen Live files.", true);
                });
            }
        });
    }

    void recover(String rootId, String file, DraftStore.Draft draft) {
        load(rootId, file, draft.baseHash, draft.text, draft.bom, draft.newline);
        edit.setEnabled(true);
        startEditing();
    }

    private void load(String rootId, String file, String hash, String text, boolean hasBom, String endings) {
        reset();
        root = rootId;
        path = file;
        baseHash = hash;
        bom = hasBom;
        newline = endings;
        body = new CodeField(activity, null);
        body.setGravity(Gravity.TOP | Gravity.START);
        body.setTypeface(android.graphics.Typeface.MONOSPACE);
        body.setTextSize(13);
        body.setTextColor(0xff192d46);
        body.setBackgroundColor(0xffffffff);
        body.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            | InputType.TYPE_TEXT_FLAG_MULTI_LINE);
        body.setImeOptions(EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING | EditorInfo.IME_FLAG_NO_EXTRACT_UI);
        body.setHorizontallyScrolling(false);
        body.load(CodeField.language(file), text);
        keys = body.getKeyListener();
        body.setKeyListener(null);
        body.setFocusable(false);
        addView(body, new LayoutParams(LayoutParams.MATCH_PARENT, 0, 1));
        setVisibility(VISIBLE);
        edit.setText("Edit draft");
        edit.setEnabled(false);
        discard.setVisibility(GONE);
        check.setVisibility(GONE);
    }

    // Measure just the changed ranges on each keystroke. Refuse edits that split a surrogate pair.
    static int bytes(CharSequence s, int start, int end, boolean crlf) {
        int result = 0;
        for (int i = start; i < end; i++) {
            char c = s.charAt(i);
            if (Character.isSurrogate(c)) {
                if (++i == end || !Character.isSurrogatePair(c, s.charAt(i))) return -1;
                result += 4;
            } else result += c == '\n' && crlf ? 2 : c < 128 ? 1 : c < 2048 ? 2 : 3;
        }
        return result;
    }

    private void startEditing() {
        if (busy || closed) return;
        if (recovered != null) {
            baseHash = recovered.baseHash;
            bom = recovered.bom;
            newline = recovered.newline;
            body.load(CodeField.language(path), recovered.text);
        }
        InputFilter filter = body.limits(() -> note("Limit: 20,000 lines, 16,384 characters per line, 1 MiB.", true));
        if (filter.filter(body.getText(), 0, body.length(), new android.text.SpannableStringBuilder(), 0, 0) != null) return;
        boolean crlf = "crlf".equals(newline);
        int overhead = bom ? 3 : 0;
        encodedSize = overhead + bytes(body.getText(), 0, body.length(), crlf);
        InputFilter size = (source, start, end, dest, left, right) -> {
            int added = bytes(source, start, end, crlf);
            int removed = bytes(dest, left, right, crlf);
            boolean split = left > 0 && left < dest.length() && Character.isLowSurrogate(dest.charAt(left));
            int kept = dest.length() == 0 ? overhead : encodedSize - removed;
            if (!split && added >= 0 && removed >= 0 && kept + added <= 1_048_576) return null;
            note("Edit refused. Keep valid UTF-8 within 1 MiB.", true);
            return dest.subSequence(left, right);
        };
        body.setFilters(new InputFilter[]{filter, size});
        body.setKeyListener(keys);
        body.setRawInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            | InputType.TYPE_TEXT_FLAG_MULTI_LINE);
        body.setFocusableInTouchMode(true);
        body.requestFocus();
        editing = true;
        edit.setText("Done");
        check.setText(conflict ? "Compare" : "Review");
        discard.setVisibility(VISIBLE);
        check.setVisibility(VISIBLE);
        note("Local draft · Uninstalling or clearing app data deletes drafts.", false);
        body.addTextChangedListener(new TextWatcher() {
            public void beforeTextChanged(CharSequence s, int start, int count, int after) {
                encodedSize -= bytes(s, start, start + count, crlf);
            }
            public void onTextChanged(CharSequence s, int start, int before, int count) {
                encodedSize += bytes(s, start, start + count, crlf);
            }
            public void afterTextChanged(Editable s) {
                if (!editing || closed) return;
                revision++;
                modified = true;
                note("Saving draft…", false);
                // Continuous typing must not keep pushing the next checkpoint into the future.
                scheduleSave();
            }
        });
        activity.getSystemService(InputMethodManager.class).showSoftInput(body, 0);
    }

    private void note(String text, boolean warning) {
        message.setText((editing && conflict ? "PC changed · " : "") + text);
        message.setTextColor(warning || conflict ? 0xff9a3412 : 0xff215c49);
    }

    private int reviewGeneration;

    void unverified() {
        reviewGeneration++;
        checkedHash = null;
        if (reviewDialog != null) reviewDialog.dismiss();
        if (!modified) note(checkpointed ? "Encrypted draft saved on this phone · PC version unverified"
            : "PC version unverified. Draft kept on this phone.", true);
    }

    void checked(String hash) {
        if (checkedHash != null && !checkedHash.equals(hash)) unverified();
        checkedHash = hash;
        conflict = !baseHash.equals(hash);
        check.setText(conflict ? "Compare" : "Review");
        if (modified) return;
        note(conflict ? "Compare the PC version with your draft."
            : "Base matches. Windows saving is disabled.", conflict);
    }

    private AlertDialog reviewDialog;

    private boolean foreground(boolean comparing) {
        return !closed && editing && !busy && conflict == comparing && activity.getLifecycle().getCurrentState()
            .isAtLeast(androidx.lifecycle.Lifecycle.State.RESUMED);
    }

    void review(String label, String original, boolean pcBom, String pcEnding) {
        boolean comparing = conflict;
        if (!foreground(comparing) || prompt != null || reviewDialog != null) return;
        String server = source.serverId(), id = root, file = path, hash = baseHash, endings = newline;
        String text = body.getText().toString();
        boolean hasBom = bom;
        int page = generation, version = revision, reviewId = ++reviewGeneration;
        IO.execute(() -> {
            try {
                if (comparing) {
                    ChangedRange range = new ChangedRange(original.replace('\r', '\n'), text);
                    String phoneEnding = text.indexOf('\n') < 0 ? "none" : endings.equals("crlf") ? "crlf" : "lf";
                    main.post(() -> {
                        if (page == generation && version == revision && reviewId == reviewGeneration &&
                                foreground(true) && prompt == null && reviewDialog == null) {
                            compare(range, pcBom, pcEnding, phoneEnding);
                        }
                    });
                    return;
                }
                SaveReview update = new SaveReview(server, id, label, file, hash, original, text, hasBom, endings);
                main.post(() -> {
                    if (page != generation || version != revision || reviewId != reviewGeneration || !foreground(false) || prompt != null) {
                        update.cancel();
                        return;
                    }
                    byte[] nonce = update.begin(android.os.SystemClock.elapsedRealtime());
                    if (nonce == null) {
                        update.cancel();
                        note("Wait six seconds between reviews.", true);
                        return;
                    }
                    AlertDialog dialog = new AlertDialog.Builder(activity).setTitle("Review draft update")
                        .setMessage(update.summary()).setNegativeButton("Cancel", null)
                        .setPositiveButton("Verify", (d, which) -> {
                            if (foreground(false) && page == generation && version == revision && reviewId == reviewGeneration &&
                                    update.consume(nonce, android.os.SystemClock.elapsedRealtime(),
                                        source.serverId(), root, path, baseHash)) reload.run();
                            else note("Review expired. Check the draft again.", true);
                        }).create();
                    reviewDialog = dialog;
                    Runnable expire = dialog::dismiss;
                    dialog.setOnDismissListener(d -> {
                        main.removeCallbacks(expire);
                        update.cancel();
                        if (reviewDialog == dialog) reviewDialog = null;
                    });
                    dialog.getWindow().addFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE);
                    dialog.show();
                    dialog.getButton(AlertDialog.BUTTON_POSITIVE).setFilterTouchesWhenObscured(true);
                    main.postDelayed(expire, 60_000);
                });
            } catch (Exception failure) {
                main.post(() -> {
                    if (page == generation && reviewId == reviewGeneration) note(comparing
                        ? "Couldn’t compare these versions. Check the 20,000-line limit."
                        : "Couldn’t verify the original bytes. Review stopped.", true);
                });
            }
        });
    }

    private void compare(ChangedRange range, boolean pcBom, String pcEnding, String phoneEnding) {
        LinearLayout panel = new LinearLayout(activity);
        panel.setOrientation(VERTICAL);
        int pad = Math.round(16 * getResources().getDisplayMetrics().density);
        panel.setPadding(pad, pad, pad, 0);
        TextView summary = new TextView(activity);
        summary.setText(range.removed + range.added == 0 ? "Text matches after normalizing line endings."
            : "Changed range starts at line " + range.line + ". Both copies stay unchanged.");
        panel.addView(summary);
        excerpt(panel, "Windows", range.removed, pcBom, pcEnding, range.pc);
        excerpt(panel, "Phone draft", range.added, bom, phoneEnding, range.phone);
        android.widget.ScrollView scroll = new android.widget.ScrollView(activity);
        scroll.addView(panel);
        AlertDialog dialog = new AlertDialog.Builder(activity).setTitle("Compare changes")
            .setView(scroll)
            .setNegativeButton("Close", null).create();
        reviewDialog = dialog;
        dialog.setOnDismissListener(d -> { if (reviewDialog == dialog) reviewDialog = null; });
        dialog.getWindow().addFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE);
        dialog.show();
    }

    private void excerpt(LinearLayout panel, String side, int lines, boolean hasBom, String endings, String text) {
        TextView heading = new TextView(activity);
        heading.setText(side + " · " + lines + (lines == 1 ? " line" : " lines") + " · "
            + endings.toUpperCase(java.util.Locale.ROOT) + (hasBom ? " · BOM" : ""));
        heading.setTypeface(android.graphics.Typeface.DEFAULT_BOLD);
        panel.addView(heading);
        if (lines == 0) return;
        PrivateInput code = new PrivateInput(activity, null);
        code.setKeyListener(null);
        code.setFocusable(false);
        code.setLongClickable(false);
        code.setSingleLine(false);
        code.setTypeface(android.graphics.Typeface.MONOSPACE);
        code.setTextSize(13);
        code.setText(text);
        panel.addView(code);
    }

    void leave(Runnable done) {
        if (busy) return;
        if (!modified) {
            reset();
            done.run();
        } else {
            lock(true);
            save(() -> { reset(); done.run(); }, true);
        }
    }

    private void lock(boolean value) {
        busy = value;
        body.setEnabled(!value);
        edit.setEnabled(!value);
        discard.setEnabled(!value);
        check.setEnabled(!value);
    }

    private void scheduleSave() {
        if (scheduled || saving || busy || closed || !modified) return;
        scheduled = true;
        main.postDelayed(autosave, 350);
    }

    private void save(Runnable done, boolean leaving) {
        main.removeCallbacks(autosave);
        scheduled = false;
        if (!modified) return;
        saving = true;
        String id = root, file = path, hash = baseHash, endings = newline, text = body.getText().toString();
        boolean hasBom = bom;
        int page = generation, version = revision;
        IO.execute(() -> {
            try {
                store.put(id, file, hash, hasBom, endings, text, leaving);
                main.post(() -> {
                    if (page != generation || busy && !leaving) return;
                    saving = false;
                    if (revision != version) { scheduleSave(); return; }
                    modified = false;
                    checkpointed = true;
                    note("Encrypted draft saved on this phone", false);
                    if (done != null) done.run();
                });
            } catch (Exception failure) {
                main.post(() -> {
                    if (closed && leaving) warn("Draft write failed. Free space and reopen Live files before restarting.");
                    if (page != generation || busy && !leaving) return;
                    saving = false;
                    if (revision != version) { scheduleSave(); return; }
                    lock(false);
                    note("Draft unsaved. Check the 1 MiB / 20 draft limits or unlock storage. Retry with Done.", true);
                });
            }
        });
    }

    private void confirmDiscard() {
        if (busy || closed || prompt != null) return;
        prompt = new AlertDialog.Builder(activity).setTitle("Discard local draft?")
            .setMessage("This deletes the phone copy. The Windows file stays unchanged.")
            .setNegativeButton("Cancel", null)
            .setPositiveButton("Discard", (dialog, which) -> {
                main.removeCallbacks(autosave);
                lock(true);
                int page = generation;
                String id = root, file = path;
                IO.execute(() -> {
                    try {
                        store.remove(id, file);
                        main.post(() -> {
                            if (generation == page) { reset(); reload.run(); }
                        });
                    } catch (Exception error) {
                        main.post(() -> {
                            if (generation != page) return;
                            // Discard canceled a queued save or suppressed its completion while locked.
                            scheduled = saving = false;
                            lock(false);
                            note("Couldn’t discard this draft.", true);
                            scheduleSave();
                        });
                    }
                });
            }).create();
        prompt.setOnDismissListener(d -> prompt = null);
        prompt.show();
        prompt.getButton(AlertDialog.BUTTON_POSITIVE).setFilterTouchesWhenObscured(true);
    }

    void reset() {
        generation++;
        main.removeCallbacks(autosave);
        if (prompt != null) prompt.dismiss();
        if (reviewDialog != null) reviewDialog.dismiss();
        checkedHash = null;
        editing = modified = conflict = busy = scheduled = saving = checkpointed = false;
        recovered = null;
        if (body != null) {
            activity.getSystemService(InputMethodManager.class).hideSoftInputFromWindow(body.getWindowToken(), 0);
            removeView(body);
            body = null;
        }
        discard.setEnabled(true);
        check.setEnabled(true);
        setVisibility(GONE);
    }

    void close(boolean purge) {
        if (closed) return;
        if (modified && !busy && !purge) save(null, true);
        closed = true;
        reset();
        IO.execute(() -> {
            if (store != null) store.close();
            if (purge) {
                try { source.purgeDrafts(); }
                catch (Exception error) {
                    main.post(() -> android.widget.Toast.makeText(activity, "Draft cleanup failed. Forget this PC.",
                        android.widget.Toast.LENGTH_LONG).show());
                }
            }
        });
    }
}
