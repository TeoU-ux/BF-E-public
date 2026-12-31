package app.bfe.client;

import android.content.Context;
import android.util.AttributeSet;
import android.view.ActionMode;
import android.view.Menu;
import android.view.MenuItem;
import android.view.textclassifier.TextClassifier;
import androidx.appcompat.widget.AppCompatEditText;

/** Do not offer selected PC text to the clipboard, sharing or PROCESS_TEXT handlers. */
public class PrivateInput extends AppCompatEditText {
    public PrivateInput(Context context, AttributeSet attrs) {
        super(context, attrs);
        setSaveEnabled(false);
        setImportantForAutofill(IMPORTANT_FOR_AUTOFILL_NO);
        if (android.os.Build.VERSION.SDK_INT >= 30) setImportantForContentCapture(IMPORTANT_FOR_CONTENT_CAPTURE_NO);
        setTextClassifier(TextClassifier.NO_OP);
        ActionMode.Callback disabled = new ActionMode.Callback() {
            public boolean onCreateActionMode(ActionMode mode, Menu menu) { return false; }
            public boolean onPrepareActionMode(ActionMode mode, Menu menu) { return false; }
            public boolean onActionItemClicked(ActionMode mode, MenuItem item) { return false; }
            public void onDestroyActionMode(ActionMode mode) {}
        };
        setCustomSelectionActionModeCallback(disabled);
        setCustomInsertionActionModeCallback(disabled);
    }

    @Override public boolean onTextContextMenuItem(int id) {
        return (id == android.R.id.undo || id == android.R.id.redo || id == android.R.id.selectAll)
            && super.onTextContextMenuItem(id);
    }
}
