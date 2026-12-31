package app.bfe.client;

import android.os.CancellationSignal;
import android.text.InputFilter;
import android.text.InputType;
import android.view.View;
import android.view.inputmethod.EditorInfo;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import androidx.appcompat.app.AlertDialog;
import androidx.appcompat.app.AppCompatActivity;
import androidx.lifecycle.Lifecycle;
import androidx.lifecycle.DefaultLifecycleObserver;
import androidx.lifecycle.LifecycleOwner;
import java.util.concurrent.CompletableFuture;

final class PcCheckDialog implements DefaultLifecycleObserver {
    private final AppCompatActivity activity;
    private AlertDialog prompt;
    private CancellationSignal active;

    PcCheckDialog(AppCompatActivity activity) {
        this.activity = activity;
    }

    private static boolean foreground(AppCompatActivity activity) {
        return !activity.isFinishing() && !activity.isDestroyed()
            && activity.getLifecycle().getCurrentState() == Lifecycle.State.RESUMED;
    }

    void show() {
        if (prompt != null || !foreground(activity)) return;
        ScrollView scroll = new ScrollView(activity);
        LinearLayout form = new LinearLayout(activity);
        form.setOrientation(LinearLayout.VERTICAL);
        int padding = Math.round(24 * activity.getResources().getDisplayMetrics().density);
        form.setPadding(padding, padding / 2, padding, 0);
        scroll.addView(form);
        TextView explanation = new TextView(activity);
        explanation.setText(R.string.pc_check_intro);
        form.addView(explanation);
        EditText address = field(form, "PC Tailnet IPv4 and port", "100.90.1.2:4700");
        EditText fingerprint = field(form, "Public SPKI SHA-256", "Hex or base64url");
        AlertDialog dialog = new AlertDialog.Builder(activity)
            .setTitle("Check PC connection")
            .setView(scroll)
            .setNegativeButton("Cancel", null)
            .setPositiveButton("Check", null)
            .create();
        prompt = dialog;
        dialog.setOnDismissListener(ignored -> {
            if (prompt == dialog) prompt = null;
        });
        dialog.show();
        View check = dialog.getButton(AlertDialog.BUTTON_POSITIVE);
        check.setFilterTouchesWhenObscured(true);
        check.setOnClickListener(ignored -> {
            if (prompt != dialog || !dialog.isShowing() || !foreground(activity)) return;
            String origin = ConnectionCheck.origin(address.getText().toString());
            String pin = ConnectionCheck.pinHex(fingerprint.getText().toString());
            if (origin == null) {
                address.setError("Enter a Tailnet address and port, e.g. 100.90.1.2:4700");
                address.requestFocus();
                return;
            }
            if (pin == null) {
                fingerprint.setError("Enter 64 hex digits or 43 base64url characters");
                fingerprint.requestFocus();
                return;
            }
            prompt = null;
            dialog.dismiss();
            CancellationSignal request = new CancellationSignal();
            active = request;
            prompt = new AlertDialog.Builder(activity).setTitle("Checking PC…")
                .setMessage("Verifying the certificate and BF&E version.")
                .setNegativeButton("Cancel", (d, which) -> cancel()).create();
            prompt.setOnCancelListener(d -> cancel());
            prompt.show();
            CompletableFuture.supplyAsync(() -> ConnectionCheck.run(origin, pin, request))
                .whenComplete((state, error) -> activity.runOnUiThread(() -> {
                    if (active != request) return;
                    active = null;
                    if (!foreground(activity)) {
                        cancel();
                        return;
                    }
                    boolean verified = "verified".equals(state);
                    prompt.setTitle(verified ? "PC verified" : "Couldn’t verify PC");
                    prompt.setMessage(verified ? "The connection check passed. Use Pair PC to connect this phone to that PC."
                        : "incompatible".equals(state) ? "The PC and this app need compatible BF&E versions."
                        : "Check Tailscale, the address and the public key fingerprint. No connection was saved.");
                    prompt.getButton(AlertDialog.BUTTON_NEGATIVE).setText(R.string.done);
                }));
        });
    }

    private static EditText field(LinearLayout form, String label, String example) {
        EditText input = new EditText(form.getContext());
        input.setId(View.generateViewId());
        input.setHint(example);
        input.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            | InputType.TYPE_TEXT_FLAG_MULTI_LINE);
        input.setMaxLines(4);
        input.setFilters(new InputFilter[]{new InputFilter.LengthFilter(128)});
        input.setTextDirection(View.TEXT_DIRECTION_LTR);
        input.setImeOptions(EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING);
        input.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
        input.setSaveEnabled(false);
        TextView title = new TextView(form.getContext());
        title.setPadding(0, form.getPaddingTop(), 0, 0);
        title.setText(label);
        title.setLabelFor(input.getId());
        form.addView(title);
        form.addView(input);
        return input;
    }

    private void cancel() {
        if (active != null) {
            active.cancel();
            active = null;
        }
        if (prompt != null) {
            prompt.dismiss();
            prompt = null;
        }
    }

    @Override public void onPause(LifecycleOwner owner) { cancel(); }
}
