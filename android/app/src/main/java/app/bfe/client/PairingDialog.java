package app.bfe.client;

import android.hardware.biometrics.BiometricManager;
import android.hardware.biometrics.BiometricPrompt;
import android.os.Build;
import android.os.CancellationSignal;
import android.text.InputFilter;
import android.text.InputType;
import android.view.View;
import android.view.ViewGroup;
import android.view.inputmethod.EditorInfo;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import androidx.appcompat.app.AlertDialog;
import androidx.appcompat.app.AppCompatActivity;
import androidx.lifecycle.DefaultLifecycleObserver;
import androidx.lifecycle.Lifecycle;
import androidx.lifecycle.LifecycleOwner;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

/**
 * Native pairing UI. The invite is pasted into a native dialog (no QR scan
 * surface exists yet), the correlation code is shown natively, and no
 * pairing secret, receipt or token ever reaches the WebView.
 */
final class PairingDialog implements DefaultLifecycleObserver {
    private interface VaultCall<T> { T run(boolean retry) throws Exception; }

    private final AppCompatActivity activity;
    private final LivePairing pairing;
    private final ExecutorService executor = Executors.newSingleThreadExecutor();
    private final View liveButton;
    private AlertDialog prompt;
    private volatile CancellationSignal signal;
    private LiveBrowser browser;
    private volatile boolean closed;
    private boolean biometricActive;

    PairingDialog(AppCompatActivity activity, View liveButton) {
        this.activity = activity;
        this.pairing = new LivePairing(activity);
        this.liveButton = liveButton;
        if (liveButton != null) liveButton.setVisibility(View.GONE);
    }

    private boolean foreground() {
        return !closed && !activity.isFinishing() && !activity.isDestroyed()
            && activity.getLifecycle().getCurrentState() == Lifecycle.State.RESUMED;
    }

    private CancellationSignal newSignal() {
        if (signal != null) signal.cancel();
        signal = new CancellationSignal();
        return signal;
    }

    private <T> T withUnlock(VaultCall<T> call) throws Exception {
        try {
            return call.run(false);
        } catch (PairingVault.AuthenticationRequired locked) {
            CancellationSignal active = signal;
            promptUnlock(active).get(60, TimeUnit.SECONDS);
            active.throwIfCanceled();
            return call.run(true);
        }
    }

    private CompletableFuture<Void> promptUnlock(CancellationSignal active) {
        CompletableFuture<Void> future = new CompletableFuture<>();
        activity.runOnUiThread(() -> {
            if (!foreground() || active.isCanceled() || Build.VERSION.SDK_INT < 30) {
                future.completeExceptionally(new java.io.IOException("cancelled"));
                return;
            }
            try {
                biometricActive = true;
                BiometricPrompt.Builder builder = new BiometricPrompt.Builder(activity)
                    .setTitle("Unlock BF&E pairing")
                    .setSubtitle("Confirm it’s you to use the saved PC connection.")
                    .setConfirmationRequired(false);
                builder.setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG
                    | BiometricManager.Authenticators.DEVICE_CREDENTIAL);
                BiometricPrompt prompt = builder.build();
                prompt.authenticate(active,
                    activity.getMainExecutor(),
                    new BiometricPrompt.AuthenticationCallback() {
                        @Override public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult result) {
                            biometricActive = false;
                            future.complete(null);
                        }

                        @Override public void onAuthenticationError(int errorCode, CharSequence errString) {
                            biometricActive = false;
                            future.completeExceptionally(new java.io.IOException("unlock failed"));
                        }
                    });
            } catch (Exception error) {
                biometricActive = false;
                future.completeExceptionally(error);
            }
        });
        return future;
    }

    void showPair() {
        if (prompt != null || (browser != null && browser.isOpen()) || !foreground()) return;
        if (Build.VERSION.SDK_INT < 30 || !activity.getSystemService(android.app.KeyguardManager.class).isDeviceSecure()) {
            showMessage("Screen lock required", "Pairing requires Android 11 or later and a secure screen lock.", "OK", null);
            return;
        }
        CancellationSignal active = newSignal();
        showProgress("Pair PC", "Checking the saved pairing…");
        executor.execute(() -> {
            LivePairing.State loaded;
            try {
                loaded = withUnlock(retry -> pairing.loadSaved());
                if (loaded != null && pairing.isConnected() && pairing.needsAck()) {
                    withUnlock(auth -> {
                        if (!auth) pairing.resumeAck(active);
                        else pairing.finishSave(active);
                        return null;
                    });
                }
            } catch (Exception error) {
                activity.runOnUiThread(() -> {
                    if (foreground() && signal == active && !active.isCanceled()) {
                        dismissPrompt();
                        showMessage("Couldn’t open pairing", "Unlock your phone and check the connection, then tap Pair PC to retry.", "Forget PC", () -> confirmForget(() -> {}));
                    }
                });
                return;
            }
            activity.runOnUiThread(() -> {
                if (!foreground() || signal != active || active.isCanceled()) return;
                dismissPrompt();
                updateLiveButton();
                if (pairing.isConnected()) showConnected();
                else if (pairing.isPending()) showCodeDialog(pairing.state().code);
                else showPaste();
            });
        });
    }

    void openBrowser() {
        if ((browser != null && browser.isOpen()) || !foreground() || Build.VERSION.SDK_INT < 30) return;
        CancellationSignal active = newSignal();
        executor.execute(() -> {
            try {
                {
                    LivePairing.State loaded = withUnlock(retry -> pairing.loadSaved());
                    if (loaded == null || !pairing.isConnected()) throw new java.io.IOException("not paired");
                    if (pairing.needsAck()) {
                        withUnlock(auth -> {
                            if (!auth) pairing.resumeAck(active);
                            else pairing.finishSave(active);
                            return null;
                        });
                    }
                }
                withUnlock(auth -> {
                    if (!auth) return pairing.verifyInfo(active);
                    pairing.finishSave(active);
                    throw new java.io.IOException("credential rejected");
                });
            } catch (Exception error) {
                activity.runOnUiThread(() -> {
                    updateLiveButton();
                    if (foreground() && signal == active && !active.isCanceled()) {
                        if (error instanceof LivePairing.Incompatible)
                            showMessage("Incompatible PC server", "Update the BF&E server before reopening Live files.", "OK", null);
                        else showMessage("Couldn’t connect", "Check the PC, Tailnet connection and saved identity. If access was revoked, start a new pairing.", "Pair PC", this::showPair);
                    }
                });
                return;
            }
            activity.runOnUiThread(() -> {
                if (foreground() && signal == active && !active.isCanceled()) openBrowserNow();
            });
        });
    }

    private void openBrowserNow() {
        if (browser != null && browser.isOpen()) return;
        ViewGroup container = activity.findViewById(android.R.id.content);
        browser = new LiveBrowser(activity, container, pairing.source(), () -> {
            browser = null;
            updateLiveButton();
            pairing.closeMemory();
        });
        browser.show();
        updateLiveButton();
    }

    private void showPaste() {
        if (!foreground()) return;
        ScrollView scroll = new ScrollView(activity);
        LinearLayout form = new LinearLayout(activity);
        form.setOrientation(LinearLayout.VERTICAL);
        int padding = Math.round(24 * activity.getResources().getDisplayMetrics().density);
        form.setPadding(padding, padding / 2, padding, 0);
        scroll.addView(form);
        TextView explanation = new TextView(activity);
        explanation.setText("On your PC, run: bfe pair --root <folder-id>:read\nCopy only the full qr object, including its braces. This one-time secret is on your clipboard. BF&E clears the matching clipboard item when you continue.");
        form.addView(explanation);
        EditText inviteField = field(form, "Pairing invite", "Paste invite text");
        AlertDialog dialog = new AlertDialog.Builder(activity)
            .setTitle("Pair this phone")
            .setView(scroll)
            .setNegativeButton("Cancel", null)
            .setPositiveButton("Continue", null)
            .create();
        prompt = dialog;
        dialog.setOnDismissListener(ignored -> {
            if (prompt == dialog) prompt = null;
        });
        dialog.getWindow().addFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE);
        dialog.show();
        View go = dialog.getButton(AlertDialog.BUTTON_POSITIVE);
        go.setFilterTouchesWhenObscured(true);
        go.setOnClickListener(ignored -> {
            if (prompt != dialog || !dialog.isShowing() || !foreground()) return;
            LivePairing.Invite invite;
            try {
                invite = pairing.parseInvite(inviteField.getText().toString());
            } catch (Exception invalid) {
                inviteField.setError("Paste the full pairing invite text from the PC.");
                inviteField.requestFocus();
                return;
            }
            android.content.ClipboardManager clipboard = activity.getSystemService(android.content.ClipboardManager.class);
            android.content.ClipData clip = clipboard.getPrimaryClip();
            if (Build.VERSION.SDK_INT >= 30 && clip != null && clip.getItemCount() == 1 && android.text.TextUtils.equals(
                    clip.getItemAt(0).getText(), inviteField.getText())) clipboard.clearPrimaryClip();
            inviteField.setText("");
            if (pairing.conflictsWithSaved(invite)) {
                dialog.dismiss();
                showIdentityChanged(invite);
            } else if (pairing.isConnected()) {
                dialog.dismiss();
                showConnected();
            } else if (pairing.isPending()) {
                dialog.dismiss();
                showCodeDialog(pairing.state().code);
            } else {
                dialog.dismiss();
                showConfirmIdentity(invite);
            }
        });
    }

    private void showIdentityChanged(LivePairing.Invite invite) {
        LivePairing.State saved = pairing.state();
        showMessage("PC identity changed", "Saved: " + saved.origin + "\n" + saved.serverId + "\n" + saved.fpHex
            + "\n\nInvite: " + invite.origin + "\n" + invite.serverId + "\n" + invite.fpHex
            + "\n\nConnection blocked. This build cannot update a saved identity.", "OK", null);
    }

    private void showConfirmIdentity(LivePairing.Invite invite) {
        String grouped = invite.fpHex.replaceAll("(.{4})", "$1 ").trim();
        AlertDialog dialog = new AlertDialog.Builder(activity)
            .setTitle("Pair with this PC?")
            .setMessage("PC address: " + invite.origin
                + "\nServer: " + invite.serverId
                + "\nKey fingerprint: " + grouped + "…"
                + "\nSecurity level: " + invite.securityEpoch
                + "\n\nPair only if you started pairing on your PC within the last two minutes.")
            .setNegativeButton("Cancel", null)
            .setPositiveButton("Pair", null)
            .create();
        prompt = dialog;
        dialog.setOnDismissListener(ignored -> {
            if (prompt == dialog) prompt = null;
        });
        dialog.show();
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).setFilterTouchesWhenObscured(true);
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(ignored -> {
            if (prompt != dialog || !foreground()) return;
            dialog.dismiss();
            startExchange(invite);
        });
    }

    private void startExchange(LivePairing.Invite invite) {
        CancellationSignal active = newSignal();
        showProgress("Pairing…", "Creating a one-time code for this phone.");
        executor.execute(() -> {
            String code;
            try {
                code = withUnlock(auth -> {
                    if (!auth) return pairing.begin(invite, active);
                    pairing.finishSave(active);
                    return pairing.state().code;
                });
            } catch (Exception error) {
                activity.runOnUiThread(() -> {
                    if (foreground() && signal == active && !active.isCanceled()) {
                        dismissPrompt();
                        showMessage("Pairing failed", "The PC refused this invite or it expired. Start pairing again on the PC and paste a fresh invite.", "OK", null);
                    }
                });
                return;
            }
            activity.runOnUiThread(() -> {
                if (foreground() && signal == active && !active.isCanceled()) {
                    dismissPrompt();
                    showCodeDialog(code);
                }
            });
        });
    }

    private void showCodeDialog(String code) {
        if (!foreground() || pairing.state() == null) return;
        LinearLayout form = new LinearLayout(activity);
        form.setOrientation(LinearLayout.VERTICAL);
        int padding = Math.round(24 * activity.getResources().getDisplayMetrics().density);
        form.setPadding(padding, padding / 2, padding, 0);
        TextView explanation = new TextView(activity);
        explanation.setText("Compare this code with the PC, then on the PC run:\nbfe devices approve " + pairing.state().deviceId);
        form.addView(explanation);
        TextView codeView = new TextView(activity);
        codeView.setText(code);
        codeView.setTextSize(36);
        codeView.setTypeface(codeView.getTypeface(), android.graphics.Typeface.BOLD);
        codeView.setGravity(android.view.Gravity.CENTER);
        codeView.setPadding(0, padding / 2, 0, padding / 2);
        form.addView(codeView);
        TextView waiting = new TextView(activity);
        waiting.setText("Waiting for PC approval…");
        form.addView(waiting);
        CancellationSignal active = newSignal();
        AlertDialog dialog = new AlertDialog.Builder(activity)
            .setTitle("Compare the codes")
            .setView(form)
            .setNegativeButton("Cancel", (d, which) -> active.cancel())
            .setNeutralButton("Forget PC", (d, which) -> confirmForget(() -> {}))
            .create();
        prompt = dialog;
        dialog.setOnDismissListener(ignored -> {
            if (prompt == dialog) prompt = null;
            active.cancel();
        });
        dialog.getWindow().addFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE);
        dialog.show();
        executor.execute(() -> pollLoop(active, dialog));
    }

    private void pollLoop(CancellationSignal active, AlertDialog dialog) {
        long deadline = System.currentTimeMillis() + 9 * 60_000L;
        int errors = 0;
        while (!closed && !active.isCanceled() && System.currentTimeMillis() < deadline) {
            try {
                Thread.sleep(2000);
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                return;
            }
            if (closed || active.isCanceled() || !pairing.isPending()) return;
            LivePairing.Poll result;
            try {
                result = withUnlock(retry -> retry ? approveAfterUnlock(active) : pairing.pollOnce(active));
                errors = 0;
            } catch (Exception error) {
                if (active.isCanceled() || closed) return;
                if (!pairing.isPending() || ++errors >= 15) {
                    pairing.closeMemory();
                    finishPoll(dialog, null);
                    return;
                }
                continue;
            }
            if (result == LivePairing.Poll.APPROVED) {
                finishPoll(dialog, LivePairing.Poll.APPROVED);
                return;
            }
            if (result == LivePairing.Poll.FAILED) {
                finishPoll(dialog, LivePairing.Poll.FAILED);
                return;
            }
        }
        if (!closed && !active.isCanceled()) finishPoll(dialog, null);
    }

    private LivePairing.Poll approveAfterUnlock(CancellationSignal active) throws Exception {
        pairing.finishSave(active);
        return pairing.isConnected() ? LivePairing.Poll.APPROVED : LivePairing.Poll.FAILED;
    }

    private void finishPoll(AlertDialog dialog, LivePairing.Poll result) {
        activity.runOnUiThread(() -> {
            if (!foreground() || prompt != dialog || !dialog.isShowing()) return;
            updateLiveButton();
            if (prompt == dialog) prompt = null;
            if (dialog.isShowing()) dialog.dismiss();
            if (result == LivePairing.Poll.APPROVED) {
                showMessage("PC paired", "Browse live files and edit encrypted drafts on this phone. Windows saving is disabled.", "Open files", this::openBrowser);
            } else if (result == LivePairing.Poll.FAILED) {
                showMessage("Pairing failed", "The PC denied or expired this pairing. Start pairing again on the PC.", "OK", null);
            } else {
                showMessage("Pairing interrupted", "Check the PC connection and tap Pair PC to resume from the last saved step.", "Retry", this::showPair);
            }
        });
    }

    private void showConnected() {
        if (!foreground() || pairing.state() == null) return;
        AlertDialog dialog = new AlertDialog.Builder(activity)
            .setTitle("PC paired")
            .setMessage("Paired with " + pairing.state().origin + ". Drafts stay on this phone. Windows saving is disabled.")
            .setNegativeButton("Close", null)
            .setNeutralButton("Forget PC", (d, which) -> confirmForget(() -> {}))
            .setPositiveButton("Open files", (d, which) -> openBrowser())
            .create();
        prompt = dialog;
        dialog.setOnDismissListener(ignored -> {
            if (prompt == dialog) prompt = null;
        });
        dialog.show();
    }

    private void confirmForget(Runnable after) {
        new AlertDialog.Builder(activity)
            .setTitle("Forget this PC?")
            .setMessage("This deletes the saved connection and its encrypted drafts from this phone. Revoke the device separately on the PC.")
            .setNegativeButton("Cancel", null)
            .setPositiveButton("Forget", (d, which) -> executor.execute(() -> {
                try { pairing.forget(); } catch (Exception error) {
                    activity.runOnUiThread(() -> showMessage("Couldn’t forget PC", "Revoke access on your PC.", "OK", null));
                    return;
                }
                activity.runOnUiThread(() -> {
                    updateLiveButton();
                    if (foreground()) after.run();
                });
            }))
            .show();
    }

    private void showProgress(String title, String message) {
        if (!foreground()) return;
        AlertDialog dialog = new AlertDialog.Builder(activity)
            .setTitle(title)
            .setMessage(message)
            .setCancelable(false)
            .setNegativeButton("Cancel", (d, which) -> {
                if (signal != null) signal.cancel();
            })
            .create();
        prompt = dialog;
        dialog.setOnDismissListener(ignored -> {
            if (prompt == dialog) prompt = null;
        });
        dialog.show();
    }

    private void showMessage(String title, String message, String positive, Runnable action) {
        if (!foreground()) return;
        AlertDialog.Builder builder = new AlertDialog.Builder(activity)
            .setTitle(title)
            .setMessage(message)
            .setNegativeButton("Close", null);
        if (action != null) builder.setPositiveButton(positive, (d, which) -> action.run());
        else builder.setPositiveButton(positive, null);
        AlertDialog dialog = builder.create();
        prompt = dialog;
        dialog.setOnDismissListener(ignored -> {
            if (prompt == dialog) prompt = null;
        });
        dialog.show();
    }

    private void dismissPrompt() {
        if (prompt != null) {
            AlertDialog current = prompt;
            prompt = null;
            current.dismiss();
        }
    }

    private void cancelActive() {
        if (signal != null) signal.cancel();
        dismissPrompt();
        if (browser != null) browser.close();
    }

    private void updateLiveButton() {
        if (liveButton != null) {
            liveButton.setVisibility(pairing.isConnected() ? View.VISIBLE : View.GONE);
        }
    }

    private static EditText field(LinearLayout form, String label, String example) {
        EditText input = new EditText(form.getContext());
        input.setId(View.generateViewId());
        input.setHint(example);
        input.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            | InputType.TYPE_TEXT_FLAG_MULTI_LINE);
        input.setMaxLines(6);
        input.setFilters(new InputFilter[]{new InputFilter.LengthFilter(2048)});
        input.setTextDirection(View.TEXT_DIRECTION_LTR);
        input.setImeOptions(EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING);
        input.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
        if (Build.VERSION.SDK_INT >= 30) input.setImportantForContentCapture(View.IMPORTANT_FOR_CONTENT_CAPTURE_NO);
        input.setSaveEnabled(false);
        TextView title = new TextView(form.getContext());
        title.setPadding(0, form.getPaddingTop(), 0, 0);
        title.setText(label);
        title.setLabelFor(input.getId());
        form.addView(title);
        form.addView(input);
        return input;
    }

    @Override public void onPause(LifecycleOwner owner) {
        // The system unlock prompt may pause this activity; cancelling then
        // would abandon the very authentication the vault is waiting for.
        if (!biometricActive) {
            cancelActive();
            executor.execute(pairing::closeMemory);
        }
    }

    @Override public void onDestroy(LifecycleOwner owner) {
        closed = true;
        cancelActive();
        pairing.closeMemory();
        executor.shutdownNow();
    }
}
