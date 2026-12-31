package app.bfe.client;

import static androidx.test.espresso.Espresso.onView;
import static androidx.test.espresso.action.ViewActions.click;
import static androidx.test.espresso.assertion.ViewAssertions.matches;
import static androidx.test.espresso.matcher.RootMatchers.isDialog;
import static androidx.test.espresso.matcher.ViewMatchers.isDisplayed;
import static androidx.test.espresso.matcher.ViewMatchers.withHint;
import static androidx.test.espresso.matcher.ViewMatchers.withText;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;

import androidx.lifecycle.Lifecycle;
import androidx.test.core.app.ActivityScenario;
import androidx.test.ext.junit.runners.AndroidJUnit4;
import android.os.CancellationSignal;
import java.nio.charset.StandardCharsets;
import org.junit.Test;
import org.junit.runner.RunWith;

@RunWith(AndroidJUnit4.class)
public class ConnectionCheckTest {
    @Test
    public void onlyCanonicalTailnetIpv4AndExplicitPort() {
        for (String endpoint : new String[]{"100.64.0.0:1", "100.90.1.2:4700", "100.127.255.255:65535"}) {
            assertEquals("https://" + endpoint, ConnectionCheck.origin(endpoint));
        }
        for (String endpoint : new String[]{
            "", "100.63.255.255:443", "100.128.0.0:443", "101.90.1.2:443", "100.90.1.256:443",
            "100.90.01.2:443", "100.90.1.2", "100.90.1.2:0", "100.90.1.2:01", "100.90.1.2:65536",
            "https://100.90.1.2:4700", "100.90.1.2:4700/", "100.90.1.2:4700?x", "100.90.1.2:4700\n",
            "user@100.90.1.2:4700", "127.0.0.1:4700", "localhost:4700", "[::1]:4700", "100.90.1.2:+1"
        }) assertNull(ConnectionCheck.origin(endpoint));
    }

    @Test
    public void acceptsOnlyFullCanonicalFingerprints() {
        String hex = "00".repeat(31) + "ff";
        String encoded = "A".repeat(40) + "AP8";
        assertEquals(hex, ConnectionCheck.pinHex(hex));
        assertEquals(hex, ConnectionCheck.pinHex("sha256-" + hex));
        assertEquals(hex, ConnectionCheck.pinHex(encoded));
        assertEquals("ff".repeat(32), ConnectionCheck.pinHex("_".repeat(42) + "8"));
        for (String pin : new String[]{
            "", hex + " ", "sha256-" + encoded, encoded + "=", "A".repeat(40) + "AP9",
            "a".repeat(42), "/".repeat(42) + "8", "０".repeat(64), "0".repeat(63), hex + "\n"
        }) assertNull(ConnectionCheck.pinHex(pin));
    }

    private static String health(int status, String body) {
        return ConnectionCheck.health(status, body.getBytes(StandardCharsets.UTF_8));
    }

    @Test
    public void onlyHttp200StrictHealthAndCompatibleVersionVerify() {
        String ok = "{\"status\":\"ok\",\"protocolVersion\":{\"major\":1,\"minor\":2}}";
        assertEquals("verified", health(200, ok));
        assertEquals("verified", health(200, " {\"protocolVersion\": {\"minor\":12,\"major\":1}, \"status\":\"ok\"}\n"));
        assertEquals("incompatible", health(200, ok.replace(":2", ":1")));
        assertEquals("incompatible", health(200, ok.replace(":1", ":2")));
        for (int code : new int[]{201, 204, 301, 308, 401, 426, 500}) assertEquals("failed", health(code, ok));
        for (String body : new String[]{
            "", "{}", ok + "{}", "\ufeff" + ok, ok.replace("ok", "down"), ok.replace(":1", ":\"1\""),
            ok.replace(":2", ":2.0"), ok.replace(":2", ":-2"), ok.replace(":2", ":9007199254740992"),
            ok.replace(":2", ":2,\"minor\":2"), ok.replace(":2", ":2,\"other\":0"),
            ok.replace("\"status\":", "\"status\":\"ok\",\"status\":"), ok.replace("\"status\":", "\"x\":0,\"status\":"),
            ok.replace("\"minor\":2", ""), ok.replace("\"major\":1,", ""), ok.replace("\"status\":\"ok\",", ""),
            ok.replace("\"", "'"), ok.replace("\"ok\"", "ok"), ok.replace("ok", "\\ok"), ok + " ".repeat(2048)
        }) assertEquals("failed", health(200, body));
    }

    @Test
    public void cancelledCheckDoesNotCreateTransport() {
        CancellationSignal signal = new CancellationSignal();
        signal.cancel();
        assertEquals("cancelled", ConnectionCheck.run("invalid", "", signal));
    }

    @Test
    public void nativeOnlyPromptCancelsOnPause() {
        try (ActivityScenario<MainActivity> scenario = ActivityScenario.launch(MainActivity.class)) {
            scenario.onActivity(activity -> {
                assertNull(activity.getBridge().getPlugin("Bfe"));
                activity.findViewById(R.id.check_pc).performClick();
                activity.findViewById(R.id.check_pc).performClick();
            });
            onView(withHint("100.90.1.2:4700")).inRoot(isDialog()).check(matches(isDisplayed()));
            onView(withText("Check")).inRoot(isDialog()).perform(click());
            onView(withText("Cancel")).inRoot(isDialog()).perform(click());
            onView(withText("Check PC")).perform(click());
            onView(withText("Check")).inRoot(isDialog()).check(matches(isDisplayed()));
            scenario.moveToState(Lifecycle.State.CREATED);
            scenario.moveToState(Lifecycle.State.RESUMED);
            onView(withText("Check PC")).check(matches(isDisplayed()));
        }
    }
}
