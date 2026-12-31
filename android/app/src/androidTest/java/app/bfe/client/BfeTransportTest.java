package app.bfe.client;

import android.content.Intent;
import android.os.Bundle;
import android.os.CancellationSignal;
import android.widget.TextView;
import androidx.test.core.app.ActivityScenario;
import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;
import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.SSLPeerUnverifiedException;
import org.junit.Assume;
import org.junit.Test;
import org.junit.runner.RunWith;

import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

/**
 * Emulator demo checks for the internal direct-TLS transport. The server URL and
 * pin are supplied only as instrumentation arguments against disposable state;
 * production pairing/configuration is a later slice and no credential is used.
 */
@RunWith(AndroidJUnit4.class)
public class BfeTransportTest {
    private static String arg(String name) {
        Bundle args = InstrumentationRegistry.getArguments();
        return args == null ? null : args.getString(name);
    }

    private static BfeTransport transport(String urlKey, String pinKey) throws Exception {
        String url = arg(urlKey);
        String pin = arg(pinKey);
        Assume.assumeTrue(url != null && pin != null);
        return BfeTransport.forIpOrigin(url, pin);
    }

    @Test
    public void cancellationInterruptsPendingHandshake() throws Exception {
        try (ServerSocket listener = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"));
             BfeTransport client = BfeTransport.forIpOrigin("https://127.0.0.1:" + listener.getLocalPort(), "00".repeat(32))) {
            listener.setSoTimeout(5000);
            CancellationSignal signal = new CancellationSignal();
            CompletableFuture<Boolean> stopped = CompletableFuture.supplyAsync(() -> {
                try {
                    client.get("/api/v1/health", signal);
                    return false;
                } catch (java.io.IOException expected) {
                    return signal.isCanceled();
                }
            });
            try (Socket pending = listener.accept()) {
                pending.setSoTimeout(5000);
                assertTrue(pending.getInputStream().read() >= 0);
                signal.cancel();
                assertTrue(stopped.get(3, TimeUnit.SECONDS));
            }
        }
    }

    @Test
    public void healthAcceptsHybridGroupAndExactIp() throws Exception {
        try (BfeTransport transport = transport("bfeDemoUrl", "bfeDemoPin")) {
            BfeTransport.Response response = transport.get("/api/v1/health");
            assertEquals(200, response.status);
            assertEquals("TLSv1.3", response.protocol);
            assertEquals(BfeTransport.REQUIRED_GROUP, response.group);
            BfeTransport.Response second = transport.get("/api/v1/health");
            assertEquals(200, second.status);
            assertEquals(BfeTransport.REQUIRED_GROUP, second.group);
        }
        assertEquals("verified", ConnectionCheck.run(arg("bfeDemoUrl"), arg("bfeDemoPin"), new CancellationSignal()));
    }

    @Test
    public void demoActivityShowsHealth() throws Exception {
        String url = arg("bfeDemoUrl");
        String pin = arg("bfeDemoPin");
        Assume.assumeTrue(url != null && pin != null);
        Intent intent = new Intent(InstrumentationRegistry.getInstrumentation().getTargetContext(), DemoActivity.class);
        intent.putExtra("bfeDemoUrl", url);
        intent.putExtra("bfeDemoPin", pin);
        AtomicReference<String> text = new AtomicReference<>("");
        try (ActivityScenario<DemoActivity> scenario = ActivityScenario.launch(intent)) {
            long deadline = System.currentTimeMillis() + 15_000;
            while (System.currentTimeMillis() < deadline) {
                scenario.onActivity(activity -> {
                    TextView view = activity.findViewById(android.R.id.text1);
                    if (view != null && view.getText() != null) text.set(view.getText().toString());
                });
                if (text.get().contains("HTTP 200")) break;
                Thread.sleep(100);
            }
        }
        assertTrue(text.get(), text.get().contains("HTTP 200"));
        assertTrue(text.get(), text.get().contains(BfeTransport.REQUIRED_GROUP));
    }

    @Test
    public void wrongPinRejectsBeforeHealth() throws Exception {
        String url = arg("bfeDemoUrl");
        Assume.assumeTrue(url != null);
        try (BfeTransport transport = BfeTransport.forIpOrigin(url, "00".repeat(32))) {
            transport.get("/api/v1/health");
            fail("wrong SPKI pin was accepted");
        } catch (SSLHandshakeException expected) {
            assertTrue(chainContains(expected, "SPKI_PIN"));
        }
    }

    @Test
    public void wrongIpSanRejectsBeforeHealth() throws Exception {
        try (BfeTransport transport = transport("bfeWrongSanUrl", "bfeWrongSanPin")) {
            transport.get("/api/v1/health");
            fail("wrong IP SAN was accepted");
        } catch (SSLHandshakeException expected) {
            assertTrue(chainContains(expected, "EXACT_SAN"));
        }
    }

    @Test
    public void classicalOnlyServerRejectsBeforeHealth() throws Exception {
        try (BfeTransport transport = transport("bfeClassicalUrl", "bfeClassicalPin")) {
            transport.get("/api/v1/health");
            fail("classical-only TLS handshake was accepted");
        } catch (SSLHandshakeException | SSLPeerUnverifiedException expected) {
            // The runner additionally asserts that the classical server saw no HTTP request.
        }
    }

    @Test
    public void redirectIsSurfacedWithoutFollowing() throws Exception {
        try (BfeTransport transport = transport("bfeRedirectUrl", "bfeRedirectPin")) {
            BfeTransport.Response response = transport.get("/redirect-test?code=308");
            assertEquals(308, response.status);
            assertEquals(BfeTransport.REQUIRED_GROUP, response.group);
        }
    }

    private static boolean chainContains(Throwable error, String text) {
        for (Throwable cause = error; cause != null; cause = cause.getCause()) {
            if (cause.getMessage() != null && cause.getMessage().contains(text)) return true;
        }
        return false;
    }
}
