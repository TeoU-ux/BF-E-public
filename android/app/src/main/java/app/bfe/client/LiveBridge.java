package app.bfe.client;

import android.os.CancellationSignal;
import android.os.Handler;
import android.os.Looper;
import android.util.JsonReader;
import android.util.JsonToken;
import java.io.IOException;
import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.util.Objects;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ThreadLocalRandom;
import okhttp3.Response;
import okhttp3.WebSocket;
import okhttp3.WebSocketListener;
import okio.ByteString;
import org.json.JSONArray;
import org.json.JSONObject;

/** One foreground session. The main looper owns state; each attempt gets a new ticket and TLS client. */
final class LiveBridge implements AutoCloseable {
    interface Connector {
        Endpoint connect(CancellationSignal signal) throws Exception;
    }

    static final class Endpoint {
        final String origin, fpHex, bootId, ticket;

        Endpoint(String origin, String fpHex, String bootId, String ticket) {
            this.origin = origin;
            this.fpHex = fpHex;
            this.bootId = bootId;
            this.ticket = ticket;
        }
    }

    interface Listener {
        void offline();
        void resyncing();
        void incompatible();
        void synced(boolean stale);
        void changed(String rootId, String path);
        void denied(boolean revoked);
    }

    private record FileRef(String rootId, String path, String hash) {}

    private static final String HELLO =
        "{\"type\":\"hello\",\"protocolVersion\":{\"major\":1,\"minor\":2},\"appVersion\":\"1.0\"}";
    private static final int MAX_BYTES = 64 * 1024;
    private final Connector connector;
    private final Listener listener;
    private final Handler main = new Handler(Looper.getMainLooper());
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private volatile boolean closed;
    private boolean started;
    private Attempt active;
    private FileRef watched;
    private int backoff = 500;

    LiveBridge(Connector connector, Listener listener) {
        this.connector = connector;
        this.listener = listener;
    }

    void start() {
        main.post(() -> {
            if (started || closed) return;
            started = true;
            connect();
        });
    }

    void watch(String rootId, String path, String hash) {
        watched = rootId == null ? null : new FileRef(rootId, path, hash);
    }

    private void connect() {
        if (closed) return;
        active = new Attempt();
        active.deadline(45_000);
        worker.execute(active::open);
    }

    private void disconnect() {
        main.removeCallbacksAndMessages(null);
        if (active != null) active.signal.cancel();
        active = null;
    }

    @Override public void close() {
        closed = true;
        if (Looper.myLooper() != main.getLooper()) {
            main.post(this::close);
            return;
        }
        disconnect();
        worker.shutdownNow();
        watched = null;
    }

    private final class Attempt extends WebSocketListener {
        private final CancellationSignal signal = new CancellationSignal();
        private final Runnable timeout = this::retry;
        private final Runnable silence = this::retry;
        private WebSocket socket;
        private String bootId;
        private long seq;
        private boolean welcomed, syncing, syncAgain;
        private FileRef sentFile;

        private void post(Runnable action) {
            main.post(() -> {
                if (!closed && active == this) action.run();
            });
        }

        private void open() {
            try {
                signal.throwIfCanceled();
                Endpoint endpoint = connector.connect(signal);
                String expectedBoot = endpoint.bootId;
                post(() -> {
                    bootId = expectedBoot;
                    deadline(10_000);
                });
                BfeTransport.openBridge(endpoint.origin, endpoint.fpHex, endpoint.ticket, this, signal);
            } catch (LivePairing.Revoked revoked) {
                post(() -> deny(true));
            } catch (LivePairing.RightsChanged changed) {
                post(() -> deny(false));
            } catch (LivePairing.Incompatible mismatch) {
                post(this::incompatible);
            } catch (Exception | LinkageError unavailable) {
                post(this::retry);
            }
        }

        private void deadline(int millis) {
            main.removeCallbacks(timeout);
            main.postDelayed(timeout, millis);
        }

        private void retry() {
            if (closed || active != this) return;
            disconnect();
            int delay = ThreadLocalRandom.current().nextInt(
                Math.max(500, backoff * 4 / 5), Math.min(10_000, backoff * 6 / 5) + 1);
            backoff = Math.min(10_000, backoff * 2);
            main.postDelayed(LiveBridge.this::connect, delay);
            listener.offline();
        }

        private void deny(boolean revoked) {
            close();
            listener.denied(revoked);
        }

        private void incompatible() {
            close();
            listener.incompatible();
        }

        @Override public void onOpen(WebSocket ws, Response response) {
            post(() -> {
                socket = ws;
                if (!ws.send(HELLO)) retry();
            });
        }

        @Override public void onClosing(WebSocket ws, int code, String reason) {
            post(() -> {
                if (code == 4410) deny(false);
                else if (code == 4426) incompatible();
                else retry(); // 4401 can be a spent ticket. Only authenticated REST establishes revocation.
            });
            ws.close(1000, null);
        }

        @Override public void onFailure(WebSocket ws, Throwable error, Response response) {
            post(this::retry);
        }

        @Override public void onMessage(WebSocket ws, ByteString bytes) {
            post(this::retry);
        }

        @Override public void onMessage(WebSocket ws, String text) {
            if (signal.isCanceled()) return;
            if (!fits(text)) {
                post(this::retry);
                return;
            }
            try (JsonReader reader = new JsonReader(new StringReader(text))) {
                JSONObject frame = readObject(reader, true);
                if (reader.peek() != JsonToken.END_DOCUMENT) throw new IOException();
                post(() -> {
                    try {
                        receive(frame);
                    } catch (Exception invalid) {
                        retry();
                    }
                });
            } catch (Exception invalid) {
                post(this::retry);
            }
        }

        private void receive(JSONObject frame) throws Exception {
            String type = LivePairing.jsonString(frame, "type");
            if ("error".equals(type)) {
                if ("VERSION_MISMATCH".equals(frame.opt("code"))) incompatible();
                else retry();
                return;
            }
            if (!welcomed) {
                if (!"welcome".equals(type) || bootId.isEmpty() || !bootId.equals(frame.opt("bootId"))
                        || !LivePairing.jsonString(frame, "appVersion").matches("[0-9A-Za-z.+_-]{1,32}")) {
                    retry();
                    return;
                }
                JSONObject version = frame.getJSONObject("protocolVersion");
                if (LivePairing.jsonInt(version, "major") != 1 || LivePairing.jsonInt(version, "minor") < 2) {
                    incompatible();
                    return;
                }
                welcomed = true;
                main.postDelayed(this::ping, 20_000);
                main.postDelayed(silence, 90_000);
                main.postDelayed(this::retry, 3_600_000);
                sync();
                return;
            }
            switch (type) {
                case "pong" -> {
                    main.removeCallbacks(silence);
                    main.postDelayed(silence, 90_000);
                }
                case "stale" -> complete(frame.getJSONArray("files"));
                case "event" -> event(frame);
                default -> retry();
            }
        }

        private void ping() {
            if (closed || active != this) return;
            if (socket.send("{\"type\":\"ping\"}")) main.postDelayed(this::ping, 20_000);
            else retry();
        }

        private void sync() throws Exception {
            // Stale replies have no request ID. Coalesce further gaps until this reply arrives.
            if (syncing) {
                syncAgain = true;
                return;
            }
            syncing = true;
            sentFile = watched;
            JSONArray files = new JSONArray();
            if (sentFile != null) files.put(new JSONObject().put("rootId", sentFile.rootId)
                .put("path", sentFile.path).put("hash", sentFile.hash));
            String text = new JSONObject().put("type", "sync").put("openFiles", files).toString();
            deadline(10_000);
            if (!fits(text) || !socket.send(text)) retry();
        }

        private void complete(JSONArray files) throws Exception {
            if (!syncing || files.length() > 1) throw new IOException();
            if (files.length() == 1) {
                JSONObject file = files.getJSONObject(0);
                if (sentFile == null || !sentFile.rootId.equals(file.opt("rootId"))
                        || !sentFile.path.equals(file.opt("path"))) throw new IOException();
            }
            main.removeCallbacks(timeout);
            syncing = false;
            if (syncAgain || !Objects.equals(sentFile, watched)) {
                syncAgain = false;
                sync();
                return;
            }
            backoff = 500;
            listener.synced(files.length() == 1);
        }

        private void event(JSONObject frame) throws Exception {
            if (!bootId.equals(frame.opt("bootId")) || !(frame.opt("seq") instanceof Long next)
                    || next < 1 || next > 9_007_199_254_740_991L) throw new IOException();
            if (next != seq + 1) {
                listener.resyncing();
                sync();
            }
            if (active != this || next <= seq) return;
            seq = next;
            if (!"file.changed".equals(LivePairing.jsonString(frame, "event"))) return;
            String root = LivePairing.jsonString(frame, "rootId");
            String path = LivePairing.jsonString(frame, "path");
            if (root.isEmpty() || root.length() > 64 || path.isEmpty() || path.length() > 4096
                    || path.contains("\\") || path.contains(":")) throw new IOException();
            for (String part : path.split("/", -1)) {
                if (part.isEmpty() || part.equals(".") || part.equals("..")) throw new IOException();
            }
            listener.changed(root, path);
        }
    }

    private static boolean fits(String text) {
        return text.length() <= MAX_BYTES && text.getBytes(StandardCharsets.UTF_8).length <= MAX_BYTES;
    }

    // Bound nesting and reject duplicate keys, numeric coercion and unrequested file lists.
    private static JSONObject readObject(JsonReader reader, boolean outer) throws Exception {
        JSONObject object = new JSONObject();
        reader.beginObject();
        while (reader.hasNext()) {
            String key = reader.nextName();
            if (object.has(key)) throw new IOException();
            if (outer && key.equals("protocolVersion")) object.put(key, readObject(reader, false));
            else if (outer && key.equals("files")) {
                JSONArray files = new JSONArray();
                reader.beginArray();
                if (reader.hasNext()) files.put(readObject(reader, false));
                reader.endArray();
                object.put(key, files);
            } else if (reader.peek() == JsonToken.STRING) object.put(key, reader.nextString());
            else if (reader.peek() == JsonToken.NUMBER) object.put(key, Long.parseLong(reader.nextString()));
            else throw new IOException();
        }
        reader.endObject();
        return object;
    }
}
