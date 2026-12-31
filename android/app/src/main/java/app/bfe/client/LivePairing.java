package app.bfe.client;

import android.content.Context;
import android.os.CancellationSignal;
import java.io.IOException;
import java.net.URLEncoder;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.Arrays;
import java.util.Base64;
import java.util.UUID;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.bouncycastle.jcajce.interfaces.MLKEMPrivateKey;
import org.bouncycastle.jcajce.spec.MLKEMParameterSpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMExtractor;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPrivateKeyParameters;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * Native-only pairing and authenticated read access for one saved PC.
 * Receipts, device tokens and the ML-KEM private seed live only in the
 * Keystore-encrypted vault and in this object's memory; nothing here is
 * exposed to page JavaScript. Writes are intentionally not implemented.
 */
final class LivePairing {
    enum Poll { PENDING, APPROVED, FAILED }

    static final class Invite {
        final String serverId;
        final String origin;
        final String fpHex;
        final String pairingToken;
        final int securityEpoch;

        Invite(String serverId, String origin, String fpHex, String pairingToken, int securityEpoch) {
            this.serverId = serverId;
            this.origin = origin;
            this.fpHex = fpHex;
            this.pairingToken = pairingToken;
            this.securityEpoch = securityEpoch;
        }
    }

    static final class State {
        String serverId;
        String origin;
        String fpHex;
        int securityEpoch;
        volatile long rightsEpoch;
        boolean pending;
        volatile boolean connected;
        String deviceId;
        String receipt;
        String code;
        byte[] seed;
        String token;
        String deliveryId;
    }

    private final PairingVault vault;
    private final boolean testMode;
    private volatile State state;
    private volatile State verified;
    private boolean awaitingAck;

    LivePairing(Context context) {
        this(context, false);
    }

    LivePairing(Context context, boolean instrumentation) {
        vault = instrumentation ? PairingVault.forInstrumentation(context) : new PairingVault(context);
        testMode = instrumentation;
    }

    PairingVault vault() { return vault; }
    State state() { return state; }
    boolean isConnected() { State s = state; return s != null && s.connected && s.token != null; }
    boolean isPending() { return state != null && state.pending; }
    boolean needsAck() { return awaitingAck; }

    void closeMemory() {
        verified = null;
        if (state != null && state.seed != null) Arrays.fill(state.seed, (byte) 0);
        state = null;
        awaitingAck = false;
    }

    void forget() throws Exception {
        closeMemory();
        DraftStore.purge(vault);
        vault.clear();
    }

    // ---------- invite ----------

    Invite parseInvite(String text) throws Exception {
        if (text == null || text.isEmpty() || text.length() > 2048) throw new IllegalArgumentException("invalid invite");
        if (!text.matches("[ -~\\t\\r\\n]+") || text.contains("\\")) throw new IOException("invalid invite");
        JSONObject object;
        try (android.util.JsonReader reader = new android.util.JsonReader(new java.io.StringReader(text))) {
            object = inviteObject(reader, true);
            if (reader.peek() != android.util.JsonToken.END_DOCUMENT) throw new IOException("trailing data");
        }
        exactKeys(object, "v", "serverId", "url", "fp", "pair", "proto", "securityEpoch", "ttlSeconds");
        if (jsonInt(object, "v") != 1) throw new IllegalArgumentException("invalid invite version");
        String serverId = uuidString(object, "serverId");
        String url = jsonString(object, "url");
        String origin = parseOrigin(url);
        String fp = jsonString(object, "fp");
        if (!fp.matches("sha256-[a-f0-9]{64}")) throw new IOException("invalid fingerprint");
        String fpHex = fp.substring(7);
        String pair = jsonString(object, "pair");
        if (decodeUrl32(pair) == null) throw new IllegalArgumentException("invalid pairing secret");
        JSONObject proto = object.getJSONObject("proto");
        exactKeys(proto, "major", "minor");
        if (jsonInt(proto, "major") != 1 || jsonInt(proto, "minor") < 2) throw new IllegalArgumentException("incompatible protocol");
        int epoch = jsonInt(object, "securityEpoch");
        if (epoch < 1) throw new IllegalArgumentException("invalid security epoch");
        int ttl = jsonInt(object, "ttlSeconds");
        if (ttl < 1 || ttl > 120) throw new IllegalArgumentException("invalid invite ttl");
        return new Invite(serverId, origin, fpHex, pair, epoch);
    }

    private static JSONObject inviteObject(android.util.JsonReader reader, boolean outer) throws Exception {
        JSONObject result = new JSONObject();
        reader.beginObject();
        while (reader.hasNext()) {
            String name = reader.nextName();
            if (result.has(name)) throw new IOException("duplicate field");
            if (outer && name.equals("proto")) result.put(name, inviteObject(reader, false));
            else if (reader.peek() == android.util.JsonToken.STRING) result.put(name, reader.nextString());
            else if (reader.peek() == android.util.JsonToken.NUMBER) {
                String digits = reader.nextString();
                if (!digits.matches("0|[1-9][0-9]{0,9}")) throw new IOException("invalid number");
                result.put(name, Integer.parseInt(digits));
            } else throw new IOException("invalid field");
        }
        reader.endObject();
        return result;
    }

    private String parseOrigin(String url) throws Exception {
        if (url == null || url.length() > 2048 || !url.matches("[ -~]+")) throw new IllegalArgumentException("invalid origin");
        java.net.URI uri = new java.net.URI(url);
        if (!"https".equalsIgnoreCase(uri.getScheme()) || uri.getUserInfo() != null
                || uri.getRawQuery() != null || uri.getRawFragment() != null) {
            throw new IllegalArgumentException("invalid origin");
        }
        String path = uri.getPath();
        if (path != null && !path.isEmpty() && !"/".equals(path)) throw new IllegalArgumentException("invalid origin");
        if (uri.getPort() <= 0 || uri.getPort() > 65535) throw new IllegalArgumentException("invalid origin port");
        String host = uri.getHost();
        if (host == null) throw new IllegalArgumentException("origin must be an IP literal");
        byte[] ip = BfeTransport.parseIpLiteral(host);
        if (!testMode || !"10.0.2.2".equals(host)) {
            boolean tailnet = ip.length == 4 && (ip[0] & 0xff) == 100 && (ip[1] & 0xff) >= 64 && (ip[1] & 0xff) <= 127;
            if (!tailnet) throw new IllegalArgumentException("origin is not a Tailnet address");
        }
        String hostForUri = ip.length == 16
            ? "[" + java.net.InetAddress.getByAddress(ip).getHostAddress() + "]"
            : java.net.InetAddress.getByAddress(ip).getHostAddress();
        return new java.net.URI("https", null, hostForUri, uri.getPort(), "/", null, null).toString();
    }

    /** True when a different server (or identity tuple) is already saved. */
    boolean conflictsWithSaved(Invite invite) {
        return state != null && (!state.serverId.equals(invite.serverId)
            || !state.origin.equals(invite.origin) || !state.fpHex.equalsIgnoreCase(invite.fpHex));
    }

    // ---------- vault state ----------

    State loadSaved() throws Exception {
        closeMemory();
        byte[] data = vault.load();
        if (data == null) {
            state = null;
            awaitingAck = false;
            return null;
        }
        try {
            state = parseState(data);
            return state;
        } finally {
            Arrays.fill(data, (byte) 0);
        }
    }

    private void saveState() throws Exception {
        byte[] bytes = stateJson(state).toString().getBytes(StandardCharsets.UTF_8);
        try {
            vault.save(bytes);
        } finally {
            Arrays.fill(bytes, (byte) 0);
        }
    }

    void finishSave(CancellationSignal signal) throws Exception {
        signal.throwIfCanceled();
        if (state == null) throw new IOException("no pairing state");
        saveState();
        if (awaitingAck) {
            ackNow(signal);
            saveState();
        }
    }

    private JSONObject stateJson(State value) throws Exception {
        JSONObject object = new JSONObject();
        object.put("kind", "bfe-pairing-state");
        object.put("version", 1);
        object.put("serverId", value.serverId);
        object.put("origin", value.origin);
        object.put("fpHex", value.fpHex);
        object.put("securityEpoch", value.securityEpoch);
        if (value.pending) {
            object.put("state", "pending");
            JSONObject pending = new JSONObject();
            pending.put("deviceId", value.deviceId);
            pending.put("receipt", value.receipt);
            pending.put("code", value.code);
            pending.put("seedB64", encodeUrl(value.seed));
            object.put("pending", pending);
        } else if (value.connected) {
            object.put("state", "connected");
            JSONObject connected = new JSONObject();
            connected.put("deviceId", value.deviceId);
            connected.put("token", value.token);
            if (awaitingAck) {
                connected.put("receipt", value.receipt);
                connected.put("deliveryId", value.deliveryId);
            }
            object.put("connected", connected);
        } else {
            object.put("state", "none");
        }
        return object;
    }

    private State parseState(byte[] data) throws Exception {
        String text = strictUtf8(data);
        JSONObject object = new JSONObject(text);
        String kind = jsonString(object, "kind");
        if (!"bfe-pairing-state".equals(kind) || jsonInt(object, "version") != 1) throw new IOException("saved pairing corrupt");
        State value = new State();
        value.serverId = uuidString(object, "serverId");
        value.origin = parseOrigin(jsonString(object, "origin"));
        String fpHex = jsonString(object, "fpHex");
        if (!fpHex.matches("[0-9a-fA-F]{64}")) throw new IOException("saved pairing corrupt");
        value.fpHex = fpHex.toLowerCase(java.util.Locale.ROOT);
        value.securityEpoch = jsonInt(object, "securityEpoch");
        if (value.securityEpoch < 1) throw new IOException("saved pairing corrupt");
        String mode = jsonString(object, "state");
        awaitingAck = false;
        if ("none".equals(mode)) {
            exactKeys(object, "kind", "version", "serverId", "origin", "fpHex", "securityEpoch", "state");
        } else if ("pending".equals(mode)) {
            exactKeys(object, "kind", "version", "serverId", "origin", "fpHex", "securityEpoch", "state", "pending");
            JSONObject pending = object.getJSONObject("pending");
            exactKeys(pending, "deviceId", "receipt", "code", "seedB64");
            value.pending = true;
            value.deviceId = uuidString(pending, "deviceId");
            value.receipt = jsonString(pending, "receipt");
            if (decodeUrl32(value.receipt) == null) throw new IOException("saved pairing corrupt");
            value.code = jsonString(pending, "code");
            if (!value.code.matches("[0-9]{6}")) throw new IOException("saved pairing corrupt");
            value.seed = decodeUrl(jsonString(pending, "seedB64"), 64);
            if (value.seed == null) throw new IOException("saved pairing corrupt");
        } else if ("connected".equals(mode)) {
            exactKeys(object, "kind", "version", "serverId", "origin", "fpHex", "securityEpoch", "state", "connected");
            JSONObject connected = object.getJSONObject("connected");
            value.connected = true;
            value.deviceId = uuidString(connected, "deviceId");
            value.token = jsonString(connected, "token");
            if (decodeUrl32(value.token) == null) throw new IOException("saved pairing corrupt");
            if (connected.has("receipt") || connected.has("deliveryId")) {
                exactKeys(connected, "deviceId", "token", "receipt", "deliveryId");
                value.receipt = jsonString(connected, "receipt");
                if (decodeUrl32(value.receipt) == null) throw new IOException("saved pairing corrupt");
                value.deliveryId = uuidString(connected, "deliveryId");
                awaitingAck = true;
            } else {
                exactKeys(connected, "deviceId", "token");
            }
        } else {
            throw new IOException("saved pairing corrupt");
        }
        return value;
    }

    // ---------- pairing exchange / poll / ack ----------

    String begin(Invite invite, CancellationSignal signal) throws Exception {
        if (state != null && (state.connected || state.pending || conflictsWithSaved(invite)))
            throw new IllegalStateException("a PC is already saved");
        if (!"verified".equals(ConnectionCheck.run(invite.origin, invite.fpHex, signal)))
            throw new IOException("PC check failed");
        KeyPair keys = generateMlkem();
        byte[] publicSpki = keys.getPublic().getEncoded();
        if (publicSpki == null || publicSpki.length != 1206) throw new IOException("ML-KEM key invalid");
        byte[] privateSeed = ((MLKEMPrivateKey) keys.getPrivate()).getSeed();
        if (privateSeed == null || privateSeed.length != 64) throw new IOException("ML-KEM key invalid");
        JSONObject proto = new JSONObject();
        proto.put("major", 1);
        proto.put("minor", 2);
        JSONObject body = new JSONObject();
        body.put("pairingToken", invite.pairingToken);
        body.put("deviceName", "BF&E Android");
        body.put("protocolVersion", proto);
        body.put("ephemeralPublicKeyB64", encodeUrl(publicSpki));
        body.put("tokenClass", "apk");
        BfeTransport.Response response = requestRaw(invite.origin, invite.fpHex, "POST",
            "/api/v1/pairing/exchange", null, null, body.toString().getBytes(StandardCharsets.UTF_8), signal);
        if (response.status != 200) throw new IOException("pairing exchange refused");
        JSONObject result = jsonObject(response.body);
        exactKeys(result, "status", "pendingId", "deviceId", "receipt", "ciphertextB64");
        if (!"pending".equals(jsonString(result, "status"))) throw new IOException("pairing exchange refused");
        uuidString(result, "pendingId");
        String deviceId = uuidString(result, "deviceId");
        String receipt = jsonString(result, "receipt");
        if (decodeUrl32(receipt) == null) throw new IOException("pairing exchange refused");
        byte[] ciphertext = decodeUrl(jsonString(result, "ciphertextB64"), 1088);
        if (ciphertext == null) throw new IOException("pairing exchange refused");
        byte[] shared = decapsulate(privateSeed, ciphertext);
        Arrays.fill(ciphertext, (byte) 0);
        String code;
        try {
            code = deriveCode(shared);
        } finally {
            Arrays.fill(shared, (byte) 0);
        }
        State value = new State();
        value.serverId = invite.serverId;
        value.origin = invite.origin;
        value.fpHex = invite.fpHex;
        value.securityEpoch = invite.securityEpoch;
        value.pending = true;
        value.deviceId = deviceId;
        value.receipt = receipt;
        value.code = code;
        value.seed = privateSeed;
        state = value;
        saveState();
        return code;
    }

    Poll pollOnce(CancellationSignal signal) throws Exception {
        if (state == null || !state.pending) throw new IllegalStateException("pairing not pending");
        BfeTransport.Response response = requestRaw(state.origin, state.fpHex, "GET",
            "/api/v1/pairing/status", null, state.receipt, null, signal);
        if (response.status == 429) return Poll.PENDING;
        if (response.status == 401) {
            state.pending = false;
            state.receipt = null;
            state.code = null;
            if (state.seed != null) Arrays.fill(state.seed, (byte) 0);
            state.seed = null;
            saveState();
            return Poll.FAILED;
        }
        if (response.status != 200) throw new IOException("pairing status refused");
        JSONObject result = jsonObject(response.body);
        String status = jsonString(result, "status");
        if ("pending".equals(status)) {
            exactKeys(result, "status");
            return Poll.PENDING;
        }
        if (!"approved".equals(status)) throw new IOException("pairing status refused");
        exactKeys(result, "status", "deliveryId", "token");
        String deliveryId = uuidString(result, "deliveryId");
        String token = jsonString(result, "token");
        if (decodeUrl32(token) == null) throw new IOException("pairing status refused");
        state.token = token;
        state.connected = true;
        state.pending = false;
        state.deliveryId = deliveryId;
        awaitingAck = true;
        finishSave(signal);
        return Poll.APPROVED;
    }

    private void ackNow(CancellationSignal signal) throws Exception {
        if (state == null || state.receipt == null || state.deliveryId == null) throw new IOException("ack unavailable");
        JSONObject body = new JSONObject();
        body.put("deliveryId", state.deliveryId);
        BfeTransport.Response response = requestRaw(state.origin, state.fpHex, "POST",
            "/api/v1/pairing/ack", null, state.receipt,
            body.toString().getBytes(StandardCharsets.UTF_8), signal);
        if (response.status == 401) {
            // The PC may have burned the receipt before the ACK response was lost.
            verifyInfo(signal);
        } else {
            if (response.status != 200) throw new IOException("pairing ack refused");
            JSONObject result = jsonObject(response.body);
            exactKeys(result, "status");
            if (!"acked".equals(jsonString(result, "status"))) throw new IOException("pairing ack refused");
        }
        state.receipt = null;
        state.deliveryId = null;
        if (state.seed != null) Arrays.fill(state.seed, (byte) 0);
        state.seed = null;
        state.code = null;
        awaitingAck = false;
    }

    /** Acks a token persisted before a previous process died; call after loadSaved when needsAck(). */
    void resumeAck(CancellationSignal signal) throws Exception {
        if (!awaitingAck) return;
        ackNow(signal);
        saveState();
    }

    // ---------- authenticated reads ----------

    JSONObject verifyInfo(CancellationSignal signal) throws Exception {
        State checking = state;
        JSONObject info = getJson(checking, "/api/v1/info", signal);
        exactKeys(info, "serverId", "bootId", "protocolVersion", "supportedMajors", "securityEpoch", "appVersion");
        if (!checking.serverId.equals(uuidString(info, "serverId"))) throw new IOException("server identity mismatch");
        uuidString(info, "bootId");
        JSONObject proto = info.getJSONObject("protocolVersion");
        exactKeys(proto, "major", "minor");
        if (jsonInt(proto, "major") != 1 || jsonInt(proto, "minor") < 2) throw new Incompatible();
        JSONArray majors = info.getJSONArray("supportedMajors");
        boolean supported = false;
        for (int i = 0; i < majors.length(); i++) {
            Object value = majors.get(i);
            if (value instanceof Integer && (Integer) value == 1) supported = true;
        }
        if (!supported) throw new Incompatible();
        if (jsonInt(info, "securityEpoch") != checking.securityEpoch) {
            throw revoke(checking);
        }
        if (!jsonString(info, "appVersion").matches("[0-9A-Za-z.+_-]{1,32}")) throw new IOException("bad server info");
        signal.throwIfCanceled();
        if (state != checking || !checking.connected || checking.rightsEpoch <= 0) throw new IOException("connection changed");
        verified = checking;
        return info;
    }

    private synchronized Revoked revoke(State current) {
        Revoked denied = new Revoked();
        if (current != state || !current.connected) return denied;
        verified = null;
        current.connected = false;
        current.token = null;
        current.receipt = null;
        current.deliveryId = null;
        awaitingAck = false;
        // A locked Keystore or a failed delete must never turn a denial into a retry.
        try { DraftStore.purge(vault); }
        catch (Exception failure) { denied.addSuppressed(failure); }
        try { saveState(); }
        catch (Exception failure) { denied.addSuppressed(failure); }
        return denied;
    }

    LiveBrowser.Source source() {
        State session = verified;
        if (session == null || state != session || awaitingAck) throw new IllegalStateException("verify PC first");
        return new LiveBrowser.Source() {
            @Override public String serverId() { return session.serverId; }
            private void ensureSession() throws IOException {
                if (!session.connected) throw new Revoked();
                if (session.rightsEpoch < 0) throw new RightsChanged();
                if (verified != session || state != session) throw new IOException("session ended");
            }
            private JSONObject read(String path, CancellationSignal signal) throws Exception {
                signal.throwIfCanceled();
                ensureSession();
                return getJson(session, path, signal);
            }
            @Override public DraftStore openDrafts() throws Exception {
                ensureSession();
                return DraftStore.open(vault, session.serverId, session.deviceId, session.securityEpoch, session.rightsEpoch);
            }

            @Override public void purgeDrafts() throws Exception {
                DraftStore.purge(vault);
            }

            @Override public LiveBridge.Endpoint connect(CancellationSignal signal) throws Exception {
                ensureSession();
                JSONObject info = verifyInfo(signal);
                JSONObject result = read("/api/v1/bridge-ticket", signal);
                exactKeys(result, "ticket", "expiresInSeconds");
                String ticket = jsonString(result, "ticket");
                if (decodeUrl32(ticket) == null || jsonInt(result, "expiresInSeconds") != 60)
                    throw new IOException("invalid bridge ticket");
                return new LiveBridge.Endpoint(session.origin, session.fpHex, uuidString(info, "bootId"), ticket);
            }
            @Override public JSONObject roots(CancellationSignal signal) throws Exception {
                return read("/api/v1/roots", signal);
            }

            @Override public JSONObject list(String rootId, String path, String cursor, CancellationSignal signal) throws Exception {
                String query = "/api/v1/list?rootId=" + encodeQuery(rootId) + "&path=" + encodeQuery(path);
                if (cursor != null && !cursor.isEmpty()) query += "&cursor=" + encodeQuery(cursor);
                return read(query, signal);
            }

            @Override public JSONObject file(String rootId, String path, CancellationSignal signal) throws Exception {
                return read("/api/v1/file?rootId=" + encodeQuery(rootId) + "&path=" + encodeQuery(path), signal);
            }

            @Override public JSONObject search(String rootId, String name, String cursor, CancellationSignal signal) throws Exception {
                if (name.length() < 2 || name.length() > 255) throw new IOException("invalid search");
                return read("/api/v1/search?rootId=" + encodeQuery(rootId) + "&name=" + encodeQuery(name)
                    + (cursor == null ? "" : "&cursor=" + encodeQuery(cursor)), signal);
            }
        };
    }

    static final class Revoked extends IOException {}
    static final class RightsChanged extends IOException {}
    static final class Incompatible extends IOException {}

    private JSONObject getJson(State current, String path, CancellationSignal signal) throws Exception {
        if (current == null || current != state || !current.connected) throw new IOException("not connected");
        boolean ticket = path.equals("/api/v1/bridge-ticket");
        BfeTransport.Response response = requestRaw(current.origin, current.fpHex, ticket ? "POST" : "GET",
            path, current.token, null, ticket ? new byte[]{'{', '}'} : null, signal);
        signal.throwIfCanceled();
        if (current != state) throw new IOException("session ended");
        if (!current.connected) throw new Revoked();
        if (current.rightsEpoch < 0) throw new RightsChanged();
        if (response.status == 401) {
            throw revoke(current);
        }
        if (response.rightsEpoch > 0 && current.rightsEpoch != 0 && response.rightsEpoch != current.rightsEpoch) {
            current.rightsEpoch = -1;
            verified = null;
            RightsChanged denied = new RightsChanged();
            try { DraftStore.purge(vault); }
            catch (Exception failure) { denied.addSuppressed(failure); }
            throw denied;
        }
        if (response.status != 200) throw new IOException("request refused");
        if (response.rightsEpoch <= 0) throw new Incompatible();
        if (path.equals("/api/v1/info")) current.rightsEpoch = response.rightsEpoch;
        return jsonObject(response.body);
    }

    private BfeTransport.Response requestRaw(String origin, String fpHex, String method, String path,
            String token, String receipt, byte[] body, CancellationSignal signal) throws Exception {
        try (BfeTransport transport = BfeTransport.forIpOrigin(origin, fpHex)) {
            return transport.request(method, path, token, receipt, body, signal);
        }
    }

    // ---------- ML-KEM ----------

    private static KeyPair generateMlkem() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("ML-KEM-768", new BouncyCastleProvider());
        generator.initialize(MLKEMParameterSpec.ml_kem_768);
        return generator.generateKeyPair();
    }

    private static byte[] decapsulate(byte[] seed, byte[] ciphertext) {
        MLKEMPrivateKeyParameters parameters = new MLKEMPrivateKeyParameters(MLKEMParameters.ml_kem_768, seed);
        return new MLKEMExtractor(parameters).extractSecret(ciphertext);
    }

    private static String deriveCode(byte[] shared) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(shared, "HmacSHA256"));
        byte[] digest = mac.doFinal("bfe-pair-code".getBytes(StandardCharsets.UTF_8));
        try {
            long value = ByteBuffer.wrap(digest, 0, 4).getInt() & 0xffff_ffffL;
            return String.format(java.util.Locale.ROOT, "%06d", value % 1_000_000L);
        } finally {
            Arrays.fill(digest, (byte) 0);
        }
    }

    // ---------- strict helpers ----------

    static JSONObject jsonObject(byte[] body) throws Exception {
        if (body == null || body.length == 0 || body.length > 8 * 1024 * 1024) throw new IOException("bad response");
        return new JSONObject(strictUtf8(body));
    }

    static String strictUtf8(byte[] bytes) throws Exception {
        try {
            return StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(bytes)).toString();
        } catch (CharacterCodingException invalid) {
            throw new IOException("invalid UTF-8");
        }
    }

    static void exactKeys(JSONObject object, String... keys) throws IOException {
        if (object.length() != keys.length) throw new IOException("unexpected fields");
        for (String key : keys) if (!object.has(key)) throw new IOException("missing field");
    }

    static String jsonString(JSONObject object, String key) throws Exception {
        Object value = object.get(key);
        if (!(value instanceof String)) throw new IOException("invalid field type");
        return (String) value;
    }

    static int jsonInt(JSONObject object, String key) throws Exception {
        Object value = object.get(key);
        if (value instanceof Integer) return (Integer) value;
        if (value instanceof Long) {
            long number = (Long) value;
            if (number >= Integer.MIN_VALUE && number <= Integer.MAX_VALUE) return (int) number;
        }
        throw new IOException("invalid integer field");
    }

    static String uuidString(JSONObject object, String key) throws Exception {
        String value = jsonString(object, key);
        if (!value.matches("[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")) {
            throw new IOException("invalid id");
        }
        if (!UUID.fromString(value).toString().equalsIgnoreCase(value)) throw new IOException("invalid id");
        return value.toLowerCase(java.util.Locale.ROOT);
    }

    static byte[] decodeUrl32(String value) {
        return decodeUrl(value, 32);
    }

    static byte[] decodeUrl(String value, int expectedBytes) {
        if (value == null || !value.matches("[A-Za-z0-9_-]+")) return null;
        byte[] decoded;
        try {
            decoded = Base64.getUrlDecoder().decode(value);
        } catch (IllegalArgumentException invalid) {
            return null;
        }
        if (decoded.length != expectedBytes) return null;
        if (!encodeUrl(decoded).equals(value)) return null;
        return decoded;
    }

    static String encodeUrl(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    static String encodeQuery(String value) throws Exception {
        if (value == null) throw new IllegalArgumentException("missing query value");
        return URLEncoder.encode(value, StandardCharsets.UTF_8.name()).replace("+", "%20");
    }

}
