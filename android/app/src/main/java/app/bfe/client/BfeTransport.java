package app.bfe.client;

import android.os.CancellationSignal;
import java.io.ByteArrayOutputStream;
import java.io.Closeable;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.Socket;
import java.net.URI;
import java.net.UnknownHostException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.CertificateExpiredException;
import java.security.cert.CertificateNotYetValidException;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import okhttp3.ConnectionPool;
import okhttp3.ConnectionSpec;
import okhttp3.MediaType;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.RequestBody;
import okhttp3.TlsVersion;
import okhttp3.WebSocket;
import okhttp3.WebSocketListener;
import org.conscrypt.Conscrypt;

/**
 * Internal direct-TLS transport for one validated IP-literal origin. This class is
 * deliberately not exposed to the WebView: no token, pairing secret, receipt, or
 * ticket crosses the JavaScript bridge through it. The caller supplies the origin and
 * expected SPKI pin from native configuration, never from page JavaScript.
 */
final class BfeTransport implements Closeable {
    static final String REQUIRED_GROUP = "X25519MLKEM768";
    private static final int MAX_BODY_BYTES = 8 * 1024 * 1024;
    private static final int MAX_REQUEST_BYTES = 16 * 1024;

    static final class Response {
        final int status;
        final byte[] body;
        final String protocol;
        final String group;
        final long rightsEpoch;

        Response(int status, byte[] body, String protocol, String group, long rightsEpoch) {
            this.status = status;
            this.body = body;
            this.protocol = protocol;
            this.group = group;
            this.rightsEpoch = rightsEpoch;
        }
    }

    private final URI origin;
    private final byte[] expectedSpkiSha256;
    private final byte[] dialedIp;
    private final OkHttpClient client;
    private volatile SSLSocket lastSocket;
    private volatile String verifiedGroup;

    private BfeTransport(URI origin, byte[] expectedSpkiSha256, byte[] dialedIp) throws Exception {
        this.origin = origin;
        this.expectedSpkiSha256 = expectedSpkiSha256.clone();
        this.dialedIp = dialedIp.clone();

        X509TrustManager trustManager = new X509TrustManager() {
            @Override public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
            @Override public void checkClientTrusted(X509Certificate[] chain, String authType) throws CertificateException {
                throw new CertificateException("not a server");
            }
            @Override public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
                if (chain == null || chain.length == 0) throw new CertificateException("EMPTY_CHAIN");
                validateLeaf(chain[0], expectedSpkiSha256, dialedIp);
            }
        };

        SSLContext context = SSLContext.getInstance("TLS", Conscrypt.newProvider());
        context.init(null, new TrustManager[]{trustManager}, null);
        ConfiguredSocketFactory socketFactory = new ConfiguredSocketFactory(context.getSocketFactory());

        HostnameVerifier hostnameVerifier = (hostname, session) -> {
            try {
                SSLSocket socket = BfeTransport.this.lastSocket;
                if (socket == null) return false;
                if (!"TLSv1.3".equals(socket.getSession().getProtocol())) return false;
                String group = Conscrypt.getGroupName(socket);
                if (!REQUIRED_GROUP.equals(group)) return false;
                verifiedGroup = group;
                if (!Arrays.equals(parseIpLiteral(hostname), dialedIp)) return false;
                Certificate[] peer = session.getPeerCertificates();
                if (peer.length == 0 || !(peer[0] instanceof X509Certificate)) return false;
                validateLeaf((X509Certificate) peer[0], expectedSpkiSha256, dialedIp);
                return true;
            } catch (Exception e) {
                return false;
            }
        };

        ConnectionSpec spec = new ConnectionSpec.Builder(ConnectionSpec.MODERN_TLS)
            .tlsVersions(TlsVersion.TLS_1_3)
            .build();
        this.client = new OkHttpClient.Builder()
            .sslSocketFactory(socketFactory, trustManager)
            .hostnameVerifier(hostnameVerifier)
            .connectionSpecs(Collections.singletonList(spec))
            .connectionPool(new ConnectionPool(0, 1, TimeUnit.SECONDS))
            .followRedirects(false)
            .followSslRedirects(false)
            .retryOnConnectionFailure(false)
            .connectTimeout(5, TimeUnit.SECONDS)
            .readTimeout(10, TimeUnit.SECONDS)
            .writeTimeout(10, TimeUnit.SECONDS)
            .callTimeout(15, TimeUnit.SECONDS)
            .build();
    }

    static BfeTransport forIpOrigin(String url, String pinHex) throws Exception {
        URI uri = new URI(url);
        if (!"https".equalsIgnoreCase(uri.getScheme())) throw new IllegalArgumentException("origin must be https");
        if (uri.getUserInfo() != null || uri.getRawQuery() != null || uri.getRawFragment() != null) {
            throw new IllegalArgumentException("origin must not contain credentials, query, or fragment");
        }
        String path = uri.getPath();
        if (path != null && !path.isEmpty() && !"/".equals(path)) throw new IllegalArgumentException("origin must not contain a path");
        String host = uri.getHost();
        if (host == null) throw new IllegalArgumentException("origin host must be an IP literal");
        int port = uri.getPort();
        if (port <= 0 || port > 65535) throw new IllegalArgumentException("origin must contain an explicit port");
        byte[] dialedIp = parseIpLiteral(host);
        byte[] pin = decodeHex(pinHex);
        if (pin.length != 32) throw new IllegalArgumentException("SPKI pin must be 32 bytes");
        String hostForUri = dialedIp.length == 16 ? "[" + InetAddress.getByAddress(dialedIp).getHostAddress() + "]" : InetAddress.getByAddress(dialedIp).getHostAddress();
        URI origin = new URI("https", null, hostForUri, port, "/", null, null);
        return new BfeTransport(origin, pin, dialedIp);
    }

    // Each upgrade owns its TLS verifier and socket state, isolated from REST and all other attempts.
    static void openBridge(String url, String pinHex, String ticket, WebSocketListener listener,
            CancellationSignal signal) throws Exception {
        if (ticket == null || !ticket.matches("[A-Za-z0-9_-]{43}")) throw new IOException("invalid ticket");
        signal.throwIfCanceled();
        BfeTransport transport = forIpOrigin(url, pinHex);
        try {
            Request request = new Request.Builder()
                .url(transport.origin.resolve("/bridge?ticket=" + ticket).toURL()).build();
            signal.throwIfCanceled();
            WebSocket socket = transport.client.newWebSocket(request, listener);
            signal.setOnCancelListener(() -> {
                socket.cancel();
                transport.close();
            });
        } catch (Exception | LinkageError failure) {
            transport.close();
            throw failure;
        }
    }

    Response get(String relativePath) throws IOException {
        return get(relativePath, new CancellationSignal());
    }

    synchronized Response get(String relativePath, CancellationSignal cancellation) throws IOException {
        return request("GET", relativePath, null, null, null, cancellation);
    }

    /**
     * One authenticated or pairing request. Bearer/receipt values are validated
     * as 256-bit base64url secrets and are never returned or logged by this class.
     */
    synchronized Response request(String method, String relativePath, String bearerToken, String receipt,
            byte[] body, CancellationSignal cancellation) throws IOException {
        lastSocket = null;
        verifiedGroup = null;
        if (relativePath == null || !relativePath.startsWith("/") || relativePath.startsWith("//")
                || relativePath.contains("\\") || relativePath.contains("#") || relativePath.contains(" ")
                || !relativePath.matches("[ -~]+")) {
            throw new IllegalArgumentException("path must be a same-origin absolute path");
        }
        if (!"GET".equals(method) && !"POST".equals(method)) throw new IllegalArgumentException("method not allowed");
        if (bearerToken != null && !bearerToken.matches("[A-Za-z0-9_-]{43}")) throw new IllegalArgumentException("invalid token");
        if (receipt != null && !receipt.matches("[A-Za-z0-9_-]{43}")) throw new IllegalArgumentException("invalid receipt");
        if (body != null && body.length > MAX_REQUEST_BYTES) throw new IllegalArgumentException("request too large");
        if ("GET".equals(method) && body != null && body.length > 0) throw new IllegalArgumentException("GET body not allowed");
        if (bearerToken != null && receipt != null) throw new IllegalArgumentException("ambiguous credentials");
        Request.Builder builder = new Request.Builder().url(origin.resolve(relativePath).toURL());
        if (bearerToken != null) builder.header("Authorization", "Bearer " + bearerToken);
        if (receipt != null) builder.header("X-BFE-Receipt", receipt);
        if ("POST".equals(method)) {
            builder.post(RequestBody.create(body == null ? new byte[0] : body,
                MediaType.parse("application/json; charset=utf-8")));
        } else {
            builder.get();
        }
        okhttp3.Call call = client.newCall(builder.build());
        cancellation.setOnCancelListener(call::cancel);
        try (okhttp3.Response response = call.execute()) {
            String group = verifiedGroup;
            byte[] responseBody = readBodyLimited(response);
            SSLSocket socket = lastSocket;
            String protocol = socket == null ? null : socket.getSession().getProtocol();
            if (!REQUIRED_GROUP.equals(group)) throw new IOException("unexpected TLS group: " + group);
            if (!"TLSv1.3".equals(protocol)) throw new IOException("unexpected TLS protocol: " + protocol);
            return new Response(response.code(), responseBody, protocol, group, rightsEpoch(response));
        } finally {
            cancellation.setOnCancelListener(null);
        }
    }

    private static long rightsEpoch(okhttp3.Response response) {
        List<String> values = response.headers("X-BFE-Rights-Epoch");
        if (values.size() != 1 || !values.get(0).matches("[1-9][0-9]{0,15}")) return -1;
        long epoch = Long.parseLong(values.get(0));
        return epoch <= 9_007_199_254_740_991L ? epoch : -1;
    }

    private byte[] readBodyLimited(okhttp3.Response response) throws IOException {
        if (response.body() == null) return new byte[0];
        try (InputStream in = response.body().byteStream()) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buffer = new byte[8192];
            int read;
            while ((read = in.read(buffer)) != -1) {
                if (out.size() + read > MAX_BODY_BYTES) throw new IOException("response body too large");
                out.write(buffer, 0, read);
            }
            return out.toByteArray();
        }
    }

    static void validateLeaf(X509Certificate cert, byte[] expectedSpkiSha256, byte[] dialedIp) throws CertificateException {
        try {
            cert.checkValidity();
        } catch (CertificateExpiredException e) {
            throw new CertificateException("EXPIRED", e);
        } catch (CertificateNotYetValidException e) {
            throw new CertificateException("NOT_YET_VALID", e);
        }
        byte[] actual;
        try {
            actual = MessageDigest.getInstance("SHA-256").digest(cert.getPublicKey().getEncoded());
        } catch (NoSuchAlgorithmException e) {
            throw new CertificateException(e);
        }
        if (!MessageDigest.isEqual(expectedSpkiSha256, actual)) throw new CertificateException("SPKI_PIN");

        List<byte[]> ipSans = new ArrayList<>();
        Collection<List<?>> names;
        try {
            names = cert.getSubjectAlternativeNames();
        } catch (CertificateException e) {
            throw new CertificateException("EXACT_SAN", e);
        }
        if (names != null) {
            for (List<?> name : names) {
                if (name != null && name.size() >= 2 && Integer.valueOf(7).equals(name.get(0)) && name.get(1) instanceof String) {
                    try {
                        ipSans.add(parseIpLiteral((String) name.get(1)));
                    } catch (IllegalArgumentException e) {
                        throw new CertificateException("EXACT_SAN", e);
                    }
                }
            }
        }
        boolean dialedPresent = false;
        for (byte[] ipSan : ipSans) {
            if (Arrays.equals(ipSan, dialedIp)) dialedPresent = true;
        }
        if (!dialedPresent) throw new CertificateException("EXACT_SAN");
    }

    static byte[] parseIpLiteral(String value) {
        if (value == null || value.isEmpty()) throw new IllegalArgumentException("empty IP literal");
        if (value.indexOf(':') >= 0) {
            if (value.contains("%")) throw new IllegalArgumentException("zone identifiers are not allowed");
            try {
                InetAddress address = InetAddress.getByName(value);
                byte[] bytes = address.getAddress();
                if (bytes.length != 16) throw new IllegalArgumentException("not an IPv6 literal");
                return bytes;
            } catch (UnknownHostException e) {
                throw new IllegalArgumentException("invalid IPv6 literal", e);
            }
        }
        String[] parts = value.split("\\.", -1);
        if (parts.length != 4) throw new IllegalArgumentException("origin host must be an IP literal");
        byte[] bytes = new byte[4];
        for (int i = 0; i < 4; i++) {
            String part = parts[i];
            if (part.isEmpty() || part.length() > 3 || (part.length() > 1 && part.charAt(0) == '0')) throw new IllegalArgumentException("invalid IPv4 literal");
            int octet = 0;
            for (int j = 0; j < part.length(); j++) {
                char c = part.charAt(j);
                if (c < '0' || c > '9') throw new IllegalArgumentException("invalid IPv4 literal");
                octet = octet * 10 + (c - '0');
            }
            if (octet > 255) throw new IllegalArgumentException("invalid IPv4 literal");
            bytes[i] = (byte) octet;
        }
        return bytes;
    }

    private static byte[] decodeHex(String hex) {
        if (hex == null || (hex.length() % 2) != 0) throw new IllegalArgumentException("invalid hex pin");
        byte[] out = new byte[hex.length() / 2];
        for (int i = 0; i < out.length; i++) {
            int hi = Character.digit(hex.charAt(i * 2), 16);
            int lo = Character.digit(hex.charAt(i * 2 + 1), 16);
            if (hi < 0 || lo < 0) throw new IllegalArgumentException("invalid hex pin");
            out[i] = (byte) ((hi << 4) | lo);
        }
        return out;
    }

    private final class ConfiguredSocketFactory extends SSLSocketFactory {
        private final SSLSocketFactory delegate;
        ConfiguredSocketFactory(SSLSocketFactory delegate) { this.delegate = delegate; }
        private Socket configure(Socket socket) {
            if (!(socket instanceof SSLSocket)) throw new IllegalStateException("TLS socket factory returned a non-TLS socket");
            SSLSocket ssl = (SSLSocket) socket;
            ssl.setEnabledProtocols(new String[]{"TLSv1.3"});
            Conscrypt.setNamedGroups(ssl, new String[]{REQUIRED_GROUP});
            lastSocket = ssl;
            return socket;
        }
        @Override public String[] getDefaultCipherSuites() { return delegate.getDefaultCipherSuites(); }
        @Override public String[] getSupportedCipherSuites() { return delegate.getSupportedCipherSuites(); }
        @Override public Socket createSocket() throws IOException { return configure(delegate.createSocket()); }
        @Override public Socket createSocket(String host, int port) throws IOException { return configure(delegate.createSocket(host, port)); }
        @Override public Socket createSocket(String host, int port, InetAddress localHost, int localPort) throws IOException { return configure(delegate.createSocket(host, port, localHost, localPort)); }
        @Override public Socket createSocket(InetAddress host, int port) throws IOException { return configure(delegate.createSocket(host, port)); }
        @Override public Socket createSocket(InetAddress host, int port, InetAddress localHost, int localPort) throws IOException { return configure(delegate.createSocket(host, port, localHost, localPort)); }
        @Override public Socket createSocket(Socket socket, String host, int port, boolean autoClose) throws IOException { return configure(delegate.createSocket(socket, host, port, autoClose)); }
    }

    @Override public void close() {
        client.connectionPool().evictAll();
        client.dispatcher().executorService().shutdown();
    }
}
