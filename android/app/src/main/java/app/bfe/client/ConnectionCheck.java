package app.bfe.client;

import android.util.JsonReader;
import android.util.JsonToken;
import java.io.IOException;
import java.io.StringReader;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Locale;

final class ConnectionCheck {
    private ConnectionCheck() {}

    static String origin(String endpoint) {
        if (!endpoint.matches("100\\.[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}:[1-9][0-9]{0,4}")) return null;
        int colon = endpoint.indexOf(':');
        if (Integer.parseInt(endpoint.substring(colon + 1)) > 65535) return null;
        try {
            byte[] ip = BfeTransport.parseIpLiteral(endpoint.substring(0, colon));
            return (ip[1] & 0xc0) == 0x40 ? "https://" + endpoint : null;
        } catch (IllegalArgumentException invalid) {
            return null;
        }
    }

    static String pinHex(String pin) {
        if (pin.matches("(?:sha256-)?[0-9a-fA-F]{64}")) return pin.substring(pin.length() - 64);
        if (!pin.matches("[A-Za-z0-9_-]{43}")) return null;
        byte[] bytes = Base64.getUrlDecoder().decode(pin);
        if (!Base64.getUrlEncoder().withoutPadding().encodeToString(bytes).equals(pin)) return null;
        return String.format(Locale.ROOT, "%064x", new BigInteger(1, bytes));
    }

    static String run(String origin, String pinHex, android.os.CancellationSignal cancellation) {
        if (cancellation.isCanceled()) return "cancelled";
        try (BfeTransport transport = BfeTransport.forIpOrigin(origin, pinHex)) {
            BfeTransport.Response response = transport.get("/api/v1/health", cancellation);
            return health(response.status, response.body);
        } catch (Exception | LinkageError unavailable) {
            return "failed";
        }
    }

    static String health(int status, byte[] body) {
        if (status != 200 || body.length > 2048) return "failed";
        String text = new String(body, StandardCharsets.UTF_8);
        // The fixed ASCII health schema needs no escapes; Android accepts some invalid escapes.
        if (text.indexOf('\\') >= 0 || !text.matches("[ -~\\t\\r\\n]+")) return "failed";
        try (JsonReader json = new JsonReader(new StringReader(text))) {
            boolean ok = false;
            long major = -1, minor = -1;
            json.beginObject();
            while (json.hasNext()) {
                String name = json.nextName();
                if (name.equals("status") && !ok) {
                    if (json.peek() != JsonToken.STRING || !"ok".equals(json.nextString())) return "failed";
                    ok = true;
                } else if (name.equals("protocolVersion") && major < 0) {
                    json.beginObject();
                    while (json.hasNext()) {
                        String field = json.nextName();
                        if (json.peek() != JsonToken.NUMBER) return "failed";
                        String digits = json.nextString();
                        if (!digits.matches("0|[1-9][0-9]{0,15}")) return "failed";
                        long number = Long.parseLong(digits);
                        if (number > 9_007_199_254_740_991L) return "failed";
                        if (field.equals("major") && major < 0) major = number;
                        else if (field.equals("minor") && minor < 0) minor = number;
                        else return "failed";
                    }
                    json.endObject();
                    if (major < 0 || minor < 0) return "failed";
                } else return "failed";
            }
            json.endObject();
            if (!ok || major < 0 || json.peek() != JsonToken.END_DOCUMENT) return "failed";
            return major == 1 && minor >= 2 ? "verified" : "incompatible";
        } catch (IOException | IllegalStateException malformed) {
            return "failed";
        }
    }
}
