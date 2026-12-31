import assert from "node:assert/strict";
import { once } from "node:events";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { connect } from "node:tls";
import { buildApp, PQ_TLS_GROUPS, PQ_TLS_MIN_VERSION } from "../dist/app.js";
import { TlsIdentity } from "../dist/tls-identity.js";

test("TLS is restricted to post-quantum hybrid groups on TLS 1.3", () => {
  assert.equal(PQ_TLS_GROUPS, "X25519MLKEM768:SecP256r1MLKEM768");
  assert.equal(PQ_TLS_MIN_VERSION, "TLSv1.3");
});

test("real API negotiates its approved hybrid group and refuses a classical-only client", { timeout: 30_000 }, async () => {
  const scratch = mkdtempSync(join(tmpdir(), "bfe-tls-api-"));
  const dir = join(scratch, "state");
  const certPath = join(dir, "identity.crt");
  let app;
  try {
    await new TlsIdentity({ stateDir: dir }).initialize();
    app = buildApp({ tlsKeyPath: join(dir, "identity.key"), tlsCertPath: certPath });
    await app.listen({ host: "127.0.0.1", port: 0 });
    const options = { host: "127.0.0.1", port: app.server.address().port, ca: readFileSync(certPath), minVersion: "TLSv1.3" };
    const allowed = connect({ ...options, ecdhCurve: "X25519MLKEM768" });
    try {
      await once(allowed, "secureConnect");
      assert.equal(allowed.getProtocol(), "TLSv1.3");
      assert.equal(allowed.getEphemeralKeyInfo().name, "X25519MLKEM768");
    } finally {
      allowed.destroy();
    }

    const refused = connect({ ...options, ecdhCurve: "X25519" });
    try {
      await assert.rejects(once(refused, "secureConnect"), { code: /_ALERT_HANDSHAKE_FAILURE$/ });
    } finally {
      refused.destroy();
    }
  } finally {
    await app?.close();
    rmSync(scratch, { recursive: true, force: true });
  }
});
