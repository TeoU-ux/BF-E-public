import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { appendFileSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { buildAdminApp } from "../dist/admin-app.js";
import { AdminAuth } from "../dist/admin-auth.js";
import { AuditLog } from "../dist/audit-log.js";
import { DeviceTokenStore } from "../dist/device-tokens.js";
import { PairingService } from "../dist/pairing.js";

test("legacy admin revoke refuses a nonrotatable five-slot audit before writing its intent or revoking", async () => {
  const stateDir = mkdtempSync(join(tmpdir(), "bfe-audit-legacy-revoke-"));
  const pepper = randomBytes(32);
  const audit = new AuditLog({ stateDir, pepper });
  const closed = [];
  const changes = [];
  const tokenStore = new DeviceTokenStore({ stateDir, pepper, onAuthorizationChange: (id) => changes.push(id) });
  const auth = new AdminAuth({ stateDir });
  const password = "synthetic audit admission test password";
  const host = "127.0.0.1:4701";
  let app;
  try {
    tokenStore.load();
    const { deviceId } = tokenStore.createPendingDevice({
      name: "Synthetic approved device", tokenClass: "apk", rights: {},
      expiresAt: new Date(Date.now() + 60 * 60_000).toISOString(),
    });
    const { token } = tokenStore.approveDevice(deviceId);
    assert.ok(tokenStore.findByToken(token)?.deviceId === deviceId);
    const pairingService = new PairingService({
      stateDir, pepper, audit, tokenStore,
      serverInfo: { serverId: "11111111-1111-4111-8111-111111111111", url: "https://127.0.0.1:4700", fp: null },
    });
    await auth.enroll(password);
    app = buildAdminApp({
      adminAuth: auth, audit, tokenStore, pairingService, port: 4701,
      hub: { closeDevice(...args) { closed.push(args); } },
    });
    const login = await app.inject({
      method: "POST", url: "/admin/login", headers: { host }, payload: { password },
    });
    assert.equal(login.statusCode, 200);
    const step = await app.inject({
      method: "POST", url: "/admin/step-up",
      headers: { host, cookie: login.headers["set-cookie"].split(";")[0], "x-bfe-csrf": login.json().csrfToken },
      payload: { password },
    });
    assert.equal(step.statusCode, 200);

    // Keep the genuine signed order, but use the legacy five occupied slots
    // without versioned markers. The remaining 400 bytes fit the revoke intent,
    // but not its subsequent terminal record.
    for (let i = 0; i < 5; i++) audit.append({ type: "file.read" });
    const records = readFileSync(audit.path, "utf8").trimEnd().split("\n");
    for (let i = 0; i < 4; i++) writeFileSync(`${audit.path}.${4 - i}`, `${records[i]}\n`);
    writeFileSync(audit.path, `${records.slice(4).join("\n")}\n`);
    const padding = Buffer.alloc(20_000_000 - 400 - statSync(audit.path).size, 0x20);
    padding[padding.length - 1] = 0x0a;
    appendFileSync(audit.path, padding);
    assert.deepEqual(audit.verifyChain(), { ok: true, count: records.length });
    assert.equal(audit.inspectRecovery().status, "clear");

    const snapshot = () => readdirSync(stateDir).sort().map((name) => [name, readFileSync(join(stateDir, name))]);
    const before = snapshot();
    const beforeChanges = changes.length;
    const revoke = await app.inject({
      method: "DELETE", url: `/admin/devices/${deviceId}`,
      headers: { host, cookie: step.headers["set-cookie"].split(";")[0], "x-bfe-csrf": step.json().csrfToken },
    });
    assert.equal(revoke.statusCode, 500);
    assert.ok(tokenStore.getActiveDevice(deviceId), "the originally authorized device must remain active");
    assert.equal(changes.length, beforeChanges);
    assert.deepEqual(closed, []);
    const after = snapshot();
    assert.deepEqual(after.map(([name]) => name), before.map(([name]) => name));
    for (const [index, [name, bytes]] of before.entries()) {
      assert.ok(after[index][1].equals(bytes), `${name} must remain byte-for-byte unchanged`);
    }
    assert.equal(new AuditLog({ stateDir, pepper }).inspectRecovery().status, "clear");
  } finally {
    await app?.close();
    rmSync(stateDir, { recursive: true, force: true });
  }
});
