import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { buildApp, VIEW_CAP_BYTES } from "../dist/app.js";
import { AuditLog } from "../dist/audit-log.js";
import { DeviceTokenStore } from "../dist/device-tokens.js";
import { RootsStore } from "../dist/roots-store.js";

test("read API enforces the lower view cap, audits successful reads, and collapses scope denials", async () => {
  const stateDir = mkdtempSync(join(tmpdir(), "bfe-read-api-"));
  const pepper = randomBytes(32);
  const roots = new RootsStore({ stateDir });
  const register = (name) => {
    const path = join(stateDir, name);
    mkdirSync(path);
    return roots.register(roots.preview({ path, label: name }).previewToken).id;
  };
  const shared = register("shared");
  const unshared = register("unshared");
  writeFileSync(join(stateDir, "shared", "small.txt"), "hello");
  writeFileSync(join(stateDir, "shared", "large.txt"), "longer");
  const tokens = new DeviceTokenStore({ stateDir, pepper });
  const { deviceId } = tokens.createPendingDevice({
    name: "Reader", tokenClass: "apk", expiresAt: new Date(Date.now() + 60_000).toISOString(),
    rights: { [shared]: { read: true, edit: false } },
  });
  const { token } = tokens.approveDevice(deviceId);
  const audit = new AuditLog({ stateDir, pepper });
  const app = buildApp({ tokenStore: tokens, rootsStore: roots, guard: roots.guard, audit, viewCapBytes: 5 });
  const read = (url) => app.inject({ url, headers: { authorization: `Bearer ${token}` } });
  try {
    assert.equal((await read("/api/v1/roots")).statusCode, 200);
    assert.equal((await read(`/api/v1/list?rootId=${shared}&path=`)).statusCode, 200);
    assert.equal((await read(`/api/v1/search?rootId=${shared}&name=small`)).statusCode, 200);
    assert.equal((await read(`/api/v1/file?rootId=${shared}&path=small.txt`)).json().content, "hello");
    assert.equal((await read(`/api/v1/file?rootId=${shared}&path=large.txt`)).statusCode, 413);
    for (const [rootId, path] of [[unshared, "small.txt"], ["unknown", "small.txt"], [shared, ".env"]]) {
      const response = await read(`/api/v1/file?rootId=${rootId}&path=${path}`);
      assert.equal(response.statusCode, 403);
      assert.equal(response.payload, '{"error":{"code":"FORBIDDEN","message":"Forbidden"}}');
    }
    assert.deepEqual(audit.verifyChain(), { ok: true, count: 4 });
    assert.throws(() => buildApp({ viewCapBytes: VIEW_CAP_BYTES + 1 }), /view cap/i);
  } finally {
    await app.close();
    rmSync(stateDir, { recursive: true, force: true });
  }
});

test("pairing boundary rejections are counted without logging submitted credentials", async (t) => {
  const stateDir = mkdtempSync(join(tmpdir(), "bfe-exchange-audit-"));
  t.after(() => rmSync(stateDir, { recursive: true, force: true }));
  const audit = new AuditLog({ stateDir, pepper: randomBytes(32) });
  const pairingService = { exchange: () => assert.fail("boundary rejection must not reach pairing") };
  const app = buildApp({ pairingService, audit });
  t.after(() => app.close());
  const exchange = (payload) => app.inject({
    method: "POST", url: "/api/v1/pairing/exchange",
    headers: { "content-type": "application/json" }, payload,
  });
  const credential = randomBytes(32).toString("base64url");
  assert.equal((await exchange("{")).statusCode, 400);
  assert.equal((await exchange({ pairingToken: credential })).statusCode, 400);
  const valid = { pairingToken: credential, deviceName: "Phone", ephemeralPublicKeyB64: "fixture" };
  assert.equal((await exchange({ ...valid, protocolVersion: { major: 1, minor: 1 } })).statusCode, 426);
  assert.equal((await exchange({ ...valid, protocolVersion: { major: 1, minor: 2 }, tokenClass: "browser" })).statusCode, 401);
  const flood = readFileSync(join(stateDir, "audit-unauth.jsonl"), "utf8");
  assert.equal(flood.includes(credential), false);
  assert.deepEqual(flood.trim().split("\n").map((line) => JSON.parse(line).reason), ["validation", "version", "credentials"]);
});
