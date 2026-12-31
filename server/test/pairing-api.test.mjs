import assert from "node:assert/strict";
import { test, describe, beforeEach, afterEach } from "node:test";
import { mkdtempSync, rmSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { randomBytes } from "node:crypto";
import { PathGuard } from "../dist/pathguard.js";
import { RootsStore } from "../dist/roots-store.js";
import { DeviceTokenStore } from "../dist/device-tokens.js";
import { PairingService } from "../dist/pairing.js";
import { AuditLog } from "../dist/audit-log.js";
import { AdminAuth } from "../dist/admin-auth.js";
import { buildApp } from "../dist/app.js";
import { buildAdminApp } from "../dist/admin-app.js";
import { generateMlkemKeyPair, decapsulateForPrivateKey, deriveCorrelationCode } from "../dist/pairing-crypto.js";

const ADMIN_PASSWORD = "correct horse battery staple";

describe("pairing + read API integration", () => {
  let tempDir;
  let rootDir;
  let api;
  let admin;
  let rootsStore;
  let tokenStore;
  let pairing;
  let rootId;
  let now;

  beforeEach(async () => {
    tempDir = mkdtempSync(join(tmpdir(), "bfe-pair-api-"));
    rootDir = join(tempDir, "data");
    mkdirSync(join(rootDir, "real"), { recursive: true });
    writeFileSync(join(rootDir, "real", "hello.txt"), "hello world");
    writeFileSync(join(rootDir, ".env"), "TOKEN=1");

    const pepper = randomBytes(32);
    const guard = new PathGuard();
    rootsStore = new RootsStore({ stateDir: tempDir, guard });
    rootsStore.load();
    const preview = rootsStore.preview({ path: rootDir, label: "Data", writable: true });
    rootId = rootsStore.register(preview.previewToken).id;

    tokenStore = new DeviceTokenStore({ stateDir: tempDir, pepper });
    tokenStore.load();
    const audit = new AuditLog({ stateDir: tempDir, pepper });
    const serverInfo = { serverId: "11111111-1111-4111-8111-111111111111", url: "https://127.0.0.1:4700", fp: "sha256-" + "a".repeat(64) };
    now = Date.now();
    pairing = new PairingService({
      stateDir: tempDir,
      pepper,
      tokenStore,
      serverInfo,
      audit,
      now: () => now,
    });
    api = buildApp({ tokenStore, pairingService: pairing, rootsStore, guard, audit, serverInfo });
    const adminAuth = new AdminAuth({ stateDir: tempDir });
    await adminAuth.enroll(ADMIN_PASSWORD);
    admin = buildAdminApp({
      adminAuth,
      audit,
      port: 4701,
      pairingService: pairing,
      tokenStore,
      rootsStore,
    });
    await api.ready();
    await admin.ready();
  });

  afterEach(async () => {
    await api.close();
    await admin.close();
    if (tempDir && existsSync(tempDir)) rmSync(tempDir, { recursive: true, force: true });
  });

  async function adminSession() {
    const login = await admin.inject({
      method: "POST",
      url: "/admin/login",
      headers: { host: "127.0.0.1:4701" },
      payload: { password: ADMIN_PASSWORD },
    });
    assert.equal(login.statusCode, 200);
    const cookie = login.headers["set-cookie"].split(";")[0];
    const step = await admin.inject({
      method: "POST",
      url: "/admin/step-up",
      headers: { host: "127.0.0.1:4701", cookie, "x-bfe-csrf": login.json().csrfToken },
      payload: { password: ADMIN_PASSWORD },
    });
    assert.equal(step.statusCode, 200);
    return {
      cookie: step.headers["set-cookie"].split(";")[0],
      csrf: step.json().csrfToken,
    };
  }

  async function pairPhone({ checkFloor = false } = {}) {
    const { cookie, csrf } = await adminSession();
    const mint = await admin.inject({
      method: "POST",
      url: "/admin/pairing",
      headers: { host: "127.0.0.1:4701", cookie, "x-bfe-csrf": csrf },
      payload: { tokenClass: "apk", rights: { [rootId]: { read: true, edit: true } } },
    });
    assert.equal(mint.statusCode, 200);
    const phone = generateMlkemKeyPair();
    const request = {
      pairingToken: mint.json().qr.pair,
      deviceName: "Test Phone",
      ephemeralPublicKeyB64: phone.publicKeySpkiB64,
    };
    if (checkFloor) {
      const outdated = await api.inject({
        method: "POST",
        url: "/api/v1/pairing/exchange",
        payload: { ...request, protocolVersion: { major: 1, minor: 1 } },
      });
      assert.equal(outdated.statusCode, 426);
      assert.equal(outdated.json().error.code, "VERSION_MISMATCH");
      assert.equal(tokenStore.listDevices().length, 0);
    }
    const exchange = await api.inject({
      method: "POST",
      url: "/api/v1/pairing/exchange",
      payload: { ...request, protocolVersion: { major: 1, minor: 2 } },
    });
    assert.equal(exchange.statusCode, 200);
    const paired = exchange.json();
    const shared = decapsulateForPrivateKey(phone.privateKeyPkcs8B64, paired.ciphertextB64);
    return { phoneCode: deriveCorrelationCode(shared), exchange: paired, cookie, csrf };
  }

  test("full flow: mint → exchange → approve → token → read API", async () => {
    const { phoneCode, exchange, cookie, csrf } = await pairPhone({ checkFloor: true });

    const devices = await admin.inject({
      method: "GET",
      url: "/admin/devices",
      headers: { host: "127.0.0.1:4701", cookie },
    });
    assert.equal(devices.statusCode, 200);
    assert.equal(devices.headers["cache-control"], "no-store");
    const pending = devices.json().devices.find((d) => d.deviceId === exchange.deviceId);
    assert.equal(pending.correlationCode, phoneCode);

    const confirm = (payload) => admin.inject({
      method: "POST",
      url: `/admin/devices/${exchange.deviceId}/approve`,
      headers: { host: "127.0.0.1:4701", cookie, "x-bfe-csrf": csrf },
      payload,
    });
    const rejectedCode = phoneCode === "000000" ? "000001" : "000000";
    assert.equal((await confirm({})).statusCode, 400);
    assert.equal((await confirm({ phoneCode: Number(phoneCode) })).statusCode, 400);
    const rejected = await confirm({ phoneCode: rejectedCode });
    assert.equal(rejected.statusCode, 403);
    assert.deepEqual(pairing.status(exchange.receipt), { status: "pending" });
    const approve = await confirm({ phoneCode });
    assert.equal(approve.statusCode, 200);
    assert.deepEqual(approve.json(), { ok: true });

    const auditEntries = readFileSync(join(tempDir, "audit.jsonl"), "utf8").trim().split(/\r?\n/).map((line) => JSON.parse(line));
    const approvals = auditEntries.filter((entry) => entry.type === "pairing.approve");
    assert.deepEqual(approvals.map((entry) => entry.outcome), ["denied", "intent"]);
    assert.ok(approvals.every((entry) => Object.keys(entry).every(
      (key) => ["seq", "ts", "type", "deviceId", "intentId", "outcome", "prevMac", "mac"].includes(key),
    )));

    const status = await api.inject({
      method: "GET",
      url: "/api/v1/pairing/status",
      headers: { "x-bfe-receipt": exchange.receipt },
    });
    assert.equal(status.statusCode, 200);
    const { token, deliveryId } = status.json();
    assert.ok(token.length >= 40);

    const ack = await api.inject({
      method: "POST",
      url: "/api/v1/pairing/ack",
      headers: { "x-bfe-receipt": exchange.receipt },
      payload: { deliveryId },
    });
    assert.equal(ack.statusCode, 200);

    const auth = { authorization: `Bearer ${token}` };
    const info = await api.inject({ method: "GET", url: "/api/v1/info", headers: auth });
    assert.equal(info.headers["x-bfe-rights-epoch"], String(tokenStore.rightsEpoch()));
    assert.equal((await api.inject({ method: "GET", url: "/api/v1/info" })).headers["x-bfe-rights-epoch"], undefined);
    const roots = await api.inject({ method: "GET", url: "/api/v1/roots", headers: auth });
    assert.equal(roots.statusCode, 200);
    assert.equal(roots.json().roots.length, 1);
    assert.equal(roots.json().roots[0].writable, false);

    const list = await api.inject({
      method: "GET",
      url: `/api/v1/list?rootId=${rootId}&path=real`,
      headers: auth,
    });
    assert.equal(list.statusCode, 200);
    assert.deepEqual(list.json().entries.map((e) => e.name), ["hello.txt"]);

    const file = await api.inject({
      method: "GET",
      url: `/api/v1/file?rootId=${rootId}&path=${encodeURIComponent("real/hello.txt")}`,
      headers: auth,
    });
    assert.equal(file.statusCode, 200);
    assert.equal(file.headers["x-bfe-rights-epoch"], info.headers["x-bfe-rights-epoch"]);
    assert.equal(file.json().content, "hello world");
    assert.equal(file.json().editable, false);
    assert.ok(file.json().hash.length === 64);
    const write = await api.inject({
      method: "PUT",
      url: `/api/v1/file?rootId=${rootId}&path=real/hello.txt`,
      headers: auth,
      payload: { content: Buffer.from("changed").toString("base64"), expectedHash: file.json().hash },
    });
    assert.equal(write.statusCode, 403);
    assert.equal(readFileSync(join(rootDir, "real", "hello.txt"), "utf8"), "hello world");

    const denied = await api.inject({
      method: "GET",
      url: `/api/v1/file?rootId=${rootId}&path=.env`,
      headers: auth,
    });
    assert.equal(denied.statusCode, 403);
    assert.equal(denied.json().error.code, "FORBIDDEN");

    const search = await api.inject({
      method: "GET",
      url: `/api/v1/search?rootId=${rootId}&name=hello`,
      headers: auth,
    });
    assert.equal(search.statusCode, 200);
    assert.deepEqual(search.json().results.map((r) => r.path), ["real/hello.txt"]);
  });

  test("unauthenticated and revoked tokens are rejected", async () => {
    const anon = await api.inject({ method: "GET", url: "/api/v1/roots" });
    assert.equal(anon.statusCode, 401);

    const { phoneCode, exchange, cookie, csrf } = await pairPhone();
    const approve = await admin.inject({
      method: "POST",
      url: `/admin/devices/${exchange.deviceId}/approve`,
      headers: { host: "127.0.0.1:4701", cookie, "x-bfe-csrf": csrf },
      payload: { phoneCode },
    });
    assert.equal(approve.statusCode, 200);
    const status = await api.inject({
      method: "GET",
      url: "/api/v1/pairing/status",
      headers: { "x-bfe-receipt": exchange.receipt },
    });
    const { token, deliveryId } = status.json();
    await api.inject({
      method: "POST",
      url: "/api/v1/pairing/ack",
      headers: { "x-bfe-receipt": exchange.receipt },
      payload: { deliveryId },
    });
    const before = await api.inject({
      method: "GET",
      url: "/api/v1/roots",
      headers: { authorization: `Bearer ${token}` },
    });
    assert.equal(before.statusCode, 200);

    const revoke = await admin.inject({
      method: "DELETE",
      url: `/admin/devices/${exchange.deviceId}`,
      headers: { host: "127.0.0.1:4701", cookie, "x-bfe-csrf": csrf },
    });
    assert.equal(revoke.statusCode, 200);
    const after = await api.inject({
      method: "GET",
      url: "/api/v1/roots",
      headers: { authorization: `Bearer ${token}` },
    });
    assert.equal(after.statusCode, 401);
  });

  test("receipt poll limits return Retry-After without blocking ack", async () => {
    const { phoneCode, exchange, cookie, csrf } = await pairPhone();
    const approve = await admin.inject({
      method: "POST",
      url: `/admin/devices/${exchange.deviceId}/approve`,
      headers: { host: "127.0.0.1:4701", cookie, "x-bfe-csrf": csrf },
      payload: { phoneCode },
    });
    assert.equal(approve.statusCode, 200);

    const headers = { "x-bfe-receipt": exchange.receipt };
    const poll = () => api.inject({ method: "GET", url: "/api/v1/pairing/status", headers });
    const first = await poll();
    assert.equal(first.statusCode, 200);
    for (let i = 1; i < 30; i++) assert.equal((await poll()).body, first.body);
    now += 59_999;
    const blocked = await poll();
    assert.equal(blocked.statusCode, 429);
    assert.equal(blocked.json().error.code, "RATE_LIMITED");
    assert.equal(blocked.headers["retry-after"], "1");

    const ack = await api.inject({
      method: "POST",
      url: "/api/v1/pairing/ack",
      headers,
      payload: { deliveryId: first.json().deliveryId },
    });
    assert.equal(ack.statusCode, 200);
  });
});
