import assert from "node:assert/strict";
import { test } from "node:test";
import { mkdtempSync, mkdirSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { SecurityStore } from "../dist/security-store.js";
import { DeviceTokenStore } from "../dist/device-tokens.js";
import { PairingService } from "../dist/pairing.js";
import { buildApp } from "../dist/app.js";
import { generateMlkemKeyPair } from "../dist/pairing-crypto.js";

function fixture(t, options = {}) {
  const base = join(tmpdir(), "opencode");
  mkdirSync(base, { recursive: true });
  const stateDir = mkdtempSync(join(base, "bfe-service-authority-"));
  const pepper = Buffer.alloc(32, 73);
  let offset = 0;
  const now = () => Date.now() + offset;
  const store = SecurityStore.createFresh({ stateDir, pepper, now, ...options });
  t.after(() => { store.close(); rmSync(stateDir, { recursive: true, force: true }); });
  const tokens = new DeviceTokenStore({ stateDir, pepper, securityStore: store,
    onAuthorizationChange: options.onAuthorizationChange });
  const opts = { stateDir, pepper, tokenStore: tokens, securityStore: store,
    serverInfo: { serverId: "11111111-1111-4111-8111-111111111111",
      url: "https://127.0.0.1:4700", fp: "sha256-" + "a".repeat(64) }, now };
  const pairing = new PairingService(opts);
  return { store, tokens, pairing, opts, stateDir, advance: (ms) => { offset += ms; } };
}
function exchange(f) {
  const minted = f.pairing.mint({ tokenClass: "apk", rights: {} });
  const keys = generateMlkemKeyPair();
  const pending = f.pairing.exchange({ pairingToken: minted.qr.pair,
    deviceName: "Synthetic", ephemeralPublicKeyB64: keys.publicKeySpkiB64 });
  return { ...pending, pair: minted.qr.pair };
}
function approve(f) {
  const p = exchange(f);
  f.pairing.approvePending(p.deviceId, f.pairing.pendingCode(p.deviceId));
  return { ...p, ...f.pairing.status(p.receipt) };
}

test("injected authority completes pairing and ack without legacy files or raw database credentials", async (t) => {
  const f = fixture(t);
  assert.equal(f.tokens.securityStore, f.store);
  const p = approve(f);
  assert.equal(p.status, "approved");
  assert.equal(f.tokens.findByToken(p.token).deviceId, p.deviceId);
  assert.equal(Object.hasOwn(f.tokens.listDevices()[0], "tokenHmac"), false);
  const app = buildApp({ tokenStore: f.tokens, pairingService: f.pairing });
  t.after(() => app.close());
  const response = await app.inject({ method: "GET", url: "/api/v1/pairing/status", headers: { "x-bfe-receipt": p.receipt } });
  assert.equal(response.statusCode, 200);
  assert.equal(response.json().token, p.token);
  assert.deepEqual(f.pairing.ack(p.receipt, p.deliveryId), { status: "acked" });
  assert.throws(() => f.pairing.status(p.receipt));
  assert.equal(f.store.snapshot().pending, null);
  assert.deepEqual(readdirSync(f.stateDir), ["authority"]);
  const bytes = readFileSync(join(f.stateDir, "authority", "security.sqlite"));
  for (const raw of [p.pair, p.receipt, p.token]) assert.equal(bytes.includes(Buffer.from(raw)), false);
  assert.ok(f.store.auditRecords().some((r) => r.type === "pairing.ack"));
});

test("revoke invalidates previously authorized identity and pending delivery", (t) => {
  const f = fixture(t);
  const p = approve(f);
  assert.ok(f.tokens.getActiveDevice(p.deviceId));
  f.tokens.revokeDevice(p.deviceId);
  assert.equal(f.tokens.findByToken(p.token), null);
  assert.equal(f.tokens.getActiveDevice(p.deviceId), null);
  assert.throws(() => f.pairing.status(p.receipt));
  assert.equal(f.store.snapshot().pending, null);
});

test("postcommit callback failure blocks shared authority and delivery", (t) => {
  const f = fixture(t, { onAuthorizationChange: () => { throw Error("synthetic"); } });
  const p = approve(f);
  f.tokens.updateDeviceRights(p.deviceId, {});
  assert.throws(() => f.tokens.getActiveDevice(p.deviceId), { code: "NOT_READY" });
  assert.throws(() => f.tokens.findByToken(p.token), { code: "NOT_READY" });
  assert.throws(() => f.pairing.status(p.receipt), { code: "NOT_READY" });
  assert.throws(() => f.store.snapshot(), { code: "NOT_READY" });
});

for (const boundary of ["intent.committed", "decision.beforeCommit", "decision.committed"]) {
  test(`approval uncertainty at ${boundary} blocks status, ack and authorization`, (t) => {
    let armed = false;
    const f = fixture(t, { testFault: (point) => { if (armed && point === boundary) throw Error("synthetic"); } });
    const p = exchange(f);
    const code = f.pairing.pendingCode(p.deviceId);
    armed = true;
    assert.throws(() => f.pairing.approvePending(p.deviceId, code), { code: "UNCERTAIN" });
    assert.throws(() => f.pairing.status(p.receipt), { code: "NOT_READY" });
    assert.throws(() => f.pairing.ack(p.receipt, "unknown"), { code: "NOT_READY" });
    assert.throws(() => f.tokens.getActiveDevice(p.deviceId), { code: "NOT_READY" });
  });
}

test("restart cleans pending marker with audited command and never revives raw delivery", (t) => {
  const f = fixture(t);
  const p = approve(f);
  const restarted = new PairingService(f.opts);
  assert.equal(f.store.snapshot().pending, null);
  assert.equal(f.tokens.getActiveDevice(p.deviceId), null);
  assert.throws(() => restarted.status(p.receipt));
  assert.ok(f.store.auditRecords().some((r) => r.type === "pairing.cleanup"));
});

test("pairing refuses a mismatched injected authority", (t) => {
  const f = fixture(t);
  const legacy = new DeviceTokenStore({ stateDir: f.stateDir, pepper: f.opts.pepper });
  assert.throws(() => new PairingService({ ...f.opts, tokenStore: legacy }));
});

for (const action of ["deny", "replace", "expire", "restart"]) {
  test(`pairing ${action} notifies only after compound removal and callback failure blocks delivery`, (t) => {
    let armed = false;
    let observed = false;
    const f = fixture(t, { onAuthorizationChange: (id) => {
      if (!armed) return;
      assert.equal(f.store.snapshot().pending, null);
      assert.equal(f.store.authorize({ deviceId: id }), null);
      observed = true;
      throw Error("synthetic");
    } });
    const p = approve(f);
    armed = true;
    const run = () => {
      if (action === "deny") f.pairing.denyPending(p.deviceId);
      if (action === "replace") f.pairing.mint({ tokenClass: "apk", rights: {} });
      if (action === "expire") { f.advance(120_001); f.pairing.sweep(); }
      if (action === "restart") new PairingService(f.opts);
    };
    try { run(); } catch (error) { assert.equal(error.code, "NOT_READY"); }
    assert.equal(observed, true);
    assert.throws(() => f.pairing.status(p.receipt), { code: "NOT_READY" });
    assert.throws(() => f.tokens.getActiveDevice(p.deviceId), { code: "NOT_READY" });
  });
}

test("rights, epochs, activity, deletion and legacy isolation use the injected authority", (t) => {
  const f = fixture(t);
  f.tokens.load();
  const p = approve(f);
  assert.equal(f.tokens.securityEpoch(), f.store.snapshot().metadata.securityEpoch);
  const previous = f.tokens.rightsEpoch();
  assert.equal(f.tokens.updateDeviceRights(p.deviceId, {}).issuedRightsEpoch, previous + 1);
  assert.equal(f.tokens.bumpRightsEpoch(), previous + 2);
  assert.equal(f.tokens.getActiveDevice(p.deviceId).issuedRightsEpoch, previous + 1);
  assert.equal(f.tokens.applyRootRightsEpoch(previous + 2), true);
  assert.throws(() => f.tokens.applyRootRightsEpoch(previous + 1));
  assert.equal(f.tokens.findByToken("not-a-token"), null);
  assert.equal(f.tokens.findByToken(""), null);
  assert.equal(f.tokens.findByToken(p.token, "127.0.0.1").lastUsedIp, "127.0.0.1");
  f.tokens.deleteDevice(p.deviceId);
  f.tokens.deleteDevice(p.deviceId);
  assert.equal(f.store.snapshot().pending, null);
  assert.equal(f.tokens.listDevices().length, 0);
  assert.throws(() => f.tokens.createPendingDevice({ name: "standalone", tokenClass: "apk", rights: {},
    expiresAt: new Date(Date.now() + 60_000).toISOString() }), { code: "CONFLICT" });
  assert.deepEqual(readdirSync(f.stateDir), ["authority"]);
});

test("invalid key burns matched outstanding; backoff survives service reconstruction", (t) => {
  const f = fixture(t);
  const minted = f.pairing.mint({ tokenClass: "apk", rights: {} });
  const input = { pairingToken: minted.qr.pair, deviceName: "Synthetic", ephemeralPublicKeyB64: "invalid" };
  assert.throws(() => f.pairing.exchange({ ...input, pairingToken: "wrong" }), { code: "PAIRING_INVALID" });
  const restarted = new PairingService(f.opts);
  assert.throws(() => restarted.exchange(input), { code: "RATE_LIMITED" });
  f.advance(1001);
  assert.throws(() => restarted.exchange(input), { code: "PAIRING_INVALID" });
  assert.equal(f.store.snapshot().outstanding, null);
  assert.equal(f.store.snapshot().devices.length, 0);
  assert.ok(f.store.auditRecords().some((r) => r.type === "pairing.cancelOutstanding"));
});

test("acknowledged token survives reconstruction and no raw delivery is restored", (t) => {
  const f = fixture(t);
  const p = approve(f);
  f.pairing.ack(p.receipt, p.deliveryId);
  const restarted = new PairingService(f.opts);
  assert.ok(f.tokens.findByToken(p.token));
  assert.throws(() => restarted.status(p.receipt));
});

test("failed expiry cleanup blocks authorization even when admission capacity is exhausted", (t) => {
  const f = fixture(t, { maxOperations: 3 });
  const p = approve(f);
  f.advance(120_001);
  assert.throws(() => f.pairing.sweep(), { code: "CAPACITY" });
  assert.throws(() => f.tokens.getActiveDevice(p.deviceId), { code: "NOT_READY" });
  assert.throws(() => f.pairing.status(p.receipt), { code: "NOT_READY" });
});

test("failed restart cleanup blocks the shared authority without inventing an abort", (t) => {
  const f = fixture(t, { maxOperations: 3 });
  const p = approve(f);
  assert.throws(() => new PairingService(f.opts), { code: "CAPACITY" });
  assert.throws(() => f.tokens.getActiveDevice(p.deviceId), { code: "NOT_READY" });
});

test("API injection exchanges and acknowledges through the authority; latch returns no token", async (t) => {
  const f = fixture(t);
  const app = buildApp({ tokenStore: f.tokens, pairingService: f.pairing });
  t.after(() => app.close());
  const mint = f.pairing.mint({ tokenClass: "apk", rights: {} });
  const keys = generateMlkemKeyPair();
  const response = await app.inject({ method: "POST", url: "/api/v1/pairing/exchange",
    payload: { pairingToken: mint.qr.pair, deviceName: "API synthetic",
      ephemeralPublicKeyB64: keys.publicKeySpkiB64, protocolVersion: { major: 1, minor: 2 } } });
  assert.equal(response.statusCode, 200);
  const p = response.json();
  const headers = { "x-bfe-receipt": p.receipt };
  assert.deepEqual((await app.inject({ url: "/api/v1/pairing/status", headers })).json(), { status: "pending" });
  f.pairing.approvePending(p.deviceId, f.pairing.pendingCode(p.deviceId));
  const delivery = (await app.inject({ url: "/api/v1/pairing/status", headers })).json();
  const ack = await app.inject({ method: "POST", url: "/api/v1/pairing/ack", headers,
    payload: { deliveryId: delivery.deliveryId } });
  assert.equal(ack.statusCode, 200);
  assert.equal(ack.json().status, "acked");
  assert.ok(f.tokens.findByToken(delivery.token));
  const next = approve(f);
  f.store.block();
  const blocked = await app.inject({ url: "/api/v1/pairing/status", headers: { "x-bfe-receipt": next.receipt } });
  assert.equal(blocked.statusCode, 500);
  assert.equal(blocked.body.includes(next.token), false);
});

test("compound mutations do not call legacy intent/outcome audit methods", (t) => {
  const f = fixture(t);
  const audit = { appendIntent: () => assert.fail("legacy intent"),
    appendOutcome: () => assert.fail("legacy outcome"), append: () => assert.fail("duplicate state audit") };
  const pairing = new PairingService({ ...f.opts, audit });
  const p = approve({ ...f, pairing });
  pairing.denyPending(p.deviceId);
  assert.equal(f.store.snapshot().pending, null);
});

test("new-mode expiry and five wrong secrets remain bounded and audited", (t) => {
  const f = fixture(t);
  const mint = f.pairing.mint({ tokenClass: "apk", rights: {} });
  const input = { pairingToken: "wrong", deviceName: "Synthetic", ephemeralPublicKeyB64: "invalid" };
  for (let i = 0; i < 5; i++) {
    assert.throws(() => f.pairing.exchange(input), { code: "PAIRING_INVALID" });
    f.advance(16_001);
  }
  assert.throws(() => f.pairing.exchange({ ...input, pairingToken: mint.qr.pair }), { code: "PAIRING_INVALID" });
  assert.equal(f.store.snapshot().outstanding.attempts, 5);
  f.advance(120_001);
  f.pairing.sweep();
  assert.equal(f.store.snapshot().outstanding, null);
  const p = exchange(f);
  f.advance(600_001);
  assert.throws(() => f.pairing.pendingCode(p.deviceId), { code: "NOT_FOUND" });
  assert.equal(f.store.snapshot().devices.length, 0);
  assert.ok(f.store.auditRecords().some((r) => r.type === "pairing.expire"));
});

test("browser credentials remain class-bound and read-only with the authority", (t) => {
  const f = fixture(t);
  f.store.execute({ type: "root.register", root: { id: "synthetic-root", canonicalPath: "C:\\synthetic",
    label: "Synthetic", identity: "synthetic:identity", writable: true } });
  const pairing = new PairingService({ ...f.opts, browserUrl: "https://synthetic.invalid" });
  const mint = pairing.mint({ tokenClass: "browser", rights: { "synthetic-root": { read: true, edit: false } } });
  const keys = generateMlkemKeyPair();
  const input = { pairingToken: mint.qr.pair, deviceName: "Browser", ephemeralPublicKeyB64: keys.publicKeySpkiB64 };
  assert.throws(() => pairing.exchange(input), { code: "PAIRING_INVALID" });
  const p = pairing.exchange({ ...input, expectedClass: "browser" });
  assert.throws(() => pairing.status(p.receipt), { code: "PAIRING_INVALID" });
  pairing.approvePending(p.deviceId, pairing.pendingCode(p.deviceId));
  const delivery = pairing.status(p.receipt, "browser");
  const device = f.tokens.findByToken(delivery.token);
  assert.equal(device.tokenClass, "browser");
  assert.equal(device.rights["synthetic-root"].edit, false);
  assert.ok(Date.parse(device.expiresAt) <= Date.parse(device.approvedAt) + 12 * 3600_000);
  assert.equal(f.tokens.updateDeviceRights(p.deviceId, { "synthetic-root": { read: true, edit: true } })
    .rights["synthetic-root"].edit, false);
  pairing.ack(p.receipt, delivery.deliveryId, "browser");
});

test("uncertain consume cannot fall back to independently committing a device or cleanup", (t) => {
  let armed = false;
  const f = fixture(t, { testFault: (point) => { if (armed && point === "decision.committed") throw Error("synthetic"); } });
  const mint = f.pairing.mint({ tokenClass: "apk", rights: {} });
  const keys = generateMlkemKeyPair();
  armed = true;
  assert.throws(() => f.pairing.exchange({ pairingToken: mint.qr.pair, deviceName: "Synthetic",
    ephemeralPublicKeyB64: keys.publicKeySpkiB64 }), { code: "UNCERTAIN" });
  assert.throws(() => f.tokens.listDevices(), { code: "NOT_READY" });
  assert.throws(() => f.pairing.status("unknown"), { code: "NOT_READY" });
  assert.deepEqual(readdirSync(f.stateDir), ["authority"]);
});

test("activity admission failure refuses authentication instead of silently omitting its write", (t) => {
  const f = fixture(t, { maxOperations: 4 });
  const p = approve(f);
  assert.ok(f.tokens.findByToken(p.token));
  const before = f.store.snapshot().devices[0];
  assert.throws(() => f.tokens.findByToken(p.token, "127.0.0.1"), { code: "CAPACITY" });
  assert.deepEqual(f.store.snapshot().devices[0], before);
  assert.equal(f.store.resourceUsage().operations, 4);
});

test("pairing exposes readonly authority and exact token-store identity, including legacy mode", (t) => {
  const f = fixture(t);
  assert.equal(f.pairing.securityStore, f.store);
  assert.equal(f.pairing.tokenStore, f.tokens);
  const tokens = new DeviceTokenStore({ stateDir: f.stateDir, pepper: f.opts.pepper });
  const pairing = new PairingService({ ...f.opts, tokenStore: tokens, securityStore: undefined });
  assert.equal(pairing.securityStore, undefined);
  assert.equal(pairing.tokenStore, tokens);
  assert.throws(() => { f.pairing.securityStore = undefined; }, TypeError);
  assert.throws(() => { f.pairing.tokenStore = tokens; }, TypeError);
});

test("omitted pairing authority refuses before pending cleanup or any authority writes", (t) => {
  const f = fixture(t);
  const p = approve(f);
  const before = f.store.snapshot();
  const audit = f.store.auditRecords();
  const usage = f.store.resourceUsage();
  assert.throws(() => new PairingService({ ...f.opts, securityStore: undefined }), {
    message: "Pairing and device token authority must match",
  });
  assert.deepEqual(f.store.snapshot(), before);
  assert.deepEqual(f.store.auditRecords(), audit);
  assert.deepEqual(f.store.resourceUsage(), usage);
  assert.equal(f.pairing.status(p.receipt).token, p.token);
});

test("committed reconciliation makes no expiry decision for an unrelated outstanding secret", (t) => {
  const notified = [];
  const f = fixture(t, { onAuthorizationChange: (id) => notified.push(id) });
  const p = approve(f);
  f.pairing.ack(p.receipt, p.deliveryId);
  f.pairing.mint({ tokenClass: "apk", rights: {} });
  f.advance(120_001);
  const before = f.store.resourceUsage().operations;
  f.tokens.revokeDevice(p.deviceId);
  f.pairing.reconcileCommittedState();
  assert.equal(f.store.resourceUsage().operations, before + 1);
  assert.equal(f.store.auditRecords().filter((r) => r.outcome === "intent").at(-1).type, "device.revoke");
  assert.ok(f.store.snapshot().outstanding);
  assert.deepEqual(notified, [p.deviceId]);
});

test("committed reconciliation preserves another device's matching raw delivery and notifies no duplicate", (t) => {
  const notified = [];
  const f = fixture(t, { onAuthorizationChange: (id) => notified.push(id) });
  const first = approve(f);
  f.pairing.ack(first.receipt, first.deliveryId);
  const second = approve(f);
  const before = f.store.resourceUsage().operations;
  f.tokens.revokeDevice(first.deviceId);
  f.pairing.reconcileCommittedState();
  assert.equal(f.store.resourceUsage().operations, before + 1);
  assert.deepEqual(f.pairing.status(second.receipt), {
    status: "approved", deliveryId: second.deliveryId, token: second.token,
  });
  assert.deepEqual(notified, [first.deviceId]);
});

test("committed reconciliation discards removed pending memory without sweep, writes or notifications", (t) => {
  const notified = [];
  const f = fixture(t, { onAuthorizationChange: (id) => notified.push(id) });
  const p = approve(f);
  f.tokens.revokeDevice(p.deviceId);
  const before = f.store.resourceUsage().operations;
  f.pairing.reconcileCommittedState();
  assert.equal(f.store.resourceUsage().operations, before);
  assert.deepEqual(notified, [p.deviceId]);
  // Isolate reconciliation's memory result from status/pendingCode's normal sweep.
  f.pairing.sweep = () => {};
  assert.throws(() => f.pairing.status(p.receipt), { code: "PAIRING_INVALID" });
  assert.throws(() => f.pairing.pendingCode(p.deviceId), { code: "NOT_FOUND" });
  f.store.block();
  assert.throws(() => f.pairing.reconcileCommittedState(), { code: "NOT_READY" });
});
