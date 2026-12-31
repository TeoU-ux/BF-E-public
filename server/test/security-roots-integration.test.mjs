import assert from "node:assert/strict";
import { test } from "node:test";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { randomBytes } from "node:crypto";
import { SecurityStore } from "../dist/security-store.js";
import { RootsStore } from "../dist/roots-store.js";
import { PathGuard, PathGuardError } from "../dist/pathguard.js";
import { buildAdminApp } from "../dist/admin-app.js";
import { DeviceTokenStore, DeviceTokenError } from "../dist/device-tokens.js";
import { PairingService, PairingError } from "../dist/pairing.js";
import { generateMlkemKeyPair } from "../dist/pairing-crypto.js";

function fixture(t, now) {
  const base = join(tmpdir(), "opencode");
  mkdirSync(base, { recursive: true });
  const dir = mkdtempSync(join(base, "bfe-security-roots-"));
  const stateDir = join(dir, "state");
  const rootDir = join(dir, "data");
  mkdirSync(stateDir, { mode: 0o700 });
  mkdirSync(rootDir);
  const pepper = randomBytes(32);
  let security = SecurityStore.createFresh({ stateDir, pepper, now });
  t.after(() => { security.close(); rmSync(dir, { recursive: true, force: true }); });
  const roots = new RootsStore({ stateDir, securityStore: security, guard: new PathGuard() });
  const preview = () => roots.preview({ path: rootDir, label: "Data", writable: true }).previewToken;
  const reopen = () => {
    security.close();
    security = SecurityStore.openExisting({ stateDir, pepper, now });
    return security;
  };
  return { stateDir, rootDir, pepper, security, roots, preview, reopen };
}

function tokens(f, onAuthorizationChange) {
  return new DeviceTokenStore({
    stateDir: f.stateDir, pepper: f.pepper, securityStore: f.security, onAuthorizationChange,
  });
}

function pairing(f, tokenStore, now) {
  return new PairingService({
    stateDir: f.stateDir, pepper: f.pepper, tokenStore, securityStore: tokenStore.securityStore, now,
    serverInfo: {
      serverId: "11111111-1111-4111-8111-111111111111",
      url: "https://127.0.0.1:4700", fp: "sha256-" + "a".repeat(64),
    },
    browserUrl: "https://bfe.example.test",
  });
}

function pendingDevice(service, approved = false, acknowledged = false) {
  const { qr } = service.mint({ tokenClass: "browser", rights: {} });
  const phone = generateMlkemKeyPair();
  const pending = service.exchange({
    pairingToken: qr.pair, deviceName: "Synthetic",
    ephemeralPublicKeyB64: phone.publicKeySpkiB64, expectedClass: "browser",
  });
  if (approved) service.approvePending(pending.deviceId, service.pendingCode(pending.deviceId));
  if (acknowledged) {
    const delivery = service.status(pending.receipt, "browser");
    service.ack(pending.receipt, delivery.deliveryId, "browser");
  }
  return pending;
}

async function admin(t, options) {
  const events = [];
  const audit = {
    append: (event) => events.push(event),
    appendIntent: () => { throw new Error("external mutation intent is forbidden"); },
    appendOutcome: () => { throw new Error("external mutation outcome is forbidden"); },
  };
  const app = buildAdminApp({
    port: 4701, adminAuth: { verifyPassword: async () => ({ ok: true }) },
    audit, ...options,
  });
  t.after(() => app.close());
  const login = await app.inject({
    method: "POST", url: "/admin/login", headers: { host: "127.0.0.1:4701" },
    payload: { password: "synthetic-only" },
  });
  const step = await app.inject({
    method: "POST", url: "/admin/step-up",
    headers: {
      host: "127.0.0.1:4701", cookie: login.headers["set-cookie"].split(";")[0],
      "x-bfe-csrf": login.json().csrfToken,
    }, payload: { password: "synthetic-only" },
  });
  assert.equal(step.statusCode, 200);
  const headers = {
    host: "127.0.0.1:4701", cookie: step.headers["set-cookie"].split(";")[0],
    "x-bfe-csrf": step.json().csrfToken,
  };
  return { app, headers, events, audit };
}

test("authority registration publishes root plus one epoch without reading or writing config roots", (t) => {
  const f = fixture(t);
  const configPath = join(f.stateDir, "config.json");
  writeFileSync(configPath, "{unreadable legacy roots", { mode: 0o600 });
  assert.equal(f.roots.load(), 0);
  const token = f.preview();
  let prepared = false;
  const root = f.roots.register(token, (candidate) => {
    assert.equal(f.security.snapshot().roots.length, 0);
    assert.equal(f.roots.getById(candidate.id), undefined);
    prepared = true;
  });
  assert.equal(prepared, true);
  const state = f.security.snapshot();
  assert.deepEqual(state.roots, [root]);
  assert.equal(state.metadata.rightsEpoch, 2);
  assert.equal(state.metadata.revision, 1);
  assert.equal(f.security.resourceUsage().operations, 1);
  assert.deepEqual(f.roots.list(), [root]);
  assert.equal(readFileSync(configPath, "utf8"), "{unreadable legacy roots");
  assert.throws(() => f.roots.register(token), { code: "VALIDATION" });
});

test("authority loading revalidates identities and leaves changed roots closed", (t) => {
  const f = fixture(t);
  const root = f.roots.register(f.preview());
  const guard = new PathGuard();
  const loaded = new RootsStore({ stateDir: f.stateDir, securityStore: f.security, guard });
  assert.equal(loaded.load(), 0);
  assert.deepEqual(loaded.list(), [root]);
  const candidate = new PathGuard().previewRoot({ path: f.rootDir, label: "Data" });
  f.security.execute({ type: "root.register", root: {
    ...candidate, id: "inactive-root", canonicalPath: join(f.rootDir, "missing"), writable: false,
  } });
  const closed = new RootsStore({ stateDir: f.stateDir, securityStore: f.security });
  assert.equal(closed.load(), 1);
  assert.deepEqual(closed.list(), [root]);
});

test("a prepared callback failure or existing authority path publishes no phantom root", (t) => {
  const f = fixture(t);
  assert.throws(() => f.roots.register(f.preview(), () => { throw new Error("prepare failed"); }));
  assert.equal(f.security.snapshot().metadata.revision, 0);
  assert.deepEqual(f.roots.list(), []);
  const root = f.roots.register(f.preview());
  const other = new RootsStore({ stateDir: f.stateDir, securityStore: f.security });
  const token = other.preview({ path: f.rootDir, label: "Again" }).previewToken;
  assert.throws(() => other.register(token), { code: "PRECONDITION" });
  assert.deepEqual(other.list(), []);
  assert.deepEqual(f.security.snapshot().roots, [root]);
  assert.equal(f.security.snapshot().metadata.rightsEpoch, 2);
});

test("admin authority root registration has no external mutation audit or second epoch bump", async (t) => {
  const f = fixture(t);
  const notifications = [];
  const tokenStore = tokens(f, () => notifications.push(f.security.snapshot().metadata.rightsEpoch));
  const { app, headers, events } = await admin(t, { rootsStore: f.roots, tokenStore });
  const response = await app.inject({
    method: "POST", url: "/admin/roots", headers, payload: { previewToken: f.preview() },
  });
  assert.equal(response.statusCode, 200);
  assert.deepEqual(notifications, [2]);
  assert.equal(f.security.resourceUsage().operations, 1);
  assert.equal(f.security.snapshot().metadata.rightsEpoch, 2);
  assert.equal(events.some((e) => /roots.register|outcome/.test(e.type)), false);
  const listed = await app.inject({ method: "GET", url: "/admin/roots", headers });
  assert.equal(listed.statusCode, 200);
  assert.equal(events.at(-1).type, "roots.list");
});

test("admin registration uses the injected token authority without advancing its committed root epoch twice", async (t) => {
  const f = fixture(t);
  const notifications = [];
  const tokenStore = new DeviceTokenStore({
    stateDir: f.stateDir, pepper: f.pepper, securityStore: f.security,
    onAuthorizationChange: (id) => notifications.push(id),
  });
  assert.equal(tokenStore.securityStore, f.security);
  const { app, headers } = await admin(t, { rootsStore: f.roots, tokenStore });
  const response = await app.inject({
    method: "POST", url: "/admin/roots", headers, payload: { previewToken: f.preview() },
  });
  assert.equal(response.statusCode, 200);
  assert.deepEqual(notifications, [null]);
  assert.equal(tokenStore.rightsEpoch(), 2);
  assert.equal(f.security.resourceUsage().operations, 1);
});

test("authority validation rejection is audited before returning and audit failure withholds the rejection", async (t) => {
  const f = fixture(t);
  const { app, headers, events, audit } = await admin(t, { rootsStore: f.roots });
  const request = {
    method: "POST", url: "/admin/roots", headers, payload: { previewToken: "already-used" },
  };
  assert.equal((await app.inject(request)).statusCode, 400);
  assert.equal(events.at(-1).type, "admin.rejected");
  assert.equal(events.at(-1).reason, "VALIDATION");
  assert.equal(f.security.snapshot().metadata.revision, 0);
  t.mock.method(audit, "append", () => { throw new Error("audit unavailable"); });
  assert.equal((await app.inject(request)).statusCode, 500);
});

test("admin root preview is audited before its token is returned", async (t) => {
  const f = fixture(t);
  const { app, headers, events, audit } = await admin(t, { rootsStore: f.roots });
  const request = {
    method: "POST", url: "/admin/roots/preview", headers,
    payload: { path: f.rootDir, label: "Data" },
  };
  assert.equal((await app.inject(request)).statusCode, 200);
  assert.equal(events.at(-1).type, "roots.preview");
  assert.equal(f.security.resourceUsage().operations, 0);
  t.mock.method(audit, "append", () => { throw new Error("audit unavailable"); });
  assert.equal((await app.inject(request)).statusCode, 500);
});

test("postcommit root invalidation failure blocks authority, closes bridges and preserves committed evidence", async (t) => {
  const f = fixture(t);
  let closed = 0;
  const tokenStore = tokens(f, () => { throw new Error("notification failed"); });
  const { app, headers } = await admin(t, {
    rootsStore: f.roots,
    tokenStore,
    hub: { closeAllForRightsChange: () => { closed++; } },
  });
  const response = await app.inject({
    method: "POST", url: "/admin/roots", headers, payload: { previewToken: f.preview() },
  });
  assert.equal(response.statusCode, 500);
  assert.deepEqual(response.json(), { error: { code: "INTERNAL", message: "Internal error" } });
  assert.equal(closed, 1);
  assert.throws(() => f.security.snapshot(), { code: "NOT_READY" });
  assert.throws(() => f.roots.list(), { code: "NOT_READY" });
  const reopened = f.reopen();
  assert.equal(reopened.snapshot().roots.length, 1);
  assert.equal(reopened.snapshot().metadata.rightsEpoch, 2);
  const records = reopened.auditRecords();
  assert.equal(records.length, 2);
  assert.equal(records.at(-1).outcome, "committed");
});

for (const failure of ["false-notification", "bridge-close"]) {
  test(`committed registration fails closed for ${failure}`, async (t) => {
    const f = fixture(t);
    let attempts = 0;
    const tokenStore = tokens(f, () => {
      if (failure === "false-notification") throw new Error("notification failed");
    });
    const { app, headers } = await admin(t, {
      rootsStore: f.roots,
      tokenStore,
      hub: { closeAllForRightsChange: () => {
        attempts++;
        if (failure === "bridge-close") throw new Error("bridge unavailable");
      } },
    });
    const response = await app.inject({
      method: "POST", url: "/admin/roots", headers, payload: { previewToken: f.preview() },
    });
    assert.equal(response.statusCode, 500);
    assert.ok(attempts >= 1);
    assert.throws(() => f.security.snapshot(), { code: "NOT_READY" });
    assert.equal(f.reopen().snapshot().roots.length, 1);
  });
}

for (const approved of [false, true]) {
  test(`admin authority revoke uses one compound operation rather than pending deny (approved=${approved})`, async (t) => {
    const f = fixture(t);
    const tokenStore = tokens(f);
    const service = pairing(f, tokenStore);
    const { deviceId, receipt } = pendingDevice(service, approved);
    const initialOperations = f.security.resourceUsage().operations;
    let closed = 0;
    const { app, headers, events } = await admin(t, {
      tokenStore, pairingService: service,
      hub: { closeDevice: (id, code) => { assert.equal(id, deviceId); assert.equal(code, 4401); closed++; } },
    });
    const response = await app.inject({ method: "DELETE", url: `/admin/devices/${deviceId}`, headers });
    assert.equal(response.statusCode, 200);
    assert.equal(closed, 1);
    assert.equal(f.security.snapshot().pending, null);
    assert.equal(f.security.resourceUsage().operations, initialOperations + 1);
    assert.throws(() => service.status(receipt, "browser"), { code: "PAIRING_INVALID" });
    assert.equal(f.security.resourceUsage().operations, initialOperations + 1);
    assert.equal(events.some((e) => /device.revoke|outcome/.test(e.type)), false);
  });
}

for (const unrelated of ["outstanding", "pending"]) {
  test(`revoking an approved device does not expire unrelated ${unrelated} pairing state`, async (t) => {
    let now = Date.now();
    const f = fixture(t, () => now);
    const tokenStore = tokens(f);
    const service = pairing(f, tokenStore, () => now);
    const { deviceId } = pendingDevice(service, true, true);
    if (unrelated === "outstanding") service.mint({ tokenClass: "browser", rights: {} });
    else pendingDevice(service);
    now += 11 * 60_000;
    const before = f.security.snapshot();
    const operations = f.security.resourceUsage().operations;
    const { app, headers } = await admin(t, { tokenStore, pairingService: service });
    const response = await app.inject({ method: "DELETE", url: `/admin/devices/${deviceId}`, headers });
    assert.equal(response.statusCode, 200);
    const after = f.security.snapshot();
    assert.equal(f.security.resourceUsage().operations, operations + 1);
    assert.deepEqual(after.outstanding, before.outstanding);
    assert.deepEqual(after.pending, before.pending);
    assert.ok(after.devices.find((entry) => entry.deviceId === deviceId).revokedAt);
  });
}

const authorityMismatch = "BF&E admin service authorities must match.";
for (const mismatch of [
  "new-roots/legacy-tokens", "legacy-roots/new-tokens", "different-root-authority",
  "pairing-token-instance", "pairing-token-authority", "new-roots/legacy-pairing",
  "legacy-roots/new-pairing", "unknown-tokens", "unknown-pairing", "unknown-roots",
  "legacy-pairing-token-instance",
]) {
  test(`constructor refuses ${mismatch} before routes or persistence`, (t) => {
    const f = fixture(t);
    const other = fixture(t);
    const tokenStore = tokens(f);
    const legacyTokens = new DeviceTokenStore({ stateDir: f.stateDir, pepper: f.pepper });
    const legacyRoots = new RootsStore({ stateDir: f.stateDir });
    let options;
    switch (mismatch) {
      case "new-roots/legacy-tokens": options = { rootsStore: f.roots, tokenStore: legacyTokens }; break;
      case "legacy-roots/new-tokens": options = { rootsStore: legacyRoots, tokenStore }; break;
      case "different-root-authority": options = { rootsStore: other.roots, tokenStore }; break;
      case "pairing-token-instance": options = { tokenStore, pairingService: pairing(f, tokens(f)) }; break;
      case "pairing-token-authority": options = { tokenStore, pairingService: pairing(other, tokens(other)) }; break;
      case "new-roots/legacy-pairing": options = { rootsStore: f.roots, pairingService: pairing(f, legacyTokens) }; break;
      case "legacy-roots/new-pairing": options = { rootsStore: legacyRoots, pairingService: pairing(f, tokenStore) }; break;
      case "unknown-tokens": options = { rootsStore: f.roots, tokenStore: { securityStore: f.security } }; break;
      case "unknown-pairing": options = { tokenStore, pairingService: { securityStore: f.security, tokenStore } }; break;
      case "unknown-roots": options = { tokenStore, rootsStore: { securityStore: f.security } }; break;
      case "legacy-pairing-token-instance":
        options = { tokenStore: legacyTokens, pairingService: pairing(f, new DeviceTokenStore({ stateDir: f.stateDir, pepper: f.pepper })) };
        break;
    }
    const before = f.security.snapshot();
    assert.throws(() => {
      const app = buildAdminApp({ port: 4701, adminAuth: {}, audit: {}, ...options });
      t.after(() => app.close());
    }, { message: authorityMismatch });
    assert.deepEqual(f.security.snapshot(), before);
    assert.equal(f.security.resourceUsage().operations, 0);
    assert.equal(other.security.resourceUsage().operations, 0);
  });
}

test("constructor accepts matching real legacy and matching real authority services", async (t) => {
  for (const authority of [false, true]) {
    const f = fixture(t);
    const tokenStore = authority ? tokens(f) : new DeviceTokenStore({ stateDir: f.stateDir, pepper: f.pepper });
    const rootsStore = authority ? f.roots : new RootsStore({ stateDir: f.stateDir });
    const service = pairing(f, tokenStore);
    const { app, headers } = await admin(t, { tokenStore, rootsStore, pairingService: service });
    assert.equal((await app.inject({ method: "GET", url: "/admin/roots", headers })).statusCode, 200);
  }
});

for (const ErrorType of [PathGuardError, PairingError, DeviceTokenError]) {
  for (const operation of ["root", "revoke"]) {
    test(`committed ${operation} callback ${ErrorType.name} is INTERNAL, never an audited denial`, async (t) => {
      const f = fixture(t);
      const tokenStore = tokens(f);
      const service = pairing(f, tokenStore);
      const device = operation === "revoke" ? pendingDevice(service, true) : null;
      const before = f.security.resourceUsage().operations;
      let closes = 0;
      const failClose = () => { closes++; throw new ErrorType("private callback failure", "FORBIDDEN", 403); };
      const { app, headers, events } = await admin(t, {
        rootsStore: f.roots, tokenStore, pairingService: service,
        hub: { closeDevice: failClose, closeAllForRightsChange: failClose },
      });
      const request = operation === "root"
        ? { method: "POST", url: "/admin/roots", payload: { previewToken: f.preview() } }
        : { method: "DELETE", url: `/admin/devices/${device.deviceId}` };
      const response = await app.inject({ ...request, headers });
      assert.equal(response.statusCode, 500);
      assert.deepEqual(response.json(), { error: { code: "INTERNAL", message: "Internal error" } });
      assert.ok(closes >= 1);
      assert.throws(() => f.security.snapshot(), { code: "NOT_READY" });
      assert.equal(events.some((event) => event.type === "admin.rejected"), false);
      const reopened = f.reopen();
      assert.equal(reopened.resourceUsage().operations, before + 1);
      assert.equal(reopened.auditRecords().at(-1).outcome, "committed");
      if (operation === "root") assert.equal(reopened.snapshot().roots.length, 1);
      else {
        assert.ok(reopened.snapshot().devices.find((entry) => entry.deviceId === device.deviceId).revokedAt);
        assert.equal(reopened.snapshot().pending, null);
      }
    });
  }
}
