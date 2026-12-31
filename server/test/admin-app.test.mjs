import assert from "node:assert/strict";
import { test, describe, beforeEach, afterEach } from "node:test";
import { mkdirSync, mkdtempSync, rmdirSync, rmSync, existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { randomBytes } from "node:crypto";
import { AdminAuth } from "../dist/admin-auth.js";
import { AuditLog } from "../dist/audit-log.js";
import { buildAdminApp } from "../dist/admin-app.js";
import { DeviceTokenStore } from "../dist/device-tokens.js";
import { BridgeHub, CLOSE_RIGHTS_CHANGED } from "../dist/bridge-hub.js";
import { PairingError } from "../dist/pairing.js";
import { RootsStore } from "../dist/roots-store.js";

const PASSWORD = "correct horse battery staple";

describe("admin app (loopback)", () => {
  let tempDir;
  let app;
  let auth;
  let audit;
  let now;
  let rootsStore;
  let tokenStore;
  let authorizationEvents;

  beforeEach(async () => {
    tempDir = mkdtempSync(join(tmpdir(), "bfe-adminapp-"));
    now = Date.parse("2026-12-18T12:00:00Z");
    auth = new AdminAuth({ stateDir: tempDir, now: () => now });
    await auth.enroll(PASSWORD);
    audit = new AuditLog({ stateDir: tempDir, pepper: randomBytes(32) });
    rootsStore = new RootsStore({ stateDir: tempDir });
    authorizationEvents = [];
    tokenStore = new DeviceTokenStore({
      stateDir: tempDir, pepper: randomBytes(32),
      onAuthorizationChange: (id) => authorizationEvents.push(id),
    });
    app = buildAdminApp({ adminAuth: auth, audit, rootsStore, tokenStore, port: 4701, now: () => now });
  });

  afterEach(async () => {
    await app.close();
    if (tempDir && existsSync(tempDir)) rmSync(tempDir, { recursive: true, force: true });
  });

  const login = (password = PASSWORD, headers = {}) =>
    app.inject({
      method: "POST",
      url: "/admin/login",
      headers: { host: "127.0.0.1:4701", ...headers },
      payload: { password },
    });

  test("rejects foreign Host headers before routing", async () => {
    const res = await app.inject({
      method: "POST",
      url: "/admin/login",
      headers: { host: "evil.example:4701" },
      payload: { password: PASSWORD },
    });
    assert.equal(res.statusCode, 403);
  });

  test("malformed JSON body is a 400, not a 500", async () => {
    const res = await app.inject({
      method: "POST",
      url: "/admin/login",
      headers: { host: "127.0.0.1:4701", "content-type": "application/json" },
      payload: "{not-json",
    });
    assert.equal(res.statusCode, 400);
  });

  test("login issues HttpOnly SameSite cookie + CSRF token; wrong password is 401", async () => {
    const bad = await login("wrong password value");
    assert.equal(bad.statusCode, 401);

    const res = await login();
    assert.equal(res.statusCode, 200);
    const body = res.json();
    assert.equal(body.ok, true);
    assert.ok(typeof body.csrfToken === "string" && body.csrfToken.length >= 32);
    const cookie = res.headers["set-cookie"];
    assert.match(cookie, /bfe_admin=/);
    assert.match(cookie, /HttpOnly/);
    assert.match(cookie, /SameSite=Strict/);
    assert.match(cookie, /Path=\/admin/);
  });

  test("step-up requires session + CSRF + password, rotates the session id", async () => {
    const loginRes = await login();
    const cookie = loginRes.headers["set-cookie"].split(";")[0];
    const { csrfToken } = loginRes.json();

    const noCsrf = await app.inject({
      method: "POST",
      url: "/admin/step-up",
      headers: { host: "127.0.0.1:4701", cookie },
      payload: { password: PASSWORD },
    });
    assert.equal(noCsrf.statusCode, 403);

    const stepped = await app.inject({
      method: "POST",
      url: "/admin/step-up",
      headers: { host: "127.0.0.1:4701", cookie, "x-bfe-csrf": csrfToken },
      payload: { password: PASSWORD },
    });
    assert.equal(stepped.statusCode, 200);
    const rotatedCookie = stepped.headers["set-cookie"].split(";")[0];
    assert.notEqual(rotatedCookie, cookie);

    const session = await app.inject({
      method: "GET",
      url: "/admin/session",
      headers: { host: "127.0.0.1:4701", cookie: rotatedCookie },
    });
    assert.equal(session.statusCode, 200);
    assert.equal(session.json().stepUp, true);
  });

  test("GET /admin/roots requires a live session, without step-up, and audits the read", async () => {
    const root = rootsStore.register(rootsStore.preview({ path: tempDir, label: "Data" }).previewToken);
    const list = (cookie) => app.inject({
      method: "GET", url: "/admin/roots", headers: { host: "127.0.0.1:4701", cookie },
    });
    assert.equal((await list("bfe_admin=invalid")).statusCode, 401);
    const cookie = (await login()).headers["set-cookie"].split(";")[0];
    const res = await list(cookie);
    assert.equal(res.statusCode, 200);
    assert.deepEqual(res.json(), {
      roots: [{ id: root.id, canonicalPath: root.canonicalPath, label: "Data", writable: false }],
    });
    assert.match(readFileSync(join(tempDir, "audit.jsonl"), "utf8"), /roots\.list/);
    now += 15 * 60_000;
    assert.equal((await list(cookie)).statusCode, 401);
  });

  test("a root listing fails closed when the audit append fails", async (t) => {
    const cookie = (await login()).headers["set-cookie"].split(";")[0];
    t.mock.method(audit, "append", () => { throw new Error("audit unavailable"); });
    const res = await app.inject({
      method: "GET", url: "/admin/roots", headers: { host: "127.0.0.1:4701", cookie },
    });
    assert.equal(res.statusCode, 500);
    assert.deepEqual(res.json(), { error: { code: "INTERNAL", message: "Internal error" } });
  });

  test("root registration requires a durable audit intent before changing the registry", async (t) => {
    const loginRes = await login();
    const host = "127.0.0.1:4701";
    const step = await app.inject({
      method: "POST", url: "/admin/step-up",
      headers: { host, cookie: loginRes.headers["set-cookie"].split(";")[0], "x-bfe-csrf": loginRes.json().csrfToken },
      payload: { password: PASSWORD },
    });
    assert.equal(step.statusCode, 200);
    const { previewToken } = rootsStore.preview({ path: tempDir, label: "Data" });
    const request = {
      method: "POST", url: "/admin/roots",
      headers: { host, cookie: step.headers["set-cookie"].split(";")[0], "x-bfe-csrf": step.json().csrfToken },
      payload: { previewToken },
    };
    const appendIntent = t.mock.method(audit, "appendIntent", () => { throw new Error("audit unavailable"); });
    assert.equal((await app.inject(request)).statusCode, 500);
    assert.deepEqual(rootsStore.list(), []);
    appendIntent.mock.restore();

    const append = audit.append.bind(audit);
    const failedPrepare = t.mock.method(audit, "append", (event) => {
      if (event.type === "roots.register.ready") throw new Error("audit unavailable");
      return append(event);
    });
    assert.equal((await app.inject(request)).statusCode, 500);
    assert.deepEqual(rootsStore.list(), []);
    assert.equal(tokenStore.rightsEpoch(), 1);
    assert.deepEqual(authorizationEvents, []);
    failedPrepare.mock.restore();
    request.payload = { previewToken: rootsStore.preview({ path: tempDir, label: "Data" }).previewToken };

    const configPath = join(tempDir, "config.json");
    const blockedRename = t.mock.method(audit, "append", (event) => {
      const record = append(event);
      if (event.type === "roots.register.ready") mkdirSync(configPath);
      return record;
    });
    assert.equal((await app.inject(request)).statusCode, 500);
    assert.deepEqual(rootsStore.list(), []);
    assert.equal(tokenStore.rightsEpoch(), 1);
    assert.deepEqual(authorizationEvents, []);
    blockedRename.mock.restore();
    rmdirSync(configPath);
    request.payload = { previewToken: rootsStore.preview({ path: tempDir, label: "Data" }).previewToken };

    const registered = await app.inject(request);
    assert.equal(registered.statusCode, 200);
    const config = JSON.parse(readFileSync(join(tempDir, "config.json"), "utf8"));
    assert.equal(config.rootRightsEpoch, 2);
    assert.equal(tokenStore.rightsEpoch(), 2);
    assert.deepEqual(authorizationEvents, [null]);
    assert.equal(new DeviceTokenStore({
      stateDir: tempDir, pepper: randomBytes(32), rootRightsEpoch: config.rootRightsEpoch,
    }).rightsEpoch(), 2);
    const [root] = rootsStore.list();
    assert.ok(root.identity);
    assert.deepEqual(registered.json(), {
      root: { id: root.id, canonicalPath: root.canonicalPath, label: "Data", writable: false },
    });
    const records = readFileSync(audit.path, "utf8").trim().split(/\r?\n/).map((line) => JSON.parse(line));
    const intent = records.findLast((record) => record.type === "roots.register");
    const outcome = records.find((record) => record.type === "outcome" && record.intentId === intent.intentId);
    assert.equal(intent.outcome, "intent");
    assert.equal(outcome.outcome, "ok");
    assert.equal(outcome.rootId, registered.json().root.id);
  });

  test("re-login invalidates the old session; logout requires CSRF", async () => {
    const old = (await login()).headers["set-cookie"].split(";")[0];
    const fresh = await login(PASSWORD, { cookie: old });
    const headers = { host: "127.0.0.1:4701", cookie: fresh.headers["set-cookie"].split(";")[0] };
    const session = await app.inject({ url: "/admin/session", headers: { ...headers, cookie: old } });
    assert.equal(session.statusCode, 401);
    const logout = { method: "POST", url: "/admin/logout", headers };
    assert.equal((await app.inject(logout)).statusCode, 403);
    headers["x-bfe-csrf"] = fresh.json().csrfToken;
    assert.equal((await app.inject(logout)).statusCode, 200);
    assert.equal((await app.inject({ url: "/admin/session", headers })).statusCode, 401);
  });

  test("10 attempts per rolling minute shared across hosts and step-up; success counts", async () => {
    const first = await login();
    const stepped = await app.inject({
      method: "POST", url: "/admin/step-up",
      headers: {
        host: "127.0.0.1:4701", cookie: first.headers["set-cookie"].split(";")[0],
        "x-bfe-csrf": first.json().csrfToken,
      },
      payload: { password: PASSWORD },
    });
    assert.equal(stepped.statusCode, 200);
    now += 30_000;
    for (let i = 0; i < 8; i++) assert.equal((await login()).statusCode, 200);
    const limited = await login(PASSWORD, { host: "localhost:4701" });
    assert.equal(limited.statusCode, 429);
    assert.equal(limited.json().error.code, "RATE_LIMITED");
    assert.equal(limited.headers["retry-after"], "30");
    now += 30_000;
    assert.equal((await login()).statusCode, 200);
  });

  test("concurrent failures count toward the same persisted lockout", async () => {
    const results = await Promise.all(Array.from({ length: 5 }, () => login("wrong password value")));
    assert.deepEqual(results.map((res) => res.statusCode).sort(), [401, 401, 401, 401, 429]);
    assert.equal(new AdminAuth({ stateDir: tempDir, now: () => now }).isLocked(), true);
    const locked = await login();
    assert.equal(locked.statusCode, 429);
    assert.equal(locked.headers["retry-after"], "900");
  });

  test("lockout is shared: five bad logins lock out even the correct password", async () => {
    for (let i = 0; i < 5; i++) {
      const res = await login("wrong password value");
      assert.ok(res.statusCode === 401 || res.statusCode === 429);
    }
    const locked = await login();
    assert.equal(locked.statusCode, 429);
  });

  test("audit log records login outcomes without passwords", async () => {
    await login("wrong password value");
    await login();
    const audit = new AuditLog({ stateDir: tempDir, pepper: Buffer.alloc(32) });
    // Chain was written with a different pepper in this test (per-test random),
    // so only assert the file exists and contains no password text.
    const text = readFileSync(join(tempDir, "audit.jsonl"), "utf8");
    assert.ok(text.includes("auth.login"));
    assert.ok(!text.includes(PASSWORD));
    assert.ok(!text.includes("wrong password"));
  });

  test("revocation requires a durable audit intent and closes the socket before reporting success", async (t) => {
    await app.close();
    const calls = [];
    let auditUnavailable = true;
    const appendIntent = audit.appendIntent.bind(audit);
    t.mock.method(audit, "appendIntent", (...args) => {
      if (auditUnavailable) throw new Error("audit unavailable");
      calls.push("intent");
      return appendIntent(...args);
    });
    app = buildAdminApp({
      adminAuth: auth, audit, port: 4701, now: () => now,
      pairingService: { denyPending() { throw new PairingError("not found", "NOT_FOUND", 404); } },
      tokenStore: { revokeDevice() { calls.push("revoke"); } },
      hub: { closeDevice() { calls.push("close"); } },
    });
    const loginRes = await login();
    const step = await app.inject({
      method: "POST", url: "/admin/step-up",
      headers: {
        host: "127.0.0.1:4701", cookie: loginRes.headers["set-cookie"].split(";")[0],
        "x-bfe-csrf": loginRes.json().csrfToken,
      },
      payload: { password: PASSWORD },
    });
    const revoke = {
      method: "DELETE", url: "/admin/devices/test-device",
      headers: {
        host: "127.0.0.1:4701", cookie: step.headers["set-cookie"].split(";")[0],
        "x-bfe-csrf": step.json().csrfToken,
      },
    };
    const failed = await app.inject(revoke);
    assert.equal(failed.statusCode, 500);
    assert.deepEqual(calls, []);
    auditUnavailable = false;
    assert.equal((await app.inject(revoke)).statusCode, 200);
    assert.deepEqual(calls, ["intent", "revoke", "close"]);
    const records = readFileSync(audit.path, "utf8").trim().split(/\r?\n/).map((line) => JSON.parse(line));
    const intent = records.find((record) => record.type === "device.revoke");
    assert.equal(intent.outcome, "intent");
    assert.ok(records.some((record) => record.intentId === intent.intentId && record.outcome === "ok"));
  });

  test("root registration survives a throwing authorization-change callback: committed, bridge closed, truthful audit", async () => {
    await app.close();
    const pepper = randomBytes(32);
    const throwingStore = new DeviceTokenStore({
      stateDir: tempDir, pepper,
      onAuthorizationChange() { throw new Error("bridge unavailable"); },
    });
    const hub = new BridgeHub({
      bootId: "boot-test",
      consumeTicket: () => ({
        deviceId: "dev-1", tokenClass: "apk", rightsEpoch: 1, securityEpoch: 1, rootIds: [],
      }),
      validateIdentity: (identity) => throwingStore.rightsEpoch() === identity.rightsEpoch,
    });
    class FakeConnection {
      constructor() { this.sent = []; this.closed = null; this.messageHandlers = []; this.closeHandlers = []; }
      sendText(text) { this.sent.push(JSON.parse(text)); }
      close(code = 1000, reason = "") {
        this.closed = { code, reason };
        for (const h of this.closeHandlers) h();
      }
      onMessage(handler) { this.messageHandlers.push(handler); }
      onClose(handler) { this.closeHandlers.push(handler); }
      async emit(frame) { for (const h of this.messageHandlers) await h(JSON.stringify(frame)); }
    }
    const conn = new FakeConnection();
    assert.equal(hub.attach(conn, "ticket"), true);
    await conn.emit({ type: "hello", protocolVersion: { major: 1, minor: 2 }, appVersion: "0.1.0" });
    assert.equal(conn.sent[0].type, "welcome");
    assert.equal(hub.connectionCount(), 1);

    app = buildAdminApp({
      adminAuth: auth, audit, rootsStore, tokenStore: throwingStore, hub, port: 4701, now: () => now,
    });
    const loginRes = await login();
    const step = await app.inject({
      method: "POST", url: "/admin/step-up",
      headers: {
        host: "127.0.0.1:4701", cookie: loginRes.headers["set-cookie"].split(";")[0],
        "x-bfe-csrf": loginRes.json().csrfToken,
      },
      payload: { password: PASSWORD },
    });
    assert.equal(step.statusCode, 200);
    const { previewToken } = rootsStore.preview({ path: tempDir, label: "Data" });
    const registered = await app.inject({
      method: "POST", url: "/admin/roots",
      headers: {
        host: "127.0.0.1:4701", cookie: step.headers["set-cookie"].split(";")[0],
        "x-bfe-csrf": step.json().csrfToken,
      },
      payload: { previewToken },
    });

    // Committed registration is reported as committed — never as a
    // rolled-back failure — and the stale live socket was closed.
    assert.equal(registered.statusCode, 200);
    const [root] = rootsStore.list();
    assert.deepEqual(registered.json(), {
      root: { id: root.id, canonicalPath: root.canonicalPath, label: "Data", writable: false },
    });
    assert.equal(throwingStore.rightsEpoch(), 2);
    assert.equal(hub.connectionCount(), 0);
    assert.equal(conn.closed.code, CLOSE_RIGHTS_CHANGED);
    hub.close();

    // Truthful audit outcome for the committed registration.
    const records = readFileSync(audit.path, "utf8").trim().split(/\r?\n/).map((line) => JSON.parse(line));
    const intent = records.findLast((record) => record.type === "roots.register");
    const outcome = records.find((record) => record.type === "outcome" && record.intentId === intent.intentId);
    assert.equal(outcome.outcome, "ok");
    assert.equal(outcome.rootId, root.id);
    assert.equal(outcome.reason, "authorization-notification-failed");

    // Restart: registry and epoch floor reload from disk as committed.
    const config = JSON.parse(readFileSync(join(tempDir, "config.json"), "utf8"));
    assert.equal(config.rootRightsEpoch, 2);
    const restartedRoots = new RootsStore({ stateDir: tempDir });
    restartedRoots.load();
    assert.deepEqual(restartedRoots.list().map((entry) => entry.id), [root.id]);
    assert.equal(new DeviceTokenStore({
      stateDir: tempDir, pepper, rootRightsEpoch: config.rootRightsEpoch,
    }).rightsEpoch(), 2);
  });
});
