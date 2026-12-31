import assert from "node:assert/strict";
import { test } from "node:test";
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { randomBytes } from "node:crypto";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { format } from "node:util";
import { AuditLog, AUDIT_FILES } from "../dist/audit-log.js";
import { AdminAuth } from "../dist/admin-auth.js";
import { buildAdminApp } from "../dist/admin-app.js";
import { buildApp } from "../dist/app.js";
import { createBridge } from "../dist/bridge-runtime.js";
import { DeviceTokenStore } from "../dist/device-tokens.js";
import { PairingService } from "../dist/pairing.js";
import { generateMlkemKeyPair, decapsulateForPrivateKey, deriveCorrelationCode } from "../dist/pairing-crypto.js";
import { PathGuard } from "../dist/pathguard.js";
import { RootsStore } from "../dist/roots-store.js";

const encoded = (value) => [...Buffer.from(value)].map((byte) => `%${byte.toString(16).padStart(2, "0").toUpperCase()}`).join("");
const forms = (value) => [...new Set([value, encodeURIComponent(value), encoded(value), encoded(value).toLowerCase()])];
const containsCanary = (text, canaries) => canaries.some((value) => forms(value).some((form) => text.includes(form)));

// Capture only in a plain Node child: never intercept node:test's failure/output channel.
async function exerciseCanaries() {
  const base = join(tmpdir(), "opencode");
  mkdirSync(base, { recursive: true });
  const fixture = mkdtempSync(join(base, "bfe-log-canary-"));
  const channels = Object.fromEntries(["log", "warn", "error", "stdout", "stderr"].map((key) => [key, []]));
  const originals = { log: console.log, warn: console.warn, error: console.error };
  const stdoutWrite = process.stdout.write;
  const stderrWrite = process.stderr.write;
  let api;
  let admin;
  let bridge;
  let stage = "setup";
  let failure;
  let counts;
  const canaries = [];
  const remember = (value) => {
    assert.ok(typeof value === "string" && value.length >= 32, "credential shape");
    canaries.push(value);
    return value;
  };
  const captureWrite = (key) => function (chunk, encoding, callback) {
    channels[key].push(Buffer.isBuffer(chunk) || ArrayBuffer.isView(chunk)
      ? Buffer.from(chunk).toString(typeof encoding === "string" ? encoding : "utf8")
      : String(chunk));
    const done = typeof encoding === "function" ? encoding : callback;
    if (done) process.nextTick(done);
    return true;
  };
  for (const key of Object.keys(originals)) {
    console[key] = (...args) => {
      channels[key].push(format(...args));
      originals[key].apply(console, args);
    };
  }
  process.stdout.write = captureWrite("stdout");
  process.stderr.write = captureWrite("stderr");
  try {
    // Static probes prove capture wiring; canary positive controls below stay in memory.
    console.log("capture probe");
    console.warn("capture probe");
    console.error("capture probe");
    process.stdout.write("capture probe");
    process.stderr.write("capture probe");
    assert.ok(Object.values(channels).every((entries) => entries.length > 0), "capture channels operational");
    for (const entries of Object.values(channels)) entries.length = 0;

    const stateDir = join(fixture, "state");
    const rootDir = join(fixture, "data");
    mkdirSync(stateDir);
    mkdirSync(rootDir);
    const pepper = randomBytes(32);
    const guard = new PathGuard();
    const rootsStore = new RootsStore({ stateDir, guard });
    rootsStore.load();
    const root = rootsStore.register(rootsStore.preview({ path: rootDir, label: "Canary" }).previewToken);
    const tokenStore = new DeviceTokenStore({ stateDir, pepper });
    tokenStore.load();
    const audit = new AuditLog({ stateDir, pepper });
    const serverInfo = {
      serverId: "11111111-1111-4111-8111-111111111111",
      url: "https://127.0.0.1:4700",
      fp: `sha256-${"a".repeat(64)}`,
    };
    const pairing = new PairingService({ stateDir, pepper, tokenStore, serverInfo, audit });
    bridge = createBridge(tokenStore, rootsStore, "canary-boot");
    api = buildApp({ tokenStore, pairingService: pairing, rootsStore, guard, audit, serverInfo, bridge });
    const password = remember("synthetic-canary-admin-password-!/+");
    const adminAuth = new AdminAuth({ stateDir });
    await adminAuth.enroll(password);
    admin = buildAdminApp({ adminAuth, audit, pairingService: pairing, tokenStore, rootsStore, port: 4701 });
    await api.ready();
    await admin.ready();
    // Both builders currently use logger:false (Fastify's no-op logger has no level).
    assert.equal(api.log.level, undefined, "API access logger currently disabled");
    assert.equal(admin.log.level, undefined, "admin access logger currently disabled");
    const host = "127.0.0.1:4701";
    const adminCall = (url, headers = {}, payload) => admin.inject({
      method: payload === undefined ? "GET" : "POST", url, headers: { host, ...headers }, payload,
    });
    stage = "admin credentials";
    assert.equal((await adminCall("/admin/login", {}, { password: `${password}wrong` })).statusCode, 401);
    const login = await adminCall("/admin/login", {}, { password });
    assert.equal(login.statusCode, 200);
    const oldCookie = login.headers["set-cookie"].split(";")[0];
    remember(oldCookie.slice(oldCookie.indexOf("=") + 1));
    remember(login.json().csrfToken);
    const step = await adminCall("/admin/step-up", {
      cookie: oldCookie, "x-bfe-csrf": login.json().csrfToken,
    }, { password });
    assert.equal(step.statusCode, 200);
    const cookie = step.headers["set-cookie"].split(";")[0];
    remember(cookie.slice(cookie.indexOf("=") + 1));
    const csrf = remember(step.json().csrfToken);
    const adminHeaders = { cookie, "x-bfe-csrf": csrf };
    assert.equal((await adminCall("/admin/session", { cookie: oldCookie })).statusCode, 401);
    assert.equal((await adminCall("/admin/session", { cookie })).statusCode, 200);

    stage = "pairing exchange";
    const mint = await adminCall("/admin/pairing", adminHeaders, {
      tokenClass: "apk", rights: { [root.id]: { read: true, edit: false } },
    });
    assert.equal(mint.statusCode, 200);
    const secret = remember(mint.json().qr.pair);
    const phone = generateMlkemKeyPair();
    const exchangeRequest = {
      pairingToken: secret, deviceName: "Synthetic canary phone",
      ephemeralPublicKeyB64: phone.publicKeySpkiB64, protocolVersion: { major: 1, minor: 2 },
    };
    const exchange = () => api.inject({ method: "POST", url: "/api/v1/pairing/exchange", payload: exchangeRequest });
    const response = await exchange();
    assert.equal(response.statusCode, 200);
    const pending = response.json();
    const receipt = remember(pending.receipt);
    assert.equal((await exchange()).statusCode, 401, "consumed pairing secret denied");
    const phoneCode = deriveCorrelationCode(decapsulateForPrivateKey(phone.privateKeyPkcs8B64, pending.ciphertextB64));
    stage = "approval and delivery";
    const approveUrl = `/admin/devices/${pending.deviceId}/approve`;
    assert.equal((await adminCall(approveUrl, adminHeaders, {
      phoneCode: phoneCode === "000000" ? "000001" : "000000",
    })).statusCode, 403);
    assert.equal((await adminCall(approveUrl, adminHeaders, { phoneCode })).statusCode, 200);
    const delivered = await api.inject({ url: "/api/v1/pairing/status", headers: { "x-bfe-receipt": receipt } });
    assert.equal(delivered.statusCode, 200);
    const token = remember(delivered.json().token);
    const deliveryId = remember(delivered.json().deliveryId);
    assert.equal((await api.inject({
      method: "POST", url: "/api/v1/pairing/ack", headers: { "x-bfe-receipt": receipt }, payload: { deliveryId },
    })).statusCode, 200);
    const authorization = `Bearer ${token}`;
    assert.equal((await api.inject({ url: "/api/v1/roots", headers: { authorization } })).statusCode, 200);

    stage = "bridge ticket";
    const ticketResponse = await api.inject({ method: "POST", url: "/api/v1/bridge-ticket", headers: { authorization } });
    assert.equal(ticketResponse.statusCode, 200);
    const ticket = remember(ticketResponse.json().ticket);
    const frames = [];
    let message;
    const connection = {
      sendText: (text) => frames.push(JSON.parse(text)),
      close() {},
      onMessage: (handler) => { message = handler; },
      onClose() {},
      onPong() {},
    };
    assert.equal(bridge.hub.attach(connection, ticket), true);
    await message(JSON.stringify({ type: "hello", protocolVersion: { major: 1, minor: 2 }, appVersion: "0.1.0" }));
    await message(JSON.stringify({ type: "sync", openFiles: [] }));
    assert.ok(frames.some((frame) => frame.type === "welcome") && frames.some((frame) => frame.type === "stale"), "internal bridge handshake and sync");
    assert.equal(bridge.hub.attach({ ...connection, onMessage() {} }, ticket), false, "ticket reuse denied");

    stage = "credential-bearing denial queries";
    for (const credential of canaries) {
      for (const query of [credential, encoded(credential)]) {
        assert.equal((await api.inject({
          url: `/api/v1/roots?token=${query}`, headers: { authorization: `Bearer malformed:${credential}` },
        })).statusCode, 401);
        assert.equal((await api.inject({ url: `/api/v1/pairing/status?receipt=${query}` })).statusCode, 401);
        assert.equal((await api.inject({ url: `/bridge?ticket=${query}` })).statusCode, 404);
        assert.equal((await api.inject({
          method: "POST", url: `/api/v1/pairing/exchange?pairingToken=${query}`,
          headers: { "content-type": "application/json" }, payload: `{"pairingToken":"${credential}",`,
        })).statusCode, 400, "malformed body with actual credential denied");
      }
    }

    stage = "server console alarm";
    const append = audit.append;
    try {
      audit.append = () => { throw new Error("Synthetic audit unavailable"); };
      assert.equal((await api.inject({ url: "/api/v1/roots", headers: { authorization } })).statusCode, 500);
    } finally {
      audit.append = append;
    }
    stage = "revoked credentials";
    assert.equal((await admin.inject({
      method: "DELETE", url: `/admin/devices/${pending.deviceId}`, headers: { host, ...adminHeaders },
    })).statusCode, 200);
    assert.equal((await api.inject({ url: "/api/v1/roots", headers: { authorization } })).statusCode, 401);
    assert.equal((await adminCall("/admin/logout", adminHeaders, {})).statusCode, 200);
    assert.equal((await adminCall("/admin/session", { cookie })).statusCode, 401);
    await api.close();
    api = undefined;
    await admin.close();
    admin = undefined;
    bridge.close();
    bridge = undefined;

    stage = "scanner positive controls";
    for (const canary of canaries) {
      for (const form of forms(canary)) {
        assert.equal(containsCanary(`local-only positive control: ${form}`, canaries), true, "local scanner detects canary form");
      }
    }
    stage = "retained sink scan";
    const files = readdirSync(stateDir).filter((name) => /^audit(?:-unauth)?\.jsonl(?:\.\d+)?$/.test(name));
    assert.ok(files.every((name) => AUDIT_FILES.includes(name)), "all observed retained segments recognized");
    const logs = files.map((name) => ({ name, text: readFileSync(join(stateDir, name), "utf8") }));
    const records = (prefix) => logs.filter(({ name }) => name === prefix || name.startsWith(`${prefix}.`))
      .flatMap(({ text }) => text.trim().split(/\r?\n/).filter(Boolean).map((line) => JSON.parse(line)));
    const security = records("audit.jsonl");
    const unauth = records("audit-unauth.jsonl");
    assert.ok(security.some((entry) => entry.outcome === "ok"), "security sink exercised successfully");
    assert.ok(security.some((entry) => entry.outcome === "denied"), "security denial sink exercised");
    assert.ok(unauth.some((entry) => entry.reason === "credentials"), "unauth credential denials observed");
    assert.ok(unauth.some((entry) => entry.reason === "validation"), "unauth malformed-body denials observed");
    assert.equal(audit.verifyChain().ok, true, "retained audit chains verify");
    assert.ok(channels.error.length > 0 && channels.stderr.length > 0, "actual server alarm captured");
    for (const { text } of logs) assert.equal(containsCanary(text, canaries), false, "credential leak in retained server audit sink");
    for (const entries of Object.values(channels)) {
      assert.equal(containsCanary(entries.join(""), canaries), false, "credential leak in captured server output");
    }
    counts = {
      credentials: canaries.length, files: files.length, rotations: files.filter((name) => /\.\d+$/.test(name)).length,
      security: security.length, unauth: unauth.length,
      ...Object.fromEntries(Object.entries(channels).map(([key, entries]) => [key, entries.length])),
    };
  } catch {
    // Never let an unexpected exception/AssertionError serialize a credential or log body.
    failure = new Error(`Canary exercise failed at static stage: ${stage}; credential values withheld.`);
  } finally {
    try {
      await api?.close();
      await admin?.close();
      bridge?.close();
    } catch {
      failure ??= new Error("Canary fixture close failed; details withheld.");
    } finally {
      Object.assign(console, originals);
      process.stdout.write = stdoutWrite;
      process.stderr.write = stderrWrite;
      rmSync(fixture, { recursive: true, force: true });
    }
  }
  if (failure) throw failure;
  return counts;
}

if (process.argv[2] === "--canary-fixture") {
  try {
    const counts = await exerciseCanaries();
    process.stdout.write(JSON.stringify(counts));
  } catch {
    process.exitCode = 1;
    process.stderr.write("Canary fixture failed; credential and captured log values withheld.\n");
  }
} else {
  test("available server log sinks exclude synthetic credentials (Serve NOT COVERED)", { concurrency: false }, (t) => {
    const env = { ...process.env };
    delete env.NODE_TEST_CONTEXT;
    const result = spawnSync(process.execPath, [fileURLToPath(import.meta.url), "--canary-fixture"], {
      env, encoding: "utf8", timeout: 30_000, windowsHide: true,
    });
    assert.equal(result.status, 0, "canary child must succeed; child output deliberately withheld");
    let counts;
    try {
      counts = JSON.parse(result.stdout);
    } catch {
      assert.fail("canary child must return counts only; child output deliberately withheld");
    }
    assert.ok(Object.values(counts).every((count) => Number.isSafeInteger(count) && count >= 0), "safe count-only fixture report");
    t.diagnostic(`Available-sink counts only: ${JSON.stringify(counts)}`);
    t.diagnostic("Credential classes: pairing secret, ephemeral-exchange receipt, approved APK token, bridge ticket, admin password/session/CSRF, delivery ID.");
    t.diagnostic("NOT COVERED: Serve/proxy console and access logs, live WebSocket upgrade logs, TLS/startup logs; rotation behavior not exercised. Fastify access logging disabled by current app builders; log/warn/stdout may be dormant. No all-sinks or Phase 1 gate pass claimed.");
  });
}
