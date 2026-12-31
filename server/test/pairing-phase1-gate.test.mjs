import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, test } from "node:test";
import { buildApp } from "../dist/app.js";
import { buildAdminApp } from "../dist/admin-app.js";
import { AdminAuth } from "../dist/admin-auth.js";
import { AuditLog } from "../dist/audit-log.js";
import { DeviceTokenStore } from "../dist/device-tokens.js";
import { PairingService } from "../dist/pairing.js";
import { RootsStore } from "../dist/roots-store.js";
import { generateMlkemKeyPair, decapsulateForPrivateKey, deriveCorrelationCode } from "../dist/pairing-crypto.js";

const ORIGIN = "https://127.0.0.1:4700";
const BROWSER_ORIGIN = "http://127.0.0.1:4710";
const AUTH_REQUIRED = '{"error":{"code":"AUTH_REQUIRED","message":"Authentication required"}}';
const PAIRING_INVALID = '{"error":{"code":"PAIRING_INVALID","message":"Invalid pairing credentials"}}';

describe("Phase 1 pairing exit proof (injection only, not phone/native-custody evidence)", () => {
  let stateDir;
  let api;
  let admin;
  let browser;
  let roots;
  let tokens;
  let pairing;
  let audit;
  let rootId;
  let now;
  let secrets;

  beforeEach(async () => {
    const parent = join(tmpdir(), "opencode");
    mkdirSync(parent, { recursive: true });
    stateDir = mkdtempSync(join(parent, "bfe-pairing-phase1-"));
    secrets = new Set();
    const rootDir = join(stateDir, "data");
    mkdirSync(rootDir);
    writeFileSync(join(rootDir, "hello.txt"), "phase1 approved read canary");
    roots = new RootsStore({ stateDir });
    rootId = roots.register(roots.preview({ path: rootDir, label: "Phase1 data" }).previewToken).id;
    const pepper = randomBytes(32);
    tokens = new DeviceTokenStore({ stateDir, pepper });
    tokens.load();
    audit = new AuditLog({ stateDir, pepper });
    now = Date.now();
    pairing = new PairingService({
      stateDir, pepper, tokenStore: tokens, audit, now: () => now,
      serverInfo: { serverId: "11111111-1111-4111-8111-111111111111", url: ORIGIN, fp: "sha256-" + "a".repeat(64) },
      browserUrl: BROWSER_ORIGIN,
    });
    api = buildApp({
      tokenStore: tokens, pairingService: pairing, rootsStore: roots, guard: roots.guard, audit,
      listenerOrigin: ORIGIN, credentialClass: "apk",
    });
    browser = buildApp({
      tokenStore: tokens, pairingService: pairing, rootsStore: roots, guard: roots.guard, audit,
      listenerOrigin: BROWSER_ORIGIN, credentialClass: "browser",
    });
    await Promise.all([api.ready(), browser.ready()]);
  });

  afterEach(async () => {
    try {
      await Promise.all([api?.close(), admin?.close(), browser?.close()]);
      // Only this fixture's available state/audit sinks; not an all-process log scan.
      for (const entry of readdirSync(stateDir, { withFileTypes: true })) {
        if (!entry.isFile()) continue;
        const content = readFileSync(join(stateDir, entry.name), "utf8");
        for (const secret of secrets) {
          assert.ok(!content.includes(secret), `raw credential persisted in ${entry.name}`);
        }
      }
    } finally {
      if (stateDir) rmSync(stateDir, { recursive: true, force: true });
      api = admin = browser = undefined;
    }
  });

  function assertNoSecrets(response, allowed = []) {
    for (const secret of secrets) {
      if (!allowed.includes(secret)) assert.ok(!response.body.includes(secret), "credential echoed outside authorized delivery");
    }
  }

  async function request(options, listener = api) {
    const origin = listener === browser ? BROWSER_ORIGIN : ORIGIN;
    const response = await listener.inject({
      ...options,
      headers: { host: new URL(origin).host, origin, ...options.headers },
    });
    assertNoSecrets(response);
    return response;
  }

  function mint(tokenClass = "apk", edit = false) {
    const minted = pairing.mint({ tokenClass, rights: { [rootId]: { read: true, edit } } });
    secrets.add(minted.qr.pair);
    return minted;
  }

  function exchangeRequest(minted, phone = generateMlkemKeyPair()) {
    secrets.add(phone.privateKeyPkcs8B64);
    return {
      pairingToken: minted.qr.pair,
      deviceName: "Synthetic phone (not hardware evidence)",
      ephemeralPublicKeyB64: phone.publicKeySpkiB64,
      protocolVersion: minted.qr.proto,
    };
  }

  async function exchange(minted = mint(), phone = generateMlkemKeyPair(), listener = api) {
    const payload = exchangeRequest(minted, phone);
    if (listener === browser) payload.tokenClass = "browser";
    const response = await request({ method: "POST", url: "/api/v1/pairing/exchange", payload }, listener);
    assert.equal(response.statusCode, 200);
    const pending = response.json();
    assert.deepEqual(Object.keys(pending).sort(), ["ciphertextB64", "deviceId", "pendingId", "receipt", "status"]);
    assert.equal(pending.status, "pending");
    assert.match(pending.receipt, /^[A-Za-z0-9_-]{43}$/);
    secrets.add(pending.receipt);
    const shared = decapsulateForPrivateKey(phone.privateKeyPkcs8B64, pending.ciphertextB64);
    try {
      secrets.add(shared.toString("base64url"));
      assertNoSecrets(response, [pending.receipt]);
      return { ...pending, phoneCode: deriveCorrelationCode(shared) };
    } finally {
      shared.fill(0);
    }
  }

  function readRoutes() {
    // All protected GET reads registered in app.ts; health and receipt status are separate surfaces.
    return [
      "/api/v1/info",
      "/api/v1/roots",
      `/api/v1/list?rootId=${rootId}&path=`,
      `/api/v1/file?rootId=${rootId}&path=hello.txt`,
      `/api/v1/search?rootId=${rootId}&name=hello`,
    ];
  }

  async function assertNoReadAccess(candidates = []) {
    for (const url of readRoutes()) {
      for (const candidate of [undefined, ...new Set(candidates)]) {
        const response = await request({
          method: "GET", url, headers: candidate === undefined ? {} : { authorization: `Bearer ${candidate}` },
        });
        assert.equal(response.statusCode, 401, url);
        assert.equal(response.body, AUTH_REQUIRED, url);
      }
    }
  }

  function assertInvalidPairing(response) {
    assert.equal(response.statusCode, 401);
    assert.equal(response.body, PAIRING_INVALID);
  }

  async function poll(receipt, listener = api) {
    return request({ method: "GET", url: "/api/v1/pairing/status", headers: { "x-bfe-receipt": receipt } }, listener);
  }

  async function approvedToken(pending, listener = api) {
    const other = listener === browser ? api : browser;
    pairing.approvePending(pending.deviceId, pending.phoneCode);
    assertInvalidPairing(await poll(pending.receipt, other));
    const response = await poll(pending.receipt, listener);
    assert.equal(response.statusCode, 200);
    assert.equal(response.json().status, "approved");
    const { token, deliveryId } = response.json();
    assert.match(token, /^[A-Za-z0-9_-]{43}$/);
    secrets.add(token);
    assertNoSecrets(response, [token]);
    const ackRequest = {
      method: "POST", url: "/api/v1/pairing/ack",
      headers: { "x-bfe-receipt": pending.receipt }, payload: { deliveryId },
    };
    assert.equal((await request({ ...ackRequest, headers: {} }, listener)).statusCode, 400);
    assert.equal((await request({ ...ackRequest, payload: {} }, listener)).statusCode, 400);
    assertInvalidPairing(await request(ackRequest, other));
    const ack = await request(ackRequest, listener);
    assert.equal(ack.statusCode, 200);
    assert.deepEqual(ack.json(), { status: "acked" });
    return token;
  }

  test("concurrent valid identical-secret HTTP exchanges have one winner; successful secret replay creates no second row", async () => {
    const minted = mint();
    const payload = exchangeRequest(minted);
    const responses = await Promise.all(Array.from({ length: 8 }, () => request({
      method: "POST", url: "/api/v1/pairing/exchange", payload,
    })));
    assert.deepEqual(responses.map((response) => response.statusCode).sort(), [200, 401, 401, 401, 401, 401, 401, 401]);
    const winner = responses.find((response) => response.statusCode === 200).json();
    secrets.add(winner.receipt);
    for (const response of responses.filter((response) => response.statusCode !== 200)) {
      assert.equal(response.body, PAIRING_INVALID);
      assertNoSecrets(response);
    }
    assert.deepEqual(tokens.listDevices().map((device) => [device.deviceId, device.approvedAt]), [[winner.deviceId, null]]);
    assert.equal(JSON.parse(readFileSync(join(stateDir, "pairing.json"), "utf8")).deviceId, winner.deviceId);
    const replay = await request({ method: "POST", url: "/api/v1/pairing/exchange", payload });
    assert.equal(replay.statusCode, 401);
    assert.equal(replay.body, PAIRING_INVALID);
    assert.deepEqual(tokens.listDevices().map((device) => device.deviceId), [winner.deviceId]);
    assert.deepEqual(
      JSON.parse(readFileSync(join(stateDir, "tokens.json"), "utf8")).devices.map((device) => device.deviceId),
      [winner.deviceId],
    );
    assert.deepEqual((await poll(winner.receipt)).json(), { status: "pending" });
  });

  test("photographed QR with another phone key cannot be approved using the intended phone's mismatched code", async () => {
    let intendedPhone = generateMlkemKeyPair();
    const photographedQrPhone = generateMlkemKeyPair();
    assert.notEqual(intendedPhone.publicKeySpkiB64, photographedQrPhone.publicKeySpkiB64);
    const minted = mint();
    const pending = await exchange(minted, photographedQrPhone);
    let intendedPhoneCode;
    for (let attempt = 0; attempt < 8; attempt++) {
      if (attempt > 0) intendedPhone = generateMlkemKeyPair();
      const wrongShared = decapsulateForPrivateKey(intendedPhone.privateKeyPkcs8B64, pending.ciphertextB64);
      try {
        intendedPhoneCode = deriveCorrelationCode(wrongShared);
      } finally {
        wrongShared.fill(0);
      }
      if (intendedPhoneCode !== pending.phoneCode) break;
    }
    assert.ok(intendedPhoneCode !== pending.phoneCode, "could not select distinct-code fixtures within the bounded budget");
    const intendedExchange = await request({
      method: "POST", url: "/api/v1/pairing/exchange", payload: exchangeRequest(minted, intendedPhone),
    });
    assert.equal(intendedExchange.statusCode, 401);
    assert.equal(intendedExchange.body, PAIRING_INVALID);

    const password = "phase1 synthetic admin password";
    const auth = new AdminAuth({ stateDir });
    await auth.enroll(password);
    admin = buildAdminApp({ adminAuth: auth, audit, port: 4701, pairingService: pairing, tokenStore: tokens, rootsStore: roots });
    await admin.ready();
    const login = await admin.inject({
      method: "POST", url: "/admin/login", headers: { host: "127.0.0.1:4701" }, payload: { password },
    });
    assert.equal(login.statusCode, 200);
    const step = await admin.inject({
      method: "POST", url: "/admin/step-up",
      headers: { host: "127.0.0.1:4701", cookie: login.headers["set-cookie"].split(";")[0], "x-bfe-csrf": login.json().csrfToken },
      payload: { password },
    });
    assert.equal(step.statusCode, 200);
    const headers = { host: "127.0.0.1:4701", cookie: step.headers["set-cookie"].split(";")[0], "x-bfe-csrf": step.json().csrfToken };
    const devices = await admin.inject({ method: "GET", url: "/admin/devices", headers });
    assert.equal(devices.statusCode, 200);
    assert.equal(devices.json().devices[0].correlationCode, pending.phoneCode);
    assertNoSecrets(devices);
    const refused = await admin.inject({
      method: "POST", url: `/admin/devices/${pending.deviceId}/approve`, headers, payload: { phoneCode: intendedPhoneCode },
    });
    assert.equal(refused.statusCode, 403);
    assert.deepEqual(refused.json(), { error: { code: "FORBIDDEN", message: "Phone code does not match" } });
    assertNoSecrets(refused);
    assert.equal(tokens.listDevices()[0].approvedAt, null);
    assert.deepEqual((await poll(pending.receipt)).json(), { status: "pending" });
    await assertNoReadAccess([pending.receipt, pending.deviceId, pending.phoneCode, intendedPhoneCode]);
    // Positive control: only the code for the exchanged key can approve this pending device.
    const approved = await admin.inject({
      method: "POST", url: `/admin/devices/${pending.deviceId}/approve`, headers, payload: { phoneCode: pending.phoneCode },
    });
    assert.equal(approved.statusCode, 200);
    assert.deepEqual(approved.json(), { ok: true });
    assertNoSecrets(approved);
    const delivery = await poll(pending.receipt);
    assert.equal(delivery.statusCode, 200);
    assert.equal(delivery.json().status, "approved");
    assert.match(delivery.json().token, /^[A-Za-z0-9_-]{43}$/);
    secrets.add(delivery.json().token);
    assertNoSecrets(delivery, [delivery.json().token]);
  });

  for (const state of ["pending", "unapproved", "denied", "expired"]) {
    test(`${state}: no delivery before approval and generic 401 on every protected read`, async () => {
      const minted = mint();
      let candidates = [minted.qr.pair];
      let receipt = randomBytes(32).toString("base64url");
      if (state === "unapproved") {
        // A store-level unapproved row has no exchange receipt or token at all.
        const { deviceId } = tokens.createPendingDevice({
          name: "Unapproved store fixture", tokenClass: "apk",
          rights: { [rootId]: { read: true, edit: false } }, expiresAt: new Date(now + 60_000).toISOString(),
        });
        candidates.push(deviceId);
      } else {
        const pending = await exchange(minted);
        receipt = pending.receipt;
        candidates.push(receipt, pending.deviceId, pending.pendingId, pending.ciphertextB64, pending.phoneCode);
        const before = await poll(receipt);
        assert.equal(before.statusCode, 200);
        assert.deepEqual(before.json(), { status: "pending" });
        if (state === "denied") pairing.denyPending(pending.deviceId);
        if (state === "expired") now += 10 * 60 * 1000;
      }
      const status = await poll(receipt);
      assert.equal(status.statusCode, state === "pending" ? 200 : 401);
      assert.equal(status.body, state === "pending" ? '{"status":"pending"}' : PAIRING_INVALID);
      const prematureAck = await request({
        method: "POST", url: "/api/v1/pairing/ack", headers: { "x-bfe-receipt": receipt },
        payload: { deliveryId: randomUUID() },
      });
      assert.equal(prematureAck.statusCode, 401);
      assert.equal(prematureAck.body, PAIRING_INVALID);
      assert.ok(tokens.listDevices().every((device) => device.approvedAt === null));
      const persisted = JSON.parse(readFileSync(join(stateDir, "tokens.json"), "utf8"));
      assert.ok(persisted.devices.every((device) => device.tokenHmac === null));
      if (state === "denied" || state === "expired") assert.equal(persisted.devices.length, 0);
      await assertNoReadAccess(candidates);
    });
  }

  test("approved receipt delivery and ack produce a working token on all five protected reads", async () => {
    const pending = await exchange();
    const before = await poll(pending.receipt);
    assert.equal(before.statusCode, 200);
    assert.deepEqual(before.json(), { status: "pending" });
    const token = await approvedToken(pending);
    const results = [];
    for (const url of readRoutes()) {
      const response = await request({ method: "GET", url, headers: { authorization: `Bearer ${token}` } });
      assert.equal(response.statusCode, 200, url);
      results.push(response.json());
    }
    assert.equal(results[0].securityEpoch, tokens.securityEpoch());
    assert.deepEqual(results[1].roots, [{ rootId, label: "Phase1 data", writable: false }]);
    assert.deepEqual(results[2].entries.map((entry) => entry.name), ["hello.txt"]);
    assert.equal(results[3].content, "phase1 approved read canary");
    assert.deepEqual(results[4].results.map((entry) => entry.path), ["hello.txt"]);
    assert.equal((await poll(pending.receipt)).body, PAIRING_INVALID);
    await assertNoReadAccess([pending.receipt]);
  });

  test("browser enrollment survives direct exchange and foreign Host/Origin; approved browser access is scoped and read-only", async () => {
    const unshared = join(stateDir, "unshared");
    mkdirSync(unshared);
    const otherRoot = roots.register(roots.preview({ path: unshared, label: "Private" }).previewToken).id;
    const minted = mint("browser", true);
    assert.equal(minted.qr.url, BROWSER_ORIGIN);
    assert.equal(minted.qr.fp, null);
    const phone = generateMlkemKeyPair();
    const payload = exchangeRequest(minted, phone);
    const attempt = { method: "POST", url: "/api/v1/pairing/exchange", payload };
    assertInvalidPairing(await request(attempt));
    assertInvalidPairing(await request(attempt, browser));
    assertInvalidPairing(await request({ ...attempt, payload: { ...payload, tokenClass: "apk" } }, browser));
    payload.tokenClass = "browser";
    for (const headers of [{ host: new URL(ORIGIN).host }, { origin: ORIGIN }]) {
      assert.equal((await request({ ...attempt, headers }, browser)).statusCode, 403);
    }
    assert.equal(tokens.listDevices().length, 0);
    const pending = await exchange(minted, phone, browser);
    assert.deepEqual((await poll(pending.receipt, browser)).json(), { status: "pending" });
    assertInvalidPairing(await poll(pending.receipt));
    const premature = await request({ url: "/api/v1/roots", headers: { authorization: `Bearer ${pending.receipt}` } }, browser);
    assert.equal(premature.statusCode, 401);
    assert.equal(premature.body, AUTH_REQUIRED);
    const token = await approvedToken(pending, browser);
    assertInvalidPairing(await poll(pending.receipt, browser));
    const device = tokens.findByToken(token);
    assert.equal(device.tokenClass, "browser");
    assert.deepEqual(device.rights[rootId], { read: true, edit: false });
    assert.ok(Date.parse(device.expiresAt) <= now + 12 * 60 * 60 * 1000);
    const headers = { authorization: `Bearer ${token}` };
    await assertNoReadAccess([token]);
    const listed = await request({ url: "/api/v1/roots", headers }, browser);
    assert.deepEqual(listed.json().roots, [{ rootId, label: "Phase1 data", writable: false }]);
    const url = `/api/v1/file?rootId=${rootId}&path=hello.txt`;
    const file = await request({ url, headers }, browser);
    assert.equal(file.json().content, "phase1 approved read canary");
    assert.equal(file.json().editable, false);
    assert.equal((await request({ url, headers, method: "PUT" }, browser)).statusCode, 403);
    assert.equal((await request({ url: `/api/v1/list?rootId=${otherRoot}&path=`, headers }, browser)).statusCode, 403);
  });

  test("browser listener requires explicit browser class and cannot consume an APK enrollment", async () => {
    const minted = mint();
    const payload = exchangeRequest(minted);
    for (const tokenClass of [undefined, "apk", null, "browser"]) {
      assertInvalidPairing(await request({
        method: "POST", url: "/api/v1/pairing/exchange", payload: { ...payload, tokenClass },
      }, browser));
    }
    const denials = readFileSync(join(stateDir, "audit-unauth.jsonl"), "utf8").trim().split("\n");
    assert.ok(denials.every((entry) => JSON.parse(entry).srcClass === "serve"));
    assert.equal(tokens.listDevices().length, 0);
    assert.equal((await exchange(minted)).status, "pending");
  });

  test("direct exchange rejects browser enrollment/class spoofing without consuming a valid APK enrollment", async () => {
    const browserMint = mint("browser");
    const refused = await request({
      method: "POST", url: "/api/v1/pairing/exchange", payload: exchangeRequest(browserMint),
    });
    assert.equal(refused.statusCode, 401);
    assert.equal(refused.body, PAIRING_INVALID);
    assert.equal(tokens.listDevices().length, 0);
    const apkMint = mint();
    const payload = exchangeRequest(apkMint);
    const spoof = await request({
      method: "POST", url: "/api/v1/pairing/exchange", payload: { ...payload, tokenClass: "browser" },
    });
    assert.equal(spoof.statusCode, 401);
    assert.equal(spoof.body, PAIRING_INVALID);
    assert.equal(tokens.listDevices().length, 0);
    const pending = await exchange(apkMint);
    assert.equal(tokens.listDevices()[0].tokenClass, "apk");
    const token = await approvedToken(pending);
    for (const url of readRoutes()) {
      const response = await request({ url, headers: { authorization: `Bearer ${token}` } }, browser);
      assert.equal(response.statusCode, 401, url);
      assert.equal(response.body, AUTH_REQUIRED);
    }
    assert.equal((await request({ url: "/api/v1/roots", headers: { authorization: `Bearer ${token}` } })).statusCode, 200);
  });
});
