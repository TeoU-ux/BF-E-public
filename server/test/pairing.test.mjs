import assert from "node:assert/strict";
import { test, describe, beforeEach, afterEach } from "node:test";
import { mkdtempSync, rmSync, existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { randomBytes } from "node:crypto";
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { AUDIT_FILES, AuditLog, verifyAuditSnapshot } from "../dist/audit-log.js";
import { DeviceTokenStore } from "../dist/device-tokens.js";
import { PairingService, PairingError } from "../dist/pairing.js";
import {
  generateMlkemKeyPair,
  decapsulateForPrivateKey,
  deriveCorrelationCode,
} from "../dist/pairing-crypto.js";

describe("PairingService (ML-KEM-768)", () => {
  let tempDir;
  let pepper;
  let tokens;
  let now;
  let service;
  let audit;

  const serverInfo = {
    serverId: "11111111-1111-4111-8111-111111111111",
    url: "https://192.168.1.50:4700",
    fp: "sha256-" + "a".repeat(64),
  };

  function restart() {
    tokens = new DeviceTokenStore({ stateDir: tempDir, pepper });
    tokens.load();
    audit = new AuditLog({ stateDir: tempDir, pepper });
    service = new PairingService({
      stateDir: tempDir,
      pepper,
      tokenStore: tokens,
      serverInfo,
      browserUrl: "https://bfe.example.test",
      audit,
      now: () => now,
    });
  }

  beforeEach(() => {
    tempDir = mkdtempSync(join(tmpdir(), "bfe-pair-"));
    pepper = randomBytes(32);
    now = Date.now();
    restart();
  });

  afterEach(() => {
    if (tempDir && existsSync(tempDir)) rmSync(tempDir, { recursive: true, force: true });
  });

  const exchange = (pairSecret, phone, expectedClass) =>
    service.exchange({
      pairingToken: pairSecret,
      deviceName: "Test Phone",
      ephemeralPublicKeyB64: phone.publicKeySpkiB64,
      expectedClass,
    });

  const phoneCodeFor = (phone, pending) =>
    deriveCorrelationCode(decapsulateForPrivateKey(phone.privateKeyPkcs8B64, pending.ciphertextB64));

  function approve(delay = 0) {
    const { qr } = service.mint({ tokenClass: "apk", rights: {} });
    const phone = generateMlkemKeyPair();
    const pending = exchange(qr.pair, phone);
    now += delay;
    service.approvePending(pending.deviceId, phoneCodeFor(phone, pending));
    return pending.receipt;
  }

  test("class mismatch refuses exchange without consuming the intended client's QR", () => {
    const phone = generateMlkemKeyPair();
    for (const tokenClass of ["apk", "browser"]) {
      const { qr } = service.mint({ tokenClass, rights: {} });
      const other = tokenClass === "apk" ? "browser" : "apk";
      assert.throws(() => exchange(qr.pair, phone, other), { code: "PAIRING_INVALID" });
      assert.equal(tokens.listDevices().length, 0);
      assert.equal(exchange(qr.pair, phone, tokenClass).status, "pending");
      assert.equal(tokens.listDevices()[0].tokenClass, tokenClass);
    }
  });

  test("browser QR and delivery stay on the browser surface", () => {
    const { qr } = service.mint({ tokenClass: "browser", rights: { root: { read: true, edit: true } } });
    assert.equal(qr.url, "https://bfe.example.test");
    assert.equal(qr.fp, null);
    const phone = generateMlkemKeyPair();
    const pending = exchange(qr.pair, phone, "browser");
    service.approvePending(pending.deviceId, phoneCodeFor(phone, pending));
    assert.throws(() => service.status(pending.receipt, "apk"), { code: "PAIRING_INVALID" });
    const { token, deliveryId } = service.status(pending.receipt, "browser");
    assert.throws(() => service.ack(pending.receipt, deliveryId, "apk"), { code: "PAIRING_INVALID" });
    assert.equal(service.ack(pending.receipt, deliveryId, "browser").status, "acked");
    assert.deepEqual(tokens.findByToken(token).rights.root, { read: true, edit: false });
  });

  test("mint returns a QR payload with the pairing secret and no key material", () => {
    const { qr } = service.mint({ tokenClass: "apk", rights: { "root-1": { read: true, edit: false } } });
    assert.equal(qr.v, 1);
    assert.equal(qr.serverId, serverInfo.serverId);
    assert.ok(qr.pair.length >= 40);
    assert.equal(qr.epk, undefined);
    assert.equal(qr.ttlSeconds, 120);
  });

  test("full flow: exchange → pending → approve → token delivery → ack", async () => {
    const phone = generateMlkemKeyPair();
    const { qr } = service.mint({ tokenClass: "apk", rights: { "root-1": { read: true, edit: false } } });
    const pending = exchange(qr.pair, phone);
    assert.equal(pending.status, "pending");
    assert.ok(pending.receipt.length >= 40);
    assert.ok(pending.ciphertextB64.length > 1000);

    // Phone decapsulates and derives the correlation code.
    const phoneCode = phoneCodeFor(phone, pending);
    assert.equal(phoneCode, service.pendingCode(pending.deviceId));

    // Not approved yet: status stays pending, no token.
    assert.deepEqual(service.status(pending.receipt), { status: "pending" });

    service.approvePending(pending.deviceId, phoneCode);
    const delivered = service.status(pending.receipt);
    assert.equal(delivered.status, "approved");
    assert.ok(delivered.deliveryId);
    assert.ok(delivered.token.length >= 40);
    assert.ok(tokens.findByToken(delivered.token));
    assert.throws(() => service.pendingCode(pending.deviceId), { statusCode: 404 });

    const ack = service.ack(pending.receipt, delivered.deliveryId);
    assert.equal(ack.status, "acked");
    assert.throws(() => service.status(pending.receipt), PairingError);
    // Token still works after ack (now solely in client custody).
    assert.ok(tokens.findByToken(delivered.token));
  });

  test("wrong secret attempts burn the pairing secret after 5 failures", () => {
    const phone = generateMlkemKeyPair();
    const { qr } = service.mint({ tokenClass: "apk", rights: {} });
    for (let i = 0; i < 5; i++) {
      assert.throws(() => exchange("wrong-secret-value", phone), PairingError);
      now += 2 ** i * 1000;
      restart();
    }
    assert.throws(() => exchange(qr.pair, phone), PairingError);
  });

  test("exchange denials are coalesced by source and cannot consume the security audit stream", () => {
    const phone = generateMlkemKeyPair();
    service.mint({ tokenClass: "apk", rights: {} });
    const attempted = "invalid-pairing-secret-canary";
    assert.throws(() => exchange(attempted, phone), { code: "PAIRING_INVALID" });
    assert.throws(() => exchange(attempted, phone), { code: "RATE_LIMITED" });
    assert.throws(() => exchange(attempted, phone), { code: "RATE_LIMITED" });
    assert.throws(() => exchange(attempted, phone, "browser"), { code: "PAIRING_INVALID" });
    now += 60_000;
    assert.throws(() => exchange(attempted, phone), { code: "PAIRING_INVALID" });

    const security = readFileSync(audit.path, "utf8");
    const floodPath = join(tempDir, "audit-unauth.jsonl");
    const flood = readFileSync(floodPath, "utf8");
    assert.doesNotMatch(security, /pairing\.exchange/);
    assert.ok(!(flood + security).includes(attempted));
    const summaries = flood.trim().split(/\r?\n/).map((line) => JSON.parse(line));
    assert.deepEqual(summaries.map(({ type, reason, srcClass }) => [type, reason, srcClass]), [
      ["pairing.exchange", "credentials", "direct"],
      ["pairing.exchange", "backoff", "direct"],
      ["pairing.exchange", "credentials", "serve"],
      ["pairing.exchange", "credentials", "direct"],
    ]);

    assert.ok(AUDIT_FILES.includes("audit-unauth.jsonl"));
    const snapshot = (name) => {
      const path = join(tempDir, name);
      return existsSync(path) ? readFileSync(path, "utf8") : undefined;
    };
    assert.deepEqual(verifyAuditSnapshot(pepper, snapshot), { ok: true, count: 5 });
    assert.equal(verifyAuditSnapshot(pepper, (name) => name === "audit-unauth.jsonl"
      ? flood.replace('"credentials"', '"key"')
      : snapshot(name)).ok, false);
  });

  test("exchange backoff survives restart and allows a retry at the boundary", () => {
    const phone = generateMlkemKeyPair();
    const { qr } = service.mint({ tokenClass: "apk", rights: {} });
    assert.throws(() => exchange("wrong", phone), PairingError);
    now += 1000;
    assert.throws(() => exchange("wrong", phone), PairingError);
    restart();
    now += 1999;
    assert.throws(() => exchange(qr.pair, phone), { statusCode: 429, retryAfterSeconds: 1 });
    now++;
    assert.equal(exchange(qr.pair, phone).status, "pending");
  });

  test("malformed key consumes a matched secret and creates no device", () => {
    const { qr } = service.mint({ tokenClass: "apk", rights: {} });
    const phone = generateMlkemKeyPair();
    assert.throws(() => exchange(qr.pair, { publicKeySpkiB64: phone.publicKeySpkiB64 + "=" }), PairingError);
    assert.throws(() => exchange(qr.pair, phone), PairingError);
    assert.equal(tokens.listDevices().length, 0);
  });

  test("expired pairing secret is rejected", () => {
    const phone = generateMlkemKeyPair();
    const { qr } = service.mint({ tokenClass: "apk", rights: {} });
    now += 121_000;
    assert.throws(() => exchange(qr.pair, phone), PairingError);
  });

  test("deny burns the pending device and receipt", () => {
    const phone = generateMlkemKeyPair();
    const { qr } = service.mint({ tokenClass: "apk", rights: {} });
    const pending = exchange(qr.pair, phone);
    service.denyPending(pending.deviceId);
    assert.equal(tokens.listDevices().length, 0);
    assert.throws(() => service.status(pending.receipt), PairingError);
  });

  const auditEntriesFor = (deviceId) => readFileSync(audit.path, "utf8")
    .trim().split(/\r?\n/).filter(Boolean).map((line) => JSON.parse(line))
    .filter((entry) => entry.deviceId === deviceId || entry.type === "outcome");

  test("deny records a durable intent before deletion and a denied outcome after it", () => {
    const phone = generateMlkemKeyPair();
    const { qr } = service.mint({ tokenClass: "apk", rights: {} });
    const pending = exchange(qr.pair, phone);
    service.denyPending(pending.deviceId);
    const entries = auditEntriesFor(pending.deviceId);
    const denyEntries = entries.filter((entry) => entry.type === "pairing.deny" || entry.intentId);
    const intent = denyEntries.find((entry) => entry.type === "pairing.deny");
    const outcome = denyEntries.find((entry) => entry.type === "outcome");
    assert.equal(intent.outcome, "intent");
    assert.ok(intent.intentId);
    assert.equal(outcome.intentId, intent.intentId);
    assert.equal(outcome.outcome, "denied");
    assert.ok(outcome.seq > intent.seq);
    assert.equal(tokens.listDevices().length, 0);
    assert.equal(audit.verifyChain().ok, true);
  });

  test("deny fails closed when the audit intent append fails: pending is untouched", () => {
    const phone = generateMlkemKeyPair();
    const { qr } = service.mint({ tokenClass: "apk", rights: {} });
    const pending = exchange(qr.pair, phone);
    audit.appendIntent = () => { throw new Error("audit storage failed"); };
    assert.throws(() => service.denyPending(pending.deviceId), /audit storage failed/);
    assert.equal(tokens.listDevices().length, 1);
    assert.equal(service.pendingCode(pending.deviceId), phoneCodeFor(phone, pending));
    assert.deepEqual(service.status(pending.receipt), { status: "pending" });
  });

  test("deny does not claim a denied outcome when deletion fails", () => {
    const phone = generateMlkemKeyPair();
    const { qr } = service.mint({ tokenClass: "apk", rights: {} });
    const pending = exchange(qr.pair, phone);
    tokens.deleteDevice = () => { throw new Error("storage failed"); };
    assert.throws(() => service.denyPending(pending.deviceId), /storage failed/);
    const entries = auditEntriesFor(pending.deviceId);
    const intent = entries.find((entry) => entry.type === "pairing.deny");
    const outcome = entries.find((entry) => entry.type === "outcome");
    assert.equal(intent.outcome, "intent");
    assert.equal(outcome.intentId, intent.intentId);
    assert.equal(outcome.outcome, "aborted");
    assert.equal(tokens.listDevices().length, 1);
  });

  test("deny propagates an outcome-append failure after the committed deletion", () => {
    const phone = generateMlkemKeyPair();
    const { qr } = service.mint({ tokenClass: "apk", rights: {} });
    const pending = exchange(qr.pair, phone);
    audit.appendOutcome = () => { throw new Error("audit storage failed"); };
    assert.throws(() => service.denyPending(pending.deviceId), /audit storage failed/);
    assert.equal(tokens.listDevices().length, 0);
    assert.throws(() => service.status(pending.receipt), PairingError);
  });

  test("deny records denied when deletion committed but a later delete step failed", () => {
    const phone = generateMlkemKeyPair();
    const { qr } = service.mint({ tokenClass: "apk", rights: {} });
    const pending = exchange(qr.pair, phone);
    tokens.deleteDevice = (id) => {
      Object.getPrototypeOf(tokens).deleteDevice.call(tokens, id);
      throw new Error("storage failed");
    };
    assert.throws(() => service.denyPending(pending.deviceId), /storage failed/);
    const entries = auditEntriesFor(pending.deviceId);
    const intent = entries.find((entry) => entry.type === "pairing.deny");
    const outcome = entries.find((entry) => entry.type === "outcome");
    assert.equal(outcome.intentId, intent.intentId);
    assert.equal(outcome.outcome, "denied");
    assert.equal(tokens.listDevices().length, 0);
  });

  test("approveDevice failure records aborted and the pending device remains approvable", () => {
    const phone = generateMlkemKeyPair();
    const { qr } = service.mint({ tokenClass: "apk", rights: {} });
    const pending = exchange(qr.pair, phone);
    const code = phoneCodeFor(phone, pending);
    tokens.approveDevice = () => { throw new Error("token storage failed"); };
    assert.throws(() => service.approvePending(pending.deviceId, code), /token storage failed/);
    const entries = auditEntriesFor(pending.deviceId);
    const intent = entries.find((entry) => entry.type === "pairing.approve" && entry.outcome === "intent");
    const outcome = entries.find((entry) => entry.type === "outcome");
    assert.equal(outcome.intentId, intent.intentId);
    assert.equal(outcome.outcome, "aborted");
    assert.equal(tokens.listDevices().length, 1);
    assert.equal(service.pendingCode(pending.deviceId), code);

    delete tokens.approveDevice;
    now += 120_000;
    service.approvePending(pending.deviceId, code);
    const delivered = service.status(pending.receipt);
    assert.equal(delivered.status, "approved");
    assert.ok(tokens.findByToken(delivered.token));
  });

  test("approve intent failure leaves the device unapproved and retryable", () => {
    const phone = generateMlkemKeyPair();
    const { qr } = service.mint({ tokenClass: "apk", rights: {} });
    const pending = exchange(qr.pair, phone);
    const code = phoneCodeFor(phone, pending);
    const failure = new Error("audit intent failed");
    audit.appendIntent = () => { throw failure; };
    assert.throws(() => service.approvePending(pending.deviceId, code), (error) => error === failure);
    assert.equal(tokens.listDevices()[0].approvedAt, null);
    assert.deepEqual(service.status(pending.receipt), { status: "pending" });
    delete audit.appendIntent;
    service.approvePending(pending.deviceId, code);
    assert.equal(service.status(pending.receipt).status, "approved");
  });

  test("real poisoned audit outcome failure deletes the committed device and burns delivery", (t) => {
    const phone = generateMlkemKeyPair();
    const { qr } = service.mint({ tokenClass: "apk", rights: {} });
    const pending = exchange(qr.pair, phone);
    const code = phoneCodeFor(phone, pending);
    const failure = new Error("audit flush failed");
    const approveDevice = tokens.approveDevice.bind(tokens);
    const fsync = fs.fsyncSync;
    tokens.approveDevice = (id) => {
      const result = approveDevice(id);
      let failed = false;
      t.mock.method(fs, "fsyncSync", (...args) => {
        if (!failed) {
          failed = true;
          throw failure;
        }
        return fsync(...args);
      });
      syncBuiltinESMExports();
      return result;
    };
    t.after(() => {
      t.mock.restoreAll();
      syncBuiltinESMExports();
    });
    assert.throws(() => service.approvePending(pending.deviceId, code), (error) => error === failure);
    assert.throws(() => audit.append({ type: "test" }), (error) => error === failure);
    assert.equal(tokens.listDevices().length, 0);
    assert.equal(JSON.parse(readFileSync(join(tempDir, "pairing.json"), "utf8")).deviceId, null);
    assert.throws(() => service.status(pending.receipt), { statusCode: 401 });
    assert.throws(() => service.approvePending(pending.deviceId, code), { statusCode: 404 });
  });

  test("approve outcome failure preserves the original error and retries failed-delivery deletion", () => {
    const phone = generateMlkemKeyPair();
    const { qr } = service.mint({ tokenClass: "apk", rights: {} });
    const pending = exchange(qr.pair, phone);
    const code = phoneCodeFor(phone, pending);
    const failure = new Error("audit storage failed");
    audit.appendOutcome = () => { throw failure; };
    let deletes = 0;
    tokens.deleteDevice = () => {
      deletes++;
      throw new Error("delete failed");
    };
    assert.throws(() => service.approvePending(pending.deviceId, code), (error) => error === failure);
    assert.equal(deletes, 1);
    assert.equal(tokens.listDevices().length, 1);
    assert.equal(JSON.parse(readFileSync(join(tempDir, "pairing.json"), "utf8")).deviceId, pending.deviceId);
    for (const operation of [
      () => service.status(pending.receipt),
      () => service.ack(pending.receipt, "not-delivered"),
      () => service.pendingCode(pending.deviceId),
      () => service.approvePending(pending.deviceId, code),
    ]) {
      assert.throws(operation, /delete failed/);
    }
    assert.equal(deletes, 5);
    delete tokens.deleteDevice;
    service.sweep();
    assert.equal(tokens.listDevices().length, 0);
    assert.throws(() => service.status(pending.receipt), { statusCode: 401 });
  });

  test("failed-delivery deletion resumes on restart after storage becomes available", () => {
    const phone = generateMlkemKeyPair();
    const { qr } = service.mint({ tokenClass: "apk", rights: {} });
    const pending = exchange(qr.pair, phone);
    audit.appendOutcome = () => { throw new Error("audit storage failed"); };
    tokens.deleteDevice = () => { throw new Error("delete failed"); };
    assert.throws(() => service.approvePending(pending.deviceId, phoneCodeFor(phone, pending)), /audit storage failed/);
    restart();
    assert.equal(tokens.listDevices().length, 0);
    assert.throws(() => service.status(pending.receipt), { statusCode: 401 });
  });

  test("failed-delivery marker persistence failure still wipes the secret and never persists a raw token", (t) => {
    const phone = generateMlkemKeyPair();
    const { qr } = service.mint({ tokenClass: "apk", rights: {} });
    const pending = exchange(qr.pair, phone);
    const shared = decapsulateForPrivateKey(phone.privateKeyPkcs8B64, pending.ciphertextB64);
    const code = deriveCorrelationCode(shared);
    const failure = new Error("audit storage failed");
    audit.appendOutcome = () => { throw failure; };
    let rawToken;
    const approveDevice = tokens.approveDevice.bind(tokens);
    tokens.approveDevice = (id) => {
      const result = approveDevice(id);
      rawToken = result.token;
      return result;
    };
    let wiped;
    const fill = Buffer.prototype.fill;
    t.mock.method(Buffer.prototype, "fill", function (...args) {
      if (this.equals(shared) && args[0] === 0) wiped = this;
      return fill.apply(this, args);
    });
    const rename = fs.renameSync;
    t.mock.method(fs, "renameSync", (from, to) => {
      if (to === join(tempDir, "pairing.json")) throw new Error("marker persistence failed");
      return rename(from, to);
    });
    syncBuiltinESMExports();
    t.after(() => {
      t.mock.restoreAll();
      syncBuiltinESMExports();
    });
    assert.throws(() => service.approvePending(pending.deviceId, code), (error) => error === failure);
    assert.equal(tokens.listDevices().length, 0);
    assert.ok(wiped, "the pending shared secret must be wiped despite failed marker persistence");
    assert.ok(wiped.every((byte) => byte === 0));
    assert.throws(() => service.status(pending.receipt), /marker persistence failed/);
    for (const file of ["pairing.json", "pairing.json.tmp", "tokens.json", "audit.jsonl"]) {
      const text = readFileSync(join(tempDir, file), "utf8");
      assert.ok(!text.includes(rawToken) && !text.includes(pending.receipt) && !text.includes(shared.toString("base64url")));
    }
    assert.equal(JSON.parse(readFileSync(join(tempDir, "pairing.json"), "utf8")).deviceId, pending.deviceId);
    t.mock.restoreAll();
    syncBuiltinESMExports();
    restart();
    assert.equal(tokens.listDevices().length, 0);
    assert.throws(() => service.status(pending.receipt), { statusCode: 401 });
  });

  test("outcome logging cannot move the delivery deadline beyond approval time plus 120 seconds", () => {
    const phone = generateMlkemKeyPair();
    const { qr } = service.mint({ tokenClass: "apk", rights: {} });
    const pending = exchange(qr.pair, phone);
    const appendOutcome = audit.appendOutcome.bind(audit);
    audit.appendOutcome = (...args) => {
      now += 120_000;
      return appendOutcome(...args);
    };
    service.approvePending(pending.deviceId, phoneCodeFor(phone, pending));
    assert.throws(() => service.status(pending.receipt), { statusCode: 401 });
    assert.equal(tokens.listDevices().length, 0);
  });

  test("pending expiry deletes the device record", () => {
    const phone = generateMlkemKeyPair();
    const { qr } = service.mint({ tokenClass: "apk", rights: {} });
    const pending = exchange(qr.pair, phone);
    now += 11 * 60 * 1000;
    assert.throws(() => service.status(pending.receipt), PairingError);
    assert.equal(tokens.listDevices().length, 0);
  });

  test("no ack before a delivery; the tenth failed ack burns the device immediately", () => {
    const receipt = approve();
    assert.throws(() => service.ack(receipt, null), PairingError);
    const { token, deliveryId } = service.status(receipt);
    for (let i = 1; i < 10; i++) {
      assert.throws(() => service.ack(receipt, "wrong"), PairingError);
    }
    assert.equal(tokens.listDevices().length, 0);
    assert.equal(tokens.findByToken(token), null);
    assert.throws(() => service.ack(receipt, deliveryId), PairingError);
  });

  test("the tenth ack can succeed and the acked token survives restart", () => {
    const receipt = approve();
    const { token, deliveryId } = service.status(receipt);
    for (let i = 0; i < 9; i++) assert.throws(() => service.ack(receipt, "wrong"), PairingError);
    service.ack(receipt, deliveryId);
    restart();
    now += 600_000;
    service.sweep();
    assert.ok(tokens.findByToken(token));
    assert.throws(() => service.status(receipt), PairingError);
  });

  test("status retries are stable and cannot extend the ack deadline", () => {
    const receipt = approve();
    const delivered = service.status(receipt);
    now += 119_999;
    assert.ok(service.status(receipt).token === delivered.token);
    assert.equal(service.status(receipt).deliveryId, delivered.deliveryId);
    now++;
    assert.throws(() => service.ack(receipt, delivered.deliveryId), PairingError);
    assert.equal(tokens.findByToken(delivered.token), null);
    assert.equal(tokens.listDevices().length, 0);
  });

  test("sweep removes an approved token with or without a poll, capped by pending TTL", () => {
    for (const delay of [0, 550_000]) {
      const receipt = approve(delay);
      if (delay) service.status(receipt);
      now += Math.min(120_000, 600_000 - delay) - 1;
      service.sweep();
      assert.equal(tokens.listDevices().length, 1);
      now++;
      service.sweep();
      assert.equal(tokens.listDevices().length, 0);
      assert.throws(() => service.status(receipt), PairingError);
    }
  });

  test("30 status polls per rolling minute per receipt, independent of ack", () => {
    const receipt = approve();
    for (let i = 0; i < 30; i++) service.status(receipt);
    now += 59_999;
    assert.throws(() => service.status(receipt), { statusCode: 429, retryAfterSeconds: 1 });
    now++;
    const { deliveryId } = service.status(receipt);
    assert.equal(service.ack(receipt, deliveryId).status, "acked");
  });

  test("restart deletes an approved, delivered but unacked token; no plaintext on disk", () => {
    const receipt = approve();
    const { token } = service.status(receipt);
    for (const file of ["pairing.json", "tokens.json"]) {
      const text = readFileSync(join(tempDir, file), "utf8");
      assert.ok(!text.includes(token) && !text.includes(receipt));
    }
    restart();
    assert.equal(tokens.listDevices().length, 0);
    assert.equal(tokens.findByToken(token), null);
    assert.throws(() => service.status(receipt), PairingError);
  });

  test("failed deletion retains the restart marker for cleanup", () => {
    approve();
    tokens.deleteDevice = () => { throw new Error("storage failed"); };
    now += 120_000;
    assert.throws(() => service.sweep(), /storage failed/);
    restart();
    assert.equal(tokens.listDevices().length, 0);
  });

  test("restart discards persisted pending (shared secret is memory-only)", () => {
    const phone = generateMlkemKeyPair();
    const { qr } = service.mint({ tokenClass: "apk", rights: {} });
    const pending = exchange(qr.pair, phone);

    restart();
    assert.equal(tokens.listDevices().length, 0);
    assert.throws(() => service.status(pending.receipt), PairingError);
  });

  test("restart removes a pending device created before its pairing marker was saved", () => {
    tokens.createPendingDevice({
      tokenClass: "apk",
      rights: {},
      name: "Test phone",
      expiresAt: new Date(now + 600_000).toISOString(),
    });
    restart();
    assert.equal(tokens.listDevices().length, 0);
  });
});
