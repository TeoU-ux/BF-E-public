import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { appendFileSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { test } from "node:test";
import { AuditLog } from "../dist/audit-log.js";
import { DeviceTokenStore } from "../dist/device-tokens.js";
import { generateMlkemKeyPair } from "../dist/pairing-crypto.js";
import { PairingService } from "../dist/pairing.js";
import { SECURITY_STORE_FILE, SecurityStore } from "../dist/security-store.js";

const ROTATION_BYTES = 20_000_000;
const FLOOD_FILE = "audit-unauth.jsonl";

function fixture(t) {
  const base = join(tmpdir(), "opencode");
  mkdirSync(base, { recursive: true });
  const stateDir = mkdtempSync(join(base, "bfe-log-retention-"));
  t.after(() => rmSync(stateDir, { recursive: true, force: true, maxRetries: 3 }));
  return { stateDir, pepper: randomBytes(32) };
}

function pairingService(opts) {
  const tokens = new DeviceTokenStore(opts);
  tokens.load();
  const pairing = new PairingService({ ...opts, tokenStore: tokens,
    serverInfo: { serverId: "11111111-1111-4111-8111-111111111111", url: "https://127.0.0.1:4700", fp: null } });
  return { tokens, pairing };
}

function exchangeInput(pairingToken) {
  return { pairingToken, deviceName: "Synthetic canary device",
    ephemeralPublicKeyB64: generateMlkemKeyPair().publicKeySpkiB64 };
}

function credentialScanner(values) {
  const forms = values.flatMap((value) => {
    assert.ok(typeof value === "string" && value.length >= 32);
    const encoded = [...Buffer.from(value)].map((byte) => `%${byte.toString(16).padStart(2, "0").toUpperCase()}`).join("");
    return [...new Set([value, encodeURIComponent(value), encoded, encoded.toLowerCase()])];
  });
  const leaks = (text) => forms.some((form) => text.includes(form));
  assert.equal(leaks("negative scanner control"), false);
  for (const form of forms) assert.equal(leaks(`in-memory control: ${form}`), true);
  return leaks;
}

test("reopened SQLite authority audit rows exclude real synthetic pairing credentials and private verifiers", (t) => {
  const opts = fixture(t);
  let store;
  let stage = "create authority and mint";
  try {
    store = SecurityStore.createFresh(opts);
    const { pairing, tokens } = pairingService({ ...opts, securityStore: store });
    const { qr: { pair } } = pairing.mint({ tokenClass: "apk", rights: {} });
    const { secretHmac } = store.snapshot().outstanding;

    stage = "consume secret, approve and deliver";
    const { deviceId, receipt } = pairing.exchange(exchangeInput(pair));
    const { receiptHmac } = store.snapshot().pending;
    pairing.approvePending(deviceId, pairing.pendingCode(deviceId));
    const { token, deliveryId, status } = pairing.status(receipt);
    assert.equal(status, "approved");

    stage = "private verifier and public device controls";
    const { tokenHmac } = store.snapshot().devices.find((device) => device.deviceId === deviceId);
    for (const verifier of [secretHmac, receiptHmac, tokenHmac]) assert.ok(/^[a-f0-9]{64}$/.test(verifier));
    assert.ok(store.authorize({ tokenHmac, deviceId })?.device.deviceId === deviceId);
    const authorized = tokens.findByToken(token);
    assert.ok(authorized?.deviceId === deviceId && !Object.hasOwn(authorized, "tokenHmac"));

    stage = "acknowledgment and committed revocation";
    assert.equal(pairing.ack(receipt, deliveryId).status, "acked");
    assert.equal(store.snapshot().pending, null);
    tokens.revokeDevice(deviceId);
    assert.equal(tokens.findByToken(token), null);
    store.close();

    stage = "verified reopen and persisted revocation";
    store = SecurityStore.openExisting(opts);
    const revoked = store.snapshot().devices.find((device) => device.deviceId === deviceId);
    assert.ok(revoked?.revokedAt && revoked.tokenHmac === null);
    assert.equal(store.authorize({ tokenHmac, deviceId }), null);

    stage = "authenticated intent and commit controls";
    const rows = store.auditRecords();
    const expected = ["pairing.replace", "pairing.consume", "pairing.approve", "device.activity", "pairing.ack", "device.revoke"];
    assert.equal(rows.length, 2 * expected.length);
    for (const [index, type] of expected.entries()) {
      const intent = rows[2 * index];
      const decision = rows[2 * index + 1];
      assert.ok(intent.type === type && intent.outcome === "intent" &&
        decision.type === "outcome" && decision.outcome === "committed" && decision.intentId === intent.intentId);
    }

    stage = "authenticated SQLite audit row canary scan";
    const leaks = credentialScanner([pair, receipt, token, deliveryId, secretHmac, receiptHmac, tokenHmac]);
    assert.ok(rows.every((row) => !leaks(JSON.stringify(row))));

    stage = "duplicate-field scanner control";
    const duplicate = `{"reason":${JSON.stringify(pair)},"reason":"overwritten"}`;
    assert.ok(leaks(duplicate) && !leaks(JSON.stringify(JSON.parse(duplicate))));

    stage = "read-only scan of original persisted audit strings";
    // Both authority handles are closed before inspecting the quiescent fixture.
    store.close();
    store = undefined;
    const db = new DatabaseSync(join(opts.stateDir, "authority", SECURITY_STORE_FILE), { readOnly: true });
    try {
      const persisted = db.prepare("SELECT record FROM audit ORDER BY seq").all();
      assert.equal(persisted.length, 2 * expected.length);
      assert.ok(persisted.every(({ record }) => typeof record === "string" && !leaks(record)));
    } finally {
      db.close();
    }
    t.diagnostic(`Scanned ${rows.length} authenticated SQLite audit rows and their original persisted strings.`);
  } catch {
    assert.fail(`SQLite audit canary failed at ${stage}; credential and row contents withheld.`);
  } finally {
    store?.close();
  }
});

test("ordinary JSONL append rotates both streams and retains authenticated, credential-free evidence", (t) => {
  const opts = fixture(t);
  let stage = "legacy pairing and pre-rotation replay denial";
  try {
    const audit = new AuditLog(opts);
    let now = Date.now();
    const { pairing, tokens } = pairingService({ ...opts, audit, now: () => now });
    const { qr: { pair } } = pairing.mint({ tokenClass: "apk", rights: {} });
    const input = exchangeInput(pair);
    const { deviceId, receipt } = pairing.exchange(input);
    assert.throws(() => pairing.exchange(input), { code: "PAIRING_INVALID" });

    stage = "production rotation threshold and post-rotation pairing events";
    // Whitespace fills each segment without adding unsigned records.
    for (const path of [audit.path, join(opts.stateDir, FLOOD_FILE)]) {
      const padding = Buffer.alloc(ROTATION_BYTES - lstatSync(path).size, 0x20);
      padding[padding.length - 1] = 0x0a;
      appendFileSync(path, padding);
    }
    now += 60_000;
    assert.throws(() => pairing.exchange(input), { code: "PAIRING_INVALID" });
    pairing.approvePending(deviceId, pairing.pendingCode(deviceId));
    const { token, deliveryId, status } = pairing.status(receipt);
    assert.equal(status, "approved");
    assert.equal(pairing.ack(receipt, deliveryId).status, "acked");
    assert.ok(tokens.findByToken(token)?.deviceId === deviceId);

    stage = "retained segments and credential scan";
    const files = readdirSync(opts.stateDir).filter((name) => /^audit(?:-unauth)?\.jsonl(?:\.|$)/.test(name)).sort();
    assert.deepEqual(files, [FLOOD_FILE, `${FLOOD_FILE}.1`, "audit.jsonl", "audit.jsonl.1"]);
    const leaks = credentialScanner([pair, receipt, token, deliveryId]);
    const records = new Map(files.map((name) => {
      const path = join(opts.stateDir, name);
      const stat = lstatSync(path);
      assert.ok(stat.isFile() && stat.nlink === 1 && stat.size <= ROTATION_BYTES);
      assert.equal(stat.size === ROTATION_BYTES, name.endsWith(".1"));
      const text = readFileSync(path, "utf8");
      assert.equal(leaks(text), false);
      return [name, text.trim().split("\n").map((line) => JSON.parse(line))];
    }));

    stage = "pre/post rotation event and full-chain controls";
    const archived = records.get("audit.jsonl.1");
    const active = records.get("audit.jsonl");
    assert.ok(archived.some((row) => row.type === "pairing.exchange" && row.deviceId === deviceId && row.outcome === "ok"));
    assert.ok(active.some((row) => row.type === "pairing.ack" && row.deviceId === deviceId && row.outcome === "ok"));
    for (const name of ["audit.jsonl", FLOOD_FILE]) {
      const marker = records.get(name)[0];
      assert.ok(marker.type === "audit.overflow" && marker.outcome === "rotated" &&
        marker.rotationVersion === 1 && marker.rotationPruned === false &&
        marker.seq === records.get(`${name}.1`).at(-1).seq + 1);
    }
    for (const name of [FLOOD_FILE, `${FLOOD_FILE}.1`]) {
      assert.ok(records.get(name).some((row) => row.type === "pairing.exchange" &&
        row.outcome === "denied" && row.reason === "credentials" && row.srcClass === "direct"));
    }
    const count = [...records.values()].reduce((sum, rows) => sum + rows.length, 0);
    assert.deepEqual(new AuditLog(opts).verifyChain(), { ok: true, count });
    t.diagnostic(`Scanned ${files.length} retained JSONL segments; both chains verify (${count} records).`);
  } catch {
    assert.fail(`JSONL rotation canary failed at ${stage}; credential and segment contents withheld.`);
  }
});
