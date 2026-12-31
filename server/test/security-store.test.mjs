import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { spawnSync } from "node:child_process";
import { createHmac } from "node:crypto";
import { deriveAuditKey, recordMac, AUDIT_FILE_NAME } from "../dist/audit-log.js";
import { SecurityStore, SECURITY_STORE_FILE, SECURITY_STORE_LIMITS } from "../dist/security-store.js";

const pepper = Buffer.alloc(32, 71);
const hash = (n) => n.toString(16).padStart(64, "0");
function fixture(t, options = {}) {
  const base = join(tmpdir(), "opencode");
  mkdirSync(base, { recursive: true });
  const stateDir = mkdtempSync(join(base, "bfe-authority-"));
  let now = Date.parse("2026-12-23T12:00:00.000Z");
  const opts = { stateDir, pepper, now: () => now, ...options };
  const store = SecurityStore.createFresh(opts);
  t.after(() => { store.close(); rmSync(stateDir, { recursive: true, force: true }); });
  return { store, opts, stateDir, advance: (ms) => { now += ms; } };
}
const root = { id: "root1", canonicalPath: "C:\\synthetic", label: "Synthetic", identity: "volume:file", writable: true };
const rights = { root1: { read: true, edit: true } };
function pending(store) {
  store.execute({ type: "root.register", root });
  store.execute({ type: "pairing.replace", outstanding: { secretHmac: hash(1), expiresAt: Date.parse("2026-12-23T12:02:00.000Z"), tokenClass: "apk", rights, attempts: 0, nextAttemptAt: 0 } });
  store.execute({ type: "pairing.consume", secretHmac: hash(1), pending: { pendingId: "pending1", deviceId: "device1", receiptHmac: hash(2), expiresAt: Date.parse("2026-12-23T12:10:00.000Z"), deliveryExpiresAt: null }, device: { deviceId: "device1", name: "Synthetic", tokenClass: "apk", createdAt: "2026-12-23T12:00:00.000Z", expiresAt: "2027-01-01T00:00:00.000Z", approvedAt: null, tokenHmac: null, issuedSecurityEpoch: null, issuedRightsEpoch: null, rights, revokedAt: null, lastUsedAt: null } });
}
function approve(store) {
  return store.execute({ type: "pairing.approve", pendingId: "pending1", tokenHmac: hash(3), deliveryExpiresAt: Date.parse("2026-12-23T12:02:00.000Z") });
}
function freshDestination(t, stateDir, name = "restored") {
  const destination = join(stateDir, name);
  mkdirSync(destination);
  t.after(() => rmSync(destination, { recursive: true, force: true }));
  return destination;
}
function fixtureCanonical(value) {
  if (Array.isArray(value)) return `[${value.map(fixtureCanonical).join(",")}]`;
  if (value && typeof value === "object") return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${fixtureCanonical(value[key])}`).join(",")}}`;
  return JSON.stringify(value);
}
const fixtureMac = (domain, value) => createHmac("sha256", pepper).update(`${domain}\n${fixtureCanonical(value)}`).digest("hex");
function resealSnapshot(value) {
  const { mac: _ignored, ...base } = value;
  return Buffer.from(JSON.stringify({ ...base, mac: fixtureMac("offline-snapshot", base) }));
}
test("offline export preserves every source byte; sanitized restore verifies history and rejects old authority", (t) => {
  const { store, opts, stateDir } = fixture(t);
  pending(store); approve(store);
  const oldTicket = store.newOperation();
  const before = store.snapshot();
  store.close();
  const dir = join(stateDir, "authority");
  const inventory = () => Object.fromEntries(readdirSync(dir).map((name) => [name, readFileSync(join(dir, name))]));
  const bytes = inventory();
  const snapshot = SecurityStore.exportOfflineSnapshot(opts);
  assert.ok(snapshot instanceof Uint8Array);
  assert.deepEqual(inventory(), bytes);
  const stateDir2 = freshDestination(t, stateDir);
  const restored = SecurityStore.restoreSanitizedSnapshot({ ...opts, stateDir: stateDir2, snapshot });
  let metadata;
  try {
    const state = restored.snapshot();
    metadata = state.metadata;
    assert.notEqual(metadata.lineage, before.metadata.lineage);
    assert.equal(metadata.revision, 0);
    assert.ok(metadata.securityEpoch > before.metadata.securityEpoch);
    assert.ok(metadata.rightsEpoch > before.metadata.rightsEpoch);
    assert.deepEqual(state.devices, []);
    assert.deepEqual(state.roots, []);
    assert.equal(state.outstanding, null);
    assert.equal(state.pending, null);
    assert.equal(restored.authorize({ tokenHmac: hash(3) }), null);
    assert.equal(restored.readDelivery("pending1", hash(2)), null);
    assert.throws(() => restored.execute({ type: "rights.advance" }, oldTicket), { code: "OPERATION_INVALID" });
    assert.equal(restored.auditRecords()[0].type, "restore.anchor");
    restored.execute({ type: "rights.advance" });
  } finally { restored.close(); }
  const reopened = SecurityStore.openExisting({ ...opts, stateDir: stateDir2 });
  try { assert.equal(reopened.snapshot().metadata.rightsEpoch, metadata.rightsEpoch + 1); }
  finally { reopened.close(); }
  assert.deepEqual(inventory(), bytes);
});
test("offline export refuses all sidecars without recovery or source mutation", (t) => {
  const { store, opts, stateDir } = fixture(t); store.close();
  const dir = join(stateDir, "authority");
  for (const suffix of ["-journal", "-wal", "-shm"]) {
    const path = join(dir, `${SECURITY_STORE_FILE}${suffix}`);
    writeFileSync(path, "synthetic-sidecar");
    const before = Object.fromEntries(readdirSync(dir).map((name) => [name, readFileSync(join(dir, name))]));
    assert.throws(() => SecurityStore.exportOfflineSnapshot(opts), { code: "IDENTITY" });
    assert.deepEqual(Object.fromEntries(readdirSync(dir).map((name) => [name, readFileSync(join(dir, name))])), before);
    rmSync(path);
  }
});
test("offline export refuses authenticated unresolved intent without recovering it", (t) => {
  let fault = false;
  const { store, opts, stateDir } = fixture(t, { testFault: (point) => {
    if (fault && point === "intent.committed") throw Error("synthetic");
  } });
  pending(store); fault = true;
  assert.throws(() => approve(store), { code: "UNCERTAIN" });
  store.close();
  const path = join(stateDir, "authority", SECURITY_STORE_FILE);
  const before = readFileSync(path);
  assert.throws(() => SecurityStore.exportOfflineSnapshot(opts), { code: "NOT_READY" });
  assert.deepEqual(readFileSync(path), before);
});
test("snapshot corruption, history drops, foreign format, wrong pepper and oversize fail before destination creation", (t) => {
  const { store, opts, stateDir } = fixture(t); pending(store); approve(store); store.close();
  const snapshot = SecurityStore.exportOfflineSnapshot(opts);
  const decoded = JSON.parse(Buffer.from(snapshot).toString());
  const corrupt = structuredClone(decoded);
  corrupt.segments[0].records.pop();
  const variants = [
    Buffer.from("not-json"), Buffer.from(JSON.stringify(corrupt)),
    Buffer.from(JSON.stringify({ ...decoded, segments: [] })),
    Buffer.from(JSON.stringify({ ...decoded, format: "foreign" })),
    Buffer.alloc(SECURITY_STORE_LIMITS.maxSnapshotBytes + 1),
  ];
  for (const [i, bytes] of variants.entries()) {
    const destination = freshDestination(t, stateDir, `invalid${i}`);
    assert.throws(() => SecurityStore.restoreSanitizedSnapshot({ ...opts, stateDir: destination, snapshot: bytes }));
    assert.deepEqual(readdirSync(destination), []);
  }
  const destination = freshDestination(t, stateDir, "wrong-pepper");
  assert.throws(() => SecurityStore.restoreSanitizedSnapshot({ ...opts, stateDir: destination, pepper: Buffer.alloc(32, 99), snapshot }), { code: "INTEGRITY" });
  assert.deepEqual(readdirSync(destination), []);
});
test("repeated restore uses bounded flat history and every reopened anchor is verified", (t) => {
  const { store, opts, stateDir } = fixture(t); pending(store); approve(store); store.close();
  let snapshot = SecurityStore.exportOfflineSnapshot(opts);
  let finalDirectory;
  for (let i = 0; i < 3; i++) {
    const destination = freshDestination(t, stateDir, `generation${i}`);
    const restored = SecurityStore.restoreSanitizedSnapshot({ ...opts, stateDir: destination, snapshot });
    try { assert.equal(restored.snapshot().metadata.securityEpoch, i + 2); }
    finally { restored.close(); }
    snapshot = SecurityStore.exportOfflineSnapshot({ ...opts, stateDir: destination });
    const decoded = JSON.parse(Buffer.from(snapshot).toString());
    assert.equal(decoded.segments.length, i + 2);
    assert.ok(decoded.segments.every((segment) => !("segments" in segment)));
    finalDirectory = destination;
  }
  const db = new DatabaseSync(join(finalDirectory, "authority", SECURITY_STORE_FILE));
  try { db.exec("UPDATE restore_history SET record=json_set(record,'$.anchor.initialState.metadata.securityEpoch',1)"); }
  finally { db.close(); }
  assert.throws(() => SecurityStore.openExisting({ ...opts, stateDir: finalDirectory }), { code: "INTEGRITY" });
});
test("authenticated malformed snapshot evidence is independently verified, not trusted as a signed blob", (t) => {
  const { store, opts, stateDir } = fixture(t); pending(store); approve(store); store.close();
  const original = JSON.parse(Buffer.from(SecurityStore.exportOfflineSnapshot(opts)).toString());
  const changes = [
    (s) => { s.segments[0].records.pop(); },
    (s) => { s.segments[0].operations.pop(); },
    (s) => { s.segments[0].state.devices[0].rights = {}; },
    (s) => { s.segments[0].operations[0].command = '{"type":"rights.advance","extra":"untrusted"}'; },
    (s) => { s.segments[0].state.metadata.lineage = "foreign-lineage"; },
    (s) => { s.segments[0].state.pending.deviceId = "missing"; },
  ];
  for (const [i, change] of changes.entries()) {
    const snapshot = structuredClone(original); change(snapshot);
    const destination = freshDestination(t, stateDir, `signed-invalid${i}`);
    assert.throws(() => SecurityStore.restoreSanitizedSnapshot({ ...opts, stateDir: destination, snapshot: resealSnapshot(snapshot) }), { code: "INTEGRITY" });
    assert.deepEqual(readdirSync(destination), []);
  }
});
test("restore rejects authenticated epoch overflow before destination creation", (t) => {
  const { store, opts, stateDir } = fixture(t);
  pending(store); approve(store);
  const state = store.snapshot(); store.close();
  state.metadata.securityEpoch = Number.MAX_SAFE_INTEGER;
  state.metadata.rightsEpoch = Number.MAX_SAFE_INTEGER;
  const db = new DatabaseSync(join(stateDir, "authority", SECURITY_STORE_FILE));
  try {
    db.prepare("UPDATE metadata SET security_epoch=?,rights_epoch=?").run(Number.MAX_SAFE_INTEGER, Number.MAX_SAFE_INTEGER);
    const row = db.prepare("SELECT seq,record FROM audit ORDER BY seq DESC LIMIT 1").get();
    const record = JSON.parse(row.record);
    record.reason = fixtureMac("state", state);
    record.mac = recordMac(deriveAuditKey(pepper, AUDIT_FILE_NAME), record);
    db.prepare("UPDATE audit SET record=? WHERE seq=?").run(JSON.stringify(record), row.seq);
  } finally { db.close(); }
  const snapshot = SecurityStore.exportOfflineSnapshot(opts);
  const destination = freshDestination(t, stateDir, "overflow");
  assert.throws(() => SecurityStore.restoreSanitizedSnapshot({ ...opts, stateDir: destination, snapshot }), { code: "CAPACITY" });
  assert.deepEqual(readdirSync(destination), []);
});
for (const mutation of ["UPDATE audit SET record=json_set(record,'$.reason','corrupt') WHERE seq=1",
  "CREATE TABLE foreign_table(value TEXT) STRICT", "PRAGMA application_id=42"]) {
test("offline export refuses foreign identity/schema and corrupted audit without changing source", (t) => {
  const { store, opts, stateDir } = fixture(t); pending(store); approve(store); store.close();
  const path = join(stateDir, "authority", SECURITY_STORE_FILE);
  const db = new DatabaseSync(path);
  try { db.exec(mutation); }
  finally { db.close(); }
  const before = readFileSync(path);
  assert.throws(() => SecurityStore.exportOfflineSnapshot(opts), { code: mutation.startsWith("PRAGMA") ? "IDENTITY" : "INTEGRITY" });
  assert.deepEqual(readFileSync(path), before);
});
}
for (const change of [
  (history) => { history.segments[0].records.pop(); },
  (history) => { history.segments.shift(); },
  (history) => { history.anchor.source.revision++; },
  (history) => { history.anchor.mac = hash(99); },
]) {
  test("reopen independently refuses inert history deletion or restore-anchor tampering", (t) => {
    const { store, opts, stateDir } = fixture(t); pending(store); approve(store); store.close();
    const destination = freshDestination(t, stateDir);
    const restored = SecurityStore.restoreSanitizedSnapshot({ ...opts, stateDir: destination, snapshot: SecurityStore.exportOfflineSnapshot(opts) });
    restored.close();
    const path = join(destination, "authority", SECURITY_STORE_FILE);
    const db = new DatabaseSync(path);
    try {
      const history = JSON.parse(db.prepare("SELECT record FROM restore_history").get().record);
      change(history);
      db.prepare("UPDATE restore_history SET record=?").run(JSON.stringify(history));
    } finally { db.close(); }
    const before = readFileSync(path);
    assert.throws(() => SecurityStore.openExisting({ ...opts, stateDir: destination }));
    assert.deepEqual(readFileSync(path), before);
  });
}
test("flat restore generations stop at the frozen cap without truncating prior evidence", (t) => {
  const { store, opts, stateDir } = fixture(t); store.close();
  let snapshot = SecurityStore.exportOfflineSnapshot(opts);
  for (let i = 1; i < SECURITY_STORE_LIMITS.maxHistorySegments; i++) {
    const destination = freshDestination(t, stateDir, `cap${i}`);
    const restored = SecurityStore.restoreSanitizedSnapshot({ ...opts, stateDir: destination, snapshot });
    restored.close();
    snapshot = SecurityStore.exportOfflineSnapshot({ ...opts, stateDir: destination });
    assert.equal(JSON.parse(Buffer.from(snapshot).toString()).segments.length, i + 1);
  }
  const refused = freshDestination(t, stateDir, "cap-refused");
  assert.throws(() => SecurityStore.restoreSanitizedSnapshot({ ...opts, stateDir: refused, snapshot }), { code: "CAPACITY" });
  assert.deepEqual(readdirSync(refused), []);
});
for (const point of ["intent.committed", "decision.committed"]) {
  test(`restored lineage uncertainty at ${point} preserves verified restore anchor on recovery`, (t) => {
    const { store, opts, stateDir } = fixture(t); pending(store); approve(store); store.close();
    const destination = freshDestination(t, stateDir);
    const restored = SecurityStore.restoreSanitizedSnapshot({ ...opts, stateDir: destination, snapshot: SecurityStore.exportOfflineSnapshot(opts) });
    const metadata = restored.snapshot().metadata;
    restored.close();
    const failing = SecurityStore.openExisting({ ...opts, stateDir: destination, testFault: (event) => {
      if (event === point) throw Error("synthetic-restored-uncertainty");
    } });
    try {
      assert.throws(() => failing.execute({ type: "rights.advance" }), { code: "UNCERTAIN" });
      assert.throws(() => failing.authorize({ tokenHmac: hash(3) }), { code: "NOT_READY" });
    } finally { failing.close(); }
    const reopened = SecurityStore.openExisting({ ...opts, stateDir: destination });
    try {
      assert.equal(reopened.auditRecords()[0].type, "restore.anchor");
      assert.equal(reopened.auditRecords().at(-1).outcome, point === "decision.committed" ? "committed" : "aborted");
      assert.equal(reopened.snapshot().metadata.rightsEpoch, metadata.rightsEpoch + (point === "decision.committed" ? 1 : 0));
      assert.equal(reopened.authorize({ tokenHmac: hash(3) }), null);
    } finally { reopened.close(); }
  });
}
test("compound consume, approval, ack, revoke and root epoch are authoritative", (t) => {
  const { store, opts } = fixture(t);
  pending(store);
  assert.equal(store.authorize({ tokenHmac: hash(3) }), null);
  approve(store);
  assert.equal(store.authorize({ tokenHmac: hash(3) }).device.deviceId, "device1");
  assert.equal(store.readDelivery("pending1", hash(2)).deviceId, "device1");
  store.execute({ type: "pairing.ack", pendingId: "pending1", receiptHmac: hash(2) });
  assert.equal(store.readDelivery("pending1", hash(2)), null);
  const before = store.snapshot().metadata.rightsEpoch;
  store.execute({ type: "root.register", root: { ...root, id: "root2", canonicalPath: "C:\\other" } });
  assert.equal(store.snapshot().metadata.rightsEpoch, before + 1);
  store.execute({ type: "device.revoke", deviceId: "device1" });
  assert.equal(store.authorize({ tokenHmac: hash(3) }), null);
  store.close();
  const reopened = SecurityStore.openExisting(opts);
  try { assert.equal(reopened.authorize({ tokenHmac: hash(3) }), null); } finally { reopened.close(); }
});
test("exactly-once retries, conflict, lineage, expiry before cache and capacity", (t) => {
  const { store, opts, advance } = fixture(t, { maxOperations: 2 });
  const operation = store.newOperation();
  const command = { type: "root.register", root };
  const result = store.execute(command, operation);
  assert.deepEqual(store.execute(command, operation), result);
  assert.throws(() => store.execute({ ...command, root: { ...root, label: "changed" } }, operation), { code: "CONFLICT" });
  assert.throws(() => store.execute(command, { ...operation, lineage: "other" }), { code: "OPERATION_INVALID" });
  advance(60_001);
  assert.throws(() => store.execute(command, operation), { code: "OPERATION_EXPIRED" });
  store.execute({ type: "root.register", root: { ...root, id: "root2", canonicalPath: "C:\\second" } });
  assert.throws(() => store.execute(command), { code: "CAPACITY" });
  store.close();
  const reopened = SecurityStore.openExisting(opts);
  try { assert.equal(reopened.snapshot().roots.length, 2); } finally { reopened.close(); }
});
test("intent boundary blocks authorization; reopen explicitly aborts verified intent", (t) => {
  let fault = false;
  const { store, opts } = fixture(t, { testFault: (point) => { if (fault && point === "intent.committed") throw Error("synthetic"); } });
  pending(store);
  fault = true;
  assert.throws(() => approve(store), { code: "UNCERTAIN" });
  assert.throws(() => store.authorize({ tokenHmac: hash(3) }), { code: "NOT_READY" });
  assert.throws(() => store.readDelivery("pending1", hash(2)), { code: "NOT_READY" });
  store.close();
  const reopened = SecurityStore.openExisting({ ...opts, testFault: undefined });
  try {
    assert.equal(reopened.authorize({ tokenHmac: hash(3) }), null);
    assert.equal(reopened.auditRecords().at(-1).outcome, "aborted");
  } finally { reopened.close(); }
});
test("postcommit uncertainty never becomes fake abort", (t) => {
  let fault = false;
  const { store, opts } = fixture(t, { testFault: (point) => { if (fault && point === "decision.committed") throw Error("synthetic"); } });
  pending(store); fault = true;
  assert.throws(() => approve(store), { code: "UNCERTAIN" });
  assert.throws(() => store.authorize({ tokenHmac: hash(3) }), { code: "NOT_READY" });
  store.close();
  const reopened = SecurityStore.openExisting({ ...opts, testFault: undefined });
  try {
    assert.equal(reopened.authorize({ tokenHmac: hash(3) }).device.deviceId, "device1");
    assert.equal(reopened.auditRecords().at(-1).outcome, "committed");
  } finally { reopened.close(); }
});
test("redacted audit and closed command schema reject raw secret fields", (t) => {
  const { store, stateDir } = fixture(t);
  pending(store); approve(store);
  const canary = "RAW-CREDENTIAL-CANARY-never-persist";
  for (const field of ["token", "receipt", "pair", "sharedSecret", "code", "rawToken"]) {
    assert.throws(() => store.execute({ type: "device.revoke", deviceId: "device1", [field]: canary }), { code: "VALIDATION" });
  }
  const audit = JSON.stringify(store.auditRecords());
  for (const secret of [hash(1), hash(2), hash(3), root.canonicalPath, "Synthetic"]) assert.ok(!audit.includes(secret));
  for (const file of readdirSync(join(stateDir, "authority"))) assert.ok(!readFileSync(join(stateDir, "authority", file)).includes(Buffer.from(canary)));
});
test("live WAL/SHM foreign refusal is byte-preserving", (t) => {
  const { store, opts, stateDir } = fixture(t); store.close();
  const dir = join(stateDir, "authority");
  const db = new DatabaseSync(join(dir, SECURITY_STORE_FILE));
  try {
    db.exec("PRAGMA journal_mode=WAL; CREATE TABLE foreign_data(value TEXT); INSERT INTO foreign_data VALUES('synthetic')");
    const snapshot = () => Object.fromEntries(readdirSync(dir).map((name) => [name, readFileSync(join(dir, name))]));
    const before = snapshot();
    assert.throws(() => SecurityStore.openExisting(opts), { code: "IDENTITY" });
    assert.deepEqual(snapshot(), before);
  } finally { db.close(); }
});
test("fresh mode refuses legacy active or ambiguous files without creating authority", (t) => {
  const { stateDir, opts } = fixture(t);
  for (const [file, value] of [["tokens.json", { devices: [] }], ["pairing.json", { outstanding: null }], ["config.json", { roots: [] }]]) {
    const child = join(stateDir, file.replace(".", "-")); mkdirSync(child);
    writeFileSync(join(child, file), JSON.stringify(value));
    assert.throws(() => SecurityStore.createFresh({ ...opts, stateDir: child }), { code: "NOT_FRESH" });
    assert.deepEqual(readdirSync(child), [file]);
  }
});
test("browser approval caps TTL and cannot acquire edit rights; ack leaves active device", (t) => {
  const { store, opts } = fixture(t);
  pending(store);
  const previous = store.snapshot();
  store.execute({ type: "pairing.deny", pendingId: "pending1" });
  store.execute({ type: "pairing.replace", outstanding: { secretHmac: hash(4), expiresAt: Date.parse("2026-12-23T12:02:00.000Z"), tokenClass: "browser", rights: { root1: { read: true, edit: false } }, attempts: 0, nextAttemptAt: 0 } });
  store.execute({ type: "pairing.consume", secretHmac: hash(4), pending: { ...previous.pending, pendingId: "browser" }, device: { ...previous.devices[0], tokenClass: "browser", rights: { root1: { read: true, edit: false } } } });
  store.execute({ type: "pairing.approve", pendingId: "browser", tokenHmac: hash(5), deliveryExpiresAt: Date.parse("2026-12-23T12:02:00.000Z") });
  assert.equal(store.authorize({ tokenHmac: hash(5) }).device.expiresAt, "2026-12-24T00:00:00.000Z");
  assert.throws(() => store.execute({ type: "device.rights", deviceId: "device1", rights }), { code: "PRECONDITION" });
  store.execute({ type: "pairing.ack", pendingId: "browser", receiptHmac: hash(2) });
  store.close();
  const reopened = SecurityStore.openExisting(opts);
  try {
    assert.ok(reopened.authorize({ tokenHmac: hash(5) }));
    assert.equal(reopened.readDelivery("browser", hash(2)), null);
  } finally { reopened.close(); }
});
test("optional undefined fields canonicalize safely across retry and reopen", (t) => {
  const { store, opts } = fixture(t);
  pending(store); approve(store);
  const command = { type: "device.activity", deviceId: "device1", lastUsedAt: "2026-12-23T12:00:00.000Z", lastUsedIp: undefined };
  const operation = store.newOperation();
  const result = store.execute(command, operation);
  assert.deepEqual(store.execute({ type: "device.activity", deviceId: "device1", lastUsedAt: "2026-12-23T12:00:00.000Z" }, operation), result);
  store.close();
  const reopened = SecurityStore.openExisting(opts);
  try { assert.deepEqual(reopened.execute(command, operation), result); } finally { reopened.close(); }
});
test("postcommit caller block latches authorization and delivery until verified reopen", (t) => {
  const { store, opts } = fixture(t);
  pending(store); approve(store);
  store.block();
  store.block();
  assert.throws(() => store.authorize({ tokenHmac: hash(3) }), { code: "NOT_READY" });
  assert.throws(() => store.readDelivery("pending1", hash(2)), { code: "NOT_READY" });
  assert.throws(() => store.newOperation(), { code: "NOT_READY" });
  assert.throws(() => store.snapshot(), { code: "NOT_READY" });
  store.close();
  const reopened = SecurityStore.openExisting(opts);
  try {
    assert.ok(reopened.authorize({ tokenHmac: hash(3) }));
    assert.ok(reopened.readDelivery("pending1", hash(2)));
    assert.equal(reopened.auditRecords().at(-1).outcome, "committed");
  } finally { reopened.close(); }
});
test("returning from a committed operation cannot clear an explicit block", (t) => {
  let observed;
  const { store } = fixture(t, { testFault: (point) => {
    if (point === "decision.committed") observed?.block();
  } });
  pending(store);
  observed = store;
  assert.equal(approve(store).outcome, "committed");
  assert.throws(() => store.authorize({ tokenHmac: hash(3) }), { code: "NOT_READY" });
});
test("rights.advance rolls authoritative epoch once and makes cached epoch stale", (t) => {
  const { store, opts } = fixture(t);
  pending(store); approve(store);
  const before = store.authorize({ tokenHmac: hash(3) });
  const ticket = store.newOperation();
  const command = { type: "rights.advance" };
  const decision = store.execute(command, ticket);
  assert.deepEqual(store.execute(command, ticket), decision);
  const after = store.authorize({ tokenHmac: hash(3) });
  assert.equal(after.metadata.rightsEpoch, before.metadata.rightsEpoch + 1);
  assert.equal(after.device.issuedRightsEpoch, before.device.issuedRightsEpoch);
  assert.notEqual(after.metadata.rightsEpoch, before.metadata.rightsEpoch);
  assert.equal(store.auditRecords().filter((r) => r.intentId === ticket.id).length, 2);
  store.close();
  const reopened = SecurityStore.openExisting(opts);
  try { assert.equal(reopened.snapshot().metadata.rightsEpoch, after.metadata.rightsEpoch); } finally { reopened.close(); }
});
for (const approved of [false, true]) {
  test(`device.delete atomically removes ${approved ? "approved" : "pending"} device and marker; absent is idempotent`, (t) => {
    const { store, opts } = fixture(t);
    pending(store); if (approved) approve(store);
    const ticket = store.newOperation();
    const command = { type: "device.delete", deviceId: "device1" };
    const decision = store.execute(command, ticket);
    assert.deepEqual(store.execute(command, ticket), decision);
    assert.equal(store.snapshot().pending, null);
    assert.equal(store.snapshot().devices.length, 0);
    assert.equal(store.authorize({ tokenHmac: hash(3) }), null);
    assert.equal(store.auditRecords().filter((r) => r.intentId === ticket.id).length, 2);
    assert.equal(store.execute(command).outcome, "committed");
    store.close();
    const reopened = SecurityStore.openExisting(opts);
    try { assert.equal(reopened.snapshot().devices.length, 0); } finally { reopened.close(); }
  });
}
test("pairing.cancelOutstanding binds the burned secret and cannot cancel a later mint", (t) => {
  const { store, opts } = fixture(t);
  pending(store);
  const outstanding = { secretHmac: hash(7), expiresAt: Date.parse("2026-12-23T12:02:00.000Z"), tokenClass: "apk", rights, attempts: 0, nextAttemptAt: 0 };
  store.execute({ type: "pairing.replace", outstanding });
  const count = store.auditRecords().length;
  assert.throws(() => store.execute({ type: "pairing.cancelOutstanding", secretHmac: hash(8) }), { code: "PRECONDITION" });
  assert.equal(store.auditRecords().length, count);
  const ticket = store.newOperation();
  const command = { type: "pairing.cancelOutstanding", secretHmac: hash(7) };
  const decision = store.execute(command, ticket);
  assert.equal(store.snapshot().outstanding, null);
  assert.deepEqual(store.execute(command, ticket), decision);
  const records = store.auditRecords().filter((r) => r.intentId === ticket.id);
  assert.equal(records.length, 2);
  assert.ok(!JSON.stringify(records).includes(hash(7)));
  store.execute({ type: "pairing.replace", outstanding: { ...outstanding, secretHmac: hash(8) } });
  assert.deepEqual(store.execute(command, ticket), decision);
  assert.equal(store.snapshot().outstanding.secretHmac, hash(8));
  assert.throws(() => store.execute(command), { code: "PRECONDITION" });
  assert.throws(() => store.execute({ ...command, secret: "RAW-CANCEL-CANARY" }), { code: "VALIDATION" });
  store.close();
  const reopened = SecurityStore.openExisting(opts);
  try { assert.equal(reopened.snapshot().outstanding.secretHmac, hash(8)); } finally { reopened.close(); }
});
test("no authorization or delivery until decision returns; caller callback failure cannot abort commit", (t) => {
  let observed;
  const { store } = fixture(t, { testFault: () => {
    if (!observed) return;
    assert.throws(() => observed.authorize({ tokenHmac: hash(3) }), { code: "NOT_READY" });
    assert.throws(() => observed.readDelivery("pending1", hash(2)), { code: "NOT_READY" });
  } });
  pending(store);
  observed = store;
  const ticket = store.newOperation();
  const command = { type: "pairing.approve", pendingId: "pending1", tokenHmac: hash(3), deliveryExpiresAt: Date.parse("2026-12-23T12:02:00.000Z") };
  const decision = store.execute(command, ticket);
  assert.throws(() => { throw Error("synthetic caller projection failure after returned commit"); });
  assert.equal(decision.outcome, "committed");
  assert.deepEqual(store.execute(command, ticket), decision);
  assert.ok(store.authorize({ tokenHmac: hash(3) }));
  assert.equal(store.auditRecords().at(-1).outcome, "committed");
});
test("existing open never creates; foreign and WAL headers refused byte unchanged", (t) => {
  const { store, opts, stateDir } = fixture(t);
  store.close();
  const path = join(stateDir, "authority", SECURITY_STORE_FILE);
  const db = new DatabaseSync(path);
  db.exec("PRAGMA application_id=42"); db.close();
  const bytes = readFileSync(path);
  assert.throws(() => SecurityStore.openExisting(opts), { code: "IDENTITY" });
  assert.deepEqual(readFileSync(path), bytes);
  assert.throws(() => SecurityStore.createFresh(opts), { code: "NOT_FRESH" });
  const absent = join(stateDir, "absent");
  assert.throws(() => SecurityStore.openExisting({ ...opts, stateDir: absent }), { code: "IDENTITY" });
});
test("state or audit corruption is refused, not inferred", (t) => {
  const { store, opts, stateDir } = fixture(t);
  pending(store); approve(store); store.close();
  const db = new DatabaseSync(join(stateDir, "authority", SECURITY_STORE_FILE));
  db.prepare("UPDATE devices SET record = ? WHERE id = ?").run(JSON.stringify({ deviceId: "device1" }), "device1");
  db.close();
  assert.throws(() => SecurityStore.openExisting(opts), { code: "INTEGRITY" });
});
test("rights/activity, browser clamp refusal, attempt bounds, denial and both expiry paths", (t) => {
  const { store, advance } = fixture(t);
  pending(store); approve(store);
  store.execute({ type: "device.activity", deviceId: "device1", lastUsedAt: "2026-12-23T12:00:00.000Z", lastUsedIp: "127.0.0.1" });
  const epoch = store.snapshot().metadata.rightsEpoch;
  store.execute({ type: "device.rights", deviceId: "device1", rights: { root1: { read: true, edit: false } } });
  assert.equal(store.snapshot().metadata.rightsEpoch, epoch + 1);
  assert.equal(store.authorize({ deviceId: "device1" }).device.lastUsedIp, "127.0.0.1");
  assert.throws(() => store.execute({ type: "pairing.expire", pendingId: "pending1" }), { code: "PRECONDITION" });
  advance(120_000);
  assert.equal(store.readDelivery("pending1", hash(2)), null);
  store.execute({ type: "pairing.expire", pendingId: "pending1" });
  assert.equal(store.authorize({ tokenHmac: hash(3) }), null);
  const outstanding = { secretHmac: hash(4), expiresAt: Date.parse("2026-12-23T12:04:00.000Z"), tokenClass: "browser", rights: { root1: { read: true, edit: false } }, attempts: 0, nextAttemptAt: 0 };
  assert.throws(() => store.execute({ type: "pairing.replace", outstanding: { ...outstanding, rights } }), { code: "VALIDATION" });
  store.execute({ type: "pairing.replace", outstanding });
  store.execute({ type: "pairing.attempt", secretHmac: hash(4), attempts: 1, nextAttemptAt: Date.parse("2026-12-23T12:02:01.000Z") });
  assert.throws(() => store.execute({ type: "pairing.attempt", secretHmac: hash(4), attempts: 3, nextAttemptAt: Date.parse("2026-12-23T12:02:02.000Z") }), { code: "PRECONDITION" });
  advance(120_000);
  store.execute({ type: "pairing.expireOutstanding" });
  assert.equal(store.snapshot().outstanding, null);
});
for (const type of ["pairing.deny", "pairing.cleanup"]) {
  test(`${type} removes approved-undelivered device and marker together`, (t) => {
    const { store } = fixture(t); pending(store); approve(store);
    store.execute({ type, pendingId: "pending1" });
    assert.equal(store.snapshot().pending, null);
    assert.equal(store.snapshot().devices.length, 0);
    assert.equal(store.authorize({ tokenHmac: hash(3) }), null);
  });
}
test("stale revision and invalid relationships cause no admitted intent", (t) => {
  const { store } = fixture(t);
  const stale = store.newOperation();
  store.execute({ type: "root.register", root });
  const count = store.auditRecords().length;
  assert.throws(() => store.execute({ type: "root.register", root: { ...root, id: "another" } }, stale), { code: "PRECONDITION" });
  assert.throws(() => store.execute({ type: "pairing.replace", outstanding: { secretHmac: hash(9), expiresAt: Date.parse("2026-12-23T12:02:00.000Z"), tokenClass: "apk", rights: { missing: { read: true, edit: true } }, attempts: 0, nextAttemptAt: 0 } }), { code: "INTEGRITY" });
  assert.equal(store.auditRecords().length, count);
  assert.equal(store.resourceUsage().operations, 1);
  assert.equal(store.resourceUsage().peakJournalBound, null);
});
for (const mutation of [
  "DROP TABLE devices; CREATE TABLE devices(id TEXT PRIMARY KEY,record TEXT NOT NULL)",
  "UPDATE audit SET record=json_set(record,'$.reason','tampered') WHERE seq=1",
  "UPDATE devices SET record=json_set(record,'$.rights','bad')",
  "DELETE FROM operations",
  "PRAGMA foreign_keys=OFF; UPDATE operations SET terminal=999 WHERE intent=(SELECT min(intent) FROM operations)",
  "UPDATE metadata SET rights_epoch=99",
  "PRAGMA foreign_keys=OFF; UPDATE operations SET terminal=NULL,outcome=NULL,revision=NULL WHERE intent=(SELECT max(intent) FROM operations); DELETE FROM audit WHERE seq=(SELECT max(seq) FROM audit)",
]) {
  test(`reopen refuses corrupted authenticated history/schema: ${mutation.split(" ")[0]}`, (t) => {
    const { store, opts, stateDir } = fixture(t);
    pending(store); approve(store); store.close();
    const db = new DatabaseSync(join(stateDir, "authority", SECURITY_STORE_FILE));
    try { db.exec(mutation); } finally { db.close(); }
    assert.throws(() => SecurityStore.openExisting(opts), { code: "INTEGRITY" });
  });
}
for (const pragma of ["application_id=42", "user_version=42", "journal_mode=WAL"]) {
  test(`identity refusal preserves main bytes and sidecars: ${pragma}`, (t) => {
    const { store, opts, stateDir } = fixture(t); store.close();
    const dir = join(stateDir, "authority");
    const db = new DatabaseSync(join(dir, SECURITY_STORE_FILE));
    db.exec(`PRAGMA ${pragma}`); db.close();
    const before = Object.fromEntries(readdirSync(dir).map((name) => [name, readFileSync(join(dir, name))]));
    assert.throws(() => SecurityStore.openExisting(opts), { code: "IDENTITY" });
    assert.deepEqual(Object.fromEntries(readdirSync(dir).map((name) => [name, readFileSync(join(dir, name))])), before);
  });
}
for (const operation of ["approve", "revoke"]) {
  for (const point of ["intent.committed", "decision.beforeCommit", "decision.committed"]) {
    test(`child kill ${operation} at ${point} reopens to one verified decision`, (t) => {
      const { store, opts, stateDir } = fixture(t);
      pending(store); if (operation === "revoke") approve(store);
      store.close();
      const command = operation === "approve"
        ? { type: "pairing.approve", pendingId: "pending1", tokenHmac: hash(3), deliveryExpiresAt: Date.parse("2026-12-23T12:02:00.000Z") }
        : { type: "device.revoke", deviceId: "device1" };
      const script = `
        import { SecurityStore } from ${JSON.stringify(new URL("../dist/security-store.js", import.meta.url).href)};
        const store=SecurityStore.openExisting({
          stateDir:${JSON.stringify(stateDir)},pepper:Buffer.alloc(32,71),
          now:()=>${Date.parse("2026-12-23T12:00:00.000Z")},
          testFault:(point)=>{if(point===${JSON.stringify(point)}) { process.stdout.write("BOUNDARY\\\\n"); process.kill(process.pid,"SIGKILL"); }}
        });
        store.execute(${JSON.stringify(command)});
        process.exit(77);
      `;
      const child = spawnSync(process.execPath, ["--input-type=module", "-e", script], { encoding: "utf8", timeout: 15_000 });
      assert.equal(child.error, undefined);
      assert.notEqual(child.status, 77);
      assert.match(child.stdout, /BOUNDARY/);
      const reopened = SecurityStore.openExisting(opts);
      try {
        const committed = point === "decision.committed";
        const active = operation === "approve" ? committed : !committed;
        assert.equal(reopened.authorize({ tokenHmac: hash(3) }) !== null, active);
        assert.equal(reopened.auditRecords().at(-1).outcome, committed ? "committed" : "aborted");
        const rows = reopened.auditRecords();
        assert.equal(rows.filter((r) => r.intentId === rows.at(-1).intentId).length, 2);
      } finally { reopened.close(); }
    });
  }
}
