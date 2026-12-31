import { test } from "node:test";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { existsSync, lstatSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { SecurityStore, SECURITY_STORE_FILE, SECURITY_STORE_LIMITS } from "../dist/security-store.js";
import { ensurePrivateDirectory } from "../dist/windows-state-acl.js";
import { withStoppedState } from "../../scripts/backup.mjs";
import { exportSecuritySnapshot, restoreSecuritySnapshot } from "../dist/security-store-backup.js";

const pepper = Buffer.alloc(32, 83);
const now = Date.now();
const hash = (n) => n.toString(16).padStart(64, "0");
const root = { id: "root1", canonicalPath: "C:\\synthetic", label: "Synthetic", identity: "volume:file", writable: true };
const rights = { root1: { read: true, edit: true } };

function privateDirectory(path) {
  if (process.platform === "win32") ensurePrivateDirectory(path);
  else mkdirSync(path, { mode: 0o700 });
  return path;
}

function inventory(path) {
  return Object.fromEntries(readdirSync(path).sort().map((name) => {
    const child = join(path, name);
    return [name, lstatSync(child).isDirectory() ? inventory(child) : readFileSync(child)];
  }));
}

async function fixture(t, populate = () => {}) {
  const base = join(tmpdir(), "opencode");
  mkdirSync(base, { recursive: true });
  const directory = privateDirectory(join(base, `bfe-security-backup-${randomUUID()}`));
  const stateDir = privateDirectory(join(directory, "source"));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const opts = { stateDir, pepper };
  let metadata;
  let operation;
  await withStoppedState(stateDir, () => {
    const store = SecurityStore.createFresh({ ...opts, now: () => now });
    try {
      populate(store);
      operation = store.newOperation();
      store.execute({ type: "rights.advance" }, operation);
      metadata = store.snapshot().metadata;
    } finally { store.close(); }
  });
  const destination = () => privateDirectory(join(directory, `restore-${randomUUID()}`));
  return { opts, stateDir, metadata, operation, destination };
}

function approved(store) {
  store.execute({ type: "root.register", root });
  store.execute({ type: "pairing.replace", outstanding: {
    secretHmac: hash(1), expiresAt: now + 120_000, tokenClass: "apk", rights, attempts: 0, nextAttemptAt: 0,
  } });
  store.execute({ type: "pairing.consume", secretHmac: hash(1), pending: {
    pendingId: "pending1", deviceId: "device1", receiptHmac: hash(2),
    expiresAt: now + 600_000, deliveryExpiresAt: null,
  }, device: {
    deviceId: "device1", name: "Synthetic", tokenClass: "apk",
    createdAt: new Date(now).toISOString(), expiresAt: new Date(now + 86400_000).toISOString(),
    approvedAt: null, tokenHmac: null, issuedSecurityEpoch: null, issuedRightsEpoch: null,
    rights, revokedAt: null, lastUsedAt: null,
  } });
  store.execute({ type: "pairing.approve", pendingId: "pending1", tokenHmac: hash(3), deliveryExpiresAt: now + 120_000 });
}

test("locked private export preserves every source byte and inventory, including external identity", async (t) => {
  const { opts, stateDir } = await fixture(t, approved);
  for (const name of ["identity.key", "identity.crt", "identity.json", "pepper.bin", "admin.json"]) {
    writeFileSync(join(stateDir, name), `synthetic-external-${name}`, { mode: 0o600 });
  }
  const before = inventory(stateDir);
  const snapshot = await withStoppedState(stateDir, () => {
    const held = inventory(stateDir);
    const bytes = exportSecuritySnapshot(opts);
    assert.ok(bytes instanceof Uint8Array);
    assert.ok(bytes.byteLength <= SECURITY_STORE_LIMITS.maxSnapshotBytes);
    assert.deepEqual(inventory(stateDir), held);
    return bytes;
  });
  assert.ok(snapshot.byteLength > 0);
  assert.deepEqual(inventory(stateDir), before);
});

for (const mode of ["approved-delivery", "outstanding"]) {
  test(`restore clears ${mode}, all roots/grants and old retries; external identity remains untouched`, async (t) => {
    const { opts, stateDir, metadata, operation, destination } = await fixture(t, (store) => {
      approved(store);
      if (mode === "outstanding") store.execute({ type: "pairing.replace", outstanding: {
        secretHmac: hash(4), expiresAt: now + 120_000, tokenClass: "apk", rights, attempts: 0, nextAttemptAt: 0,
      } });
    });
    const sourceBefore = inventory(stateDir);
    const snapshot = await withStoppedState(stateDir, () => exportSecuritySnapshot(opts));
    const target = destination();
    for (const name of ["identity.key", "identity.crt", "identity.json", "pepper.bin", "admin.json"]) {
      writeFileSync(join(target, name), `caller-extracted-${name}`, { mode: 0o600 });
    }
    const external = inventory(target);
    await withStoppedState(target, () => {
      const restored = restoreSecuritySnapshot({ ...opts, stateDir: target, snapshot });
      assert.deepEqual(Object.keys(restored).sort(), ["lineage", "revision", "rightsEpoch", "securityEpoch"]);
      assert.notEqual(restored.lineage, metadata.lineage);
      assert.equal(restored.securityEpoch, metadata.securityEpoch + 1);
      assert.equal(restored.rightsEpoch, metadata.rightsEpoch + 1);
      const store = SecurityStore.openExisting({ ...opts, stateDir: target, now: () => now });
      try {
        const state = store.snapshot();
        assert.deepEqual(state.metadata, restored);
        assert.deepEqual(state.devices, []);
        assert.deepEqual(state.roots, []);
        assert.equal(state.outstanding, null);
        assert.equal(state.pending, null);
        assert.equal(store.authorize({ tokenHmac: hash(3) }), null);
        assert.equal(store.authorize({ deviceId: "device1" }), null);
        assert.equal(store.readDelivery("pending1", hash(2)), null);
        assert.throws(() => store.execute({ type: "rights.advance" }, operation), { code: "OPERATION_INVALID" });
        assert.ok(store.resourceUsage().operations <= SECURITY_STORE_LIMITS.maxOperations);
        assert.equal(store.auditRecords()[0].type, "restore.anchor");
        assert.equal(store.auditRecords()[0].outcome, "restored");
      } finally { store.close(); }
    });
    for (const [name, bytes] of Object.entries(external)) assert.deepEqual(readFileSync(join(target, name)), bytes);
    assert.deepEqual(inventory(stateDir), sourceBefore);
    const recaptured = await withStoppedState(target, () => exportSecuritySnapshot({ ...opts, stateDir: target }));
    // Inspect only synthetic private fixture bytes; production callers must treat this as opaque.
    const evidence = JSON.parse(Buffer.from(recaptured).toString("utf8"));
    assert.equal(evidence.segments.length, 2);
    assert.ok(evidence.segments[0].records.length >= 8);
    assert.equal(evidence.segments[0].state.metadata.lineage, metadata.lineage);
    assert.deepEqual(evidence.segments.at(-1).operations, []);
  });
}

for (const suffix of ["-journal", "-wal", "-shm"]) {
  test(`export refuses ${suffix} without changing source or creating destination authority`, async (t) => {
    const { opts, stateDir, destination } = await fixture(t, approved);
    const target = destination();
    writeFileSync(join(stateDir, "authority", `${SECURITY_STORE_FILE}${suffix}`), "synthetic-sidecar", { mode: 0o600 });
    const before = inventory(stateDir);
    await withStoppedState(stateDir, () => {
      assert.throws(() => exportSecuritySnapshot(opts), { code: "IDENTITY" });
    });
    assert.deepEqual(inventory(stateDir), before);
    assert.deepEqual(readdirSync(target), []);
  });
}

for (const mutation of [
  "PRAGMA user_version=999",
  "UPDATE audit SET record=json_set(record,'$.reason','synthetic-corruption') WHERE seq=1",
]) {
  test(`export refuses ${mutation.startsWith("PRAGMA") ? "unknown database version" : "corrupt audit"} unchanged`, async (t) => {
    const { opts, stateDir } = await fixture(t, approved);
    await withStoppedState(stateDir, () => {
      const db = new DatabaseSync(join(stateDir, "authority", SECURITY_STORE_FILE));
      try { db.exec(mutation); } finally { db.close(); }
      const before = inventory(stateDir);
      assert.throws(() => exportSecuritySnapshot(opts), { code: mutation.startsWith("PRAGMA") ? "IDENTITY" : "INTEGRITY" });
      assert.deepEqual(inventory(stateDir), before);
    });
  });
}

test("export refuses unresolved intent unchanged instead of recovering it", async (t) => {
  const { opts, stateDir, destination } = await fixture(t, approved);
  await withStoppedState(stateDir, () => {
    const store = SecurityStore.openExisting({ ...opts, now: () => now, testFault: (point) => {
      if (point === "intent.committed") throw Error("synthetic-interruption");
    } });
    try { assert.throws(() => store.execute({ type: "rights.advance" }), { code: "UNCERTAIN" }); }
    finally { store.close(); }
    const before = inventory(stateDir);
    assert.throws(() => exportSecuritySnapshot(opts), { code: "NOT_READY" });
    assert.deepEqual(inventory(stateDir), before);
  });
  assert.deepEqual(readdirSync(destination()), []);
});

for (const variant of ["malformed", "oversize", "format", "history", "pepper"]) {
  test(`restore refuses ${variant} before authority creation, preserving caller files`, async (t) => {
    const { opts, destination } = await fixture(t, approved);
    let snapshot = await withStoppedState(opts.stateDir, () => exportSecuritySnapshot(opts));
    if (variant === "malformed") snapshot = Buffer.from("synthetic-invalid-json");
    if (variant === "oversize") snapshot = Buffer.alloc(SECURITY_STORE_LIMITS.maxSnapshotBytes + 1);
    if (variant === "format" || variant === "history") {
      const value = JSON.parse(Buffer.from(snapshot).toString("utf8"));
      if (variant === "format") value.format = "unknown";
      else value.segments[0].records.pop();
      snapshot = Buffer.from(JSON.stringify(value));
    }
    const target = destination();
    writeFileSync(join(target, "identity.json"), "synthetic-extracted-identity", { mode: 0o600 });
    const before = inventory(target);
    await withStoppedState(target, () => {
      assert.throws(() => restoreSecuritySnapshot({
        ...opts, stateDir: target, snapshot, pepper: variant === "pepper" ? Buffer.alloc(32, 99) : pepper,
      }), (error) => {
        assert.equal(error.code, variant === "oversize" ? "CAPACITY" : "INTEGRITY");
        assert.equal(error.message, `BF&E security store: ${error.code}.`);
        return true;
      });
      assert.equal(existsSync(join(target, "authority")), false);
    });
    assert.deepEqual(inventory(target), before);
  });
}

test("restore does not replace an existing destination authority", async (t) => {
  const { opts, stateDir } = await fixture(t, approved);
  const snapshot = await withStoppedState(stateDir, () => exportSecuritySnapshot(opts));
  await withStoppedState(stateDir, () => {
    const before = inventory(stateDir);
    assert.throws(() => restoreSecuritySnapshot({ ...opts, snapshot }), { code: "NOT_FRESH" });
    assert.deepEqual(inventory(stateDir), before);
  });
});

test("restored inert history tampering fails on reopen and recapture without mutation", async (t) => {
  const { opts, destination } = await fixture(t, approved);
  const snapshot = await withStoppedState(opts.stateDir, () => exportSecuritySnapshot(opts));
  const stateDir = destination();
  await withStoppedState(stateDir, () => {
    restoreSecuritySnapshot({ ...opts, stateDir, snapshot });
    const db = new DatabaseSync(join(stateDir, "authority", SECURITY_STORE_FILE));
    try { db.exec("UPDATE restore_history SET record=json_set(record,'$.anchor.source.revision',999)"); }
    finally { db.close(); }
    const before = inventory(stateDir);
    assert.throws(() => SecurityStore.openExisting({ ...opts, stateDir }), { code: "INTEGRITY" });
    assert.throws(() => exportSecuritySnapshot({ ...opts, stateDir }), { code: "INTEGRITY" });
    assert.deepEqual(inventory(stateDir), before);
  });
});

test("existing offline wrapper refuses a second lock before capture and releases locks on failure", async (t) => {
  const { opts, stateDir } = await fixture(t);
  await withStoppedState(stateDir, async () => {
    const before = inventory(stateDir);
    await assert.rejects(withStoppedState(stateDir, () => exportSecuritySnapshot(opts)), /State lock exists/);
    assert.deepEqual(inventory(stateDir), before);
  });
  await assert.rejects(withStoppedState(stateDir, () => { throw Error("synthetic-caller-failure"); }), /synthetic-caller-failure/);
  assert.equal(existsSync(join(stateDir, "server.lock")), false);
  await withStoppedState(stateDir, () => assert.ok(exportSecuritySnapshot(opts).byteLength > 0));
});

test("restore closes its owned store even when reading returned metadata fails", (t) => {
  const failure = Error("synthetic-metadata-failure");
  let closed = false;
  t.mock.method(SecurityStore, "restoreSanitizedSnapshot", () => ({
    snapshot() { throw failure; },
    close() { closed = true; },
  }));
  assert.throws(() => restoreSecuritySnapshot({
    stateDir: "unused-mocked-path", pepper, snapshot: new Uint8Array(),
  }), (error) => error === failure);
  assert.equal(closed, true);
});
