import test from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, readdirSync, writeFileSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawn } from "node:child_process";
import { once } from "node:events";

const moduleUrl = new URL("../../scripts/sqlite-security-prototype.mjs", import.meta.url);
// Dynamic import makes the intended absent-API RED a named test, not a loader failure.
let api;
test.before(async () => { api = await import(moduleUrl); });
const fixtureStores = new Map();
function track(dir, store) {
  fixtureStores.get(dir).push(store);
  return store;
}

function fixture(t) {
  const base = join(tmpdir(), "opencode");
  mkdirSync(base, { recursive: true });
  const dir = mkdtempSync(join(base, "bfe-sqlite-prototype-"));
  fixtureStores.set(dir, []);
  t.after(() => {
    for (const store of fixtureStores.get(dir)) store.close();
    fixtureStores.delete(dir);
    rmSync(dir, { recursive: true, force: true });
  });
  return dir;
}

function command(store, kind, n = 1, extra = {}) {
  return { id: `op-${n}`, lineage: store.inspect().lineage, expiresAt: Date.now() + 60_000, kind, ...extra };
}

function opened(t, dir = fixture(t)) {
  const store = track(dir, api.createSyntheticStore(dir));
  return { store, dir };
}

function approve(store) {
  store.decide(command(store, "pending", 1));
  store.decide(command(store, "approve", 2));
  return store.inspect();
}

function auth(state) {
  return {
    credentialHmac: "synthetic-hmac-device-1",
    securityEpoch: state.securityEpoch,
    rightsEpoch: state.rightsEpoch,
    rootId: state.rootId,
  };
}

test("fresh exclusive synthetic database verifies DELETE/FULL and private files", (t) => {
  const { store, dir } = opened(t);
  assert.deepEqual(store.settings(), { journalMode: "delete", synchronous: 2, maxPageCount: 64 });
  assert.throws(() => api.createSyntheticStore(dir), { message: "PROTOTYPE_EXISTS" });
  assert.throws(() => api.createSyntheticStore(tmpdir()), { message: "PROTOTYPE_FIXTURE" });
  assert.equal(store.inspect().revision, 0);
  assert.equal(store.authorize(auth(store.inspect())), false);
  assert.ok(store.storage().databaseBytes <= api.LIMITS.databaseBytes);
});

for (const mode of ["foreign-wal-closed", "foreign-wal-sidecars", "unsupported-version", "own-wal", "empty"]) {
  test(`reopen refuses ${mode} without changing database or sidecar inventory/bytes`, (t) => {
    const { store, dir } = opened(t);
    store.close();
    const privateDir = join(dir, "private");
    const file = join(privateDir, "prototype.sqlite");
    const snapshot = () => Object.fromEntries(readdirSync(privateDir).sort()
      .map((name) => [name, readFileSync(join(privateDir, name))]));
    let foreign;
    try {
      if (mode === "empty") writeFileSync(file, Buffer.alloc(0));
      else {
        foreign = new DatabaseSync(file);
        if (mode.startsWith("foreign")) foreign.exec("PRAGMA application_id=7");
        if (mode === "unsupported-version") foreign.exec("PRAGMA user_version=9");
        else {
          assert.equal(foreign.prepare("PRAGMA journal_mode=WAL").get().journal_mode, "wal");
          foreign.exec("CREATE TABLE foreign_fixture(value INTEGER); INSERT INTO foreign_fixture VALUES(1)");
        }
        if (mode !== "foreign-wal-sidecars") {
          foreign.close();
          foreign = undefined;
        }
      }
      const before = snapshot();
      if (mode === "foreign-wal-sidecars") {
        assert.ok(Object.hasOwn(before, "prototype.sqlite-wal"));
        assert.ok(Object.hasOwn(before, "prototype.sqlite-shm"));
      }
      let failure;
      try { track(dir, api.reopenSyntheticStore(dir)); } catch (error) { failure = error; }
      assert.deepEqual(snapshot(), before, "refusal must not alter any existing artifact or create sidecars");
      assert.equal(failure?.message, "PROTOTYPE_STORAGE");
    } finally { foreign?.close(); }
  });
}

test("approval, root/floor and revoke/pending cleanup commit with redacted terminal rows", (t) => {
  const { store } = opened(t);
  const active = approve(store);
  assert.equal(store.authorize(auth(active)), true);
  store.decide(command(store, "root", 3, { rootId: "root-2" }));
  const root = store.inspect();
  assert.equal(root.rootId, "root-2");
  assert.equal(root.rightsEpoch, root.rootFloor);
  assert.equal(root.rightsEpoch, active.rightsEpoch + 1);
  assert.equal(store.authorize(auth(active)), false);
  store.decide(command(store, "pending", 4));
  store.decide(command(store, "revoke", 5));
  const revoked = store.inspect();
  assert.equal(revoked.pending, 0);
  assert.equal(revoked.approved, 0);
  assert.equal(revoked.revoked, 1);
  assert.equal(revoked.credentialHmac, null);
  // A stale JSON/cache object cannot override the database authorization read.
  assert.equal(active.approved, 1);
  assert.equal(store.authorize(auth(active)), false);
  assert.equal(store.decisions().length, revoked.revision);
  assert.deepEqual(Object.keys(store.decisions()[0]), ["id", "kind", "revision", "outcome"]);
});

test("exact decision replay is idempotent; conflicting, foreign and expired IDs refuse", (t) => {
  const { store } = opened(t);
  const op = command(store, "pending");
  const result = store.decide(op);
  assert.deepEqual(store.decide(op), result);
  assert.throws(() => store.decide({ ...op, kind: "revoke" }), { message: "PROTOTYPE_CONFLICT" });
  assert.throws(() => store.decide({ ...op, lineage: "foreign" }), { message: "PROTOTYPE_LINEAGE" });
  assert.throws(() => store.decide({ ...op, expiresAt: 1 }), { message: "PROTOTYPE_EXPIRED" });
  assert.equal(store.inspect().revision, 1);
});

for (const boundary of ["intentCommit", "preDecisionUpdate", "afterStateUpdate", "preCommit", "postCommitPublication"]) {
  test(`fault ${boundary} denies authority until explicit fixture reopen and exact replay`, (t) => {
    const { store, dir } = opened(t);
    const active = approve(store);
    const op = command(store, "revoke", 3);
    assert.throws(() => store.decide(op, { fault(at) {
      if (at === boundary) throw new Error("RAW_SECRET_CANARY");
    } }), { message: "PROTOTYPE_RECOVERY_REQUIRED" });
    assert.equal(store.authorize(auth(active)), false);
    assert.throws(() => store.decide(op), { message: "PROTOTYPE_RECOVERY_REQUIRED" });
    store.close();
    const recovered = track(dir, api.reopenSyntheticStore(dir));
    const committed = boundary === "postCommitPublication";
    assert.equal(recovered.inspect().revision, committed ? 3 : 2);
    assert.equal(recovered.decisions().some((row) => row.id === op.id), committed);
    if (!committed) assert.equal(recovered.authorize(auth(active)), false);
    if (!committed) assert.throws(() => recovered.decide(command(recovered, "root", 4, { rootId: "root-4" })),
      { message: "PROTOTYPE_UNRESOLVED" });
    recovered.decide(op);
    assert.equal(recovered.inspect().revision, 3);
    assert.equal(recovered.inspect().pending, 0);
    assert.equal(recovered.authorize(auth(active)), false);
    assert.equal(recovered.decisions().filter((row) => row.id === op.id).length, 1);
  });
}

for (const kind of ["revoke", "root"]) {
 for (const boundary of ["intentCommit", "preDecisionUpdate", "afterStateUpdate", "preCommit", "postCommitPublication"]) {
  test(`actual child termination of ${kind} at ${boundary} reopens old/new state and matching decision`, { timeout: 20_000 }, async (t) => {
    const dir = fixture(t);
    const store = track(dir, api.createSyntheticStore(dir));
    const active = approve(store);
    const op = command(store, kind, 3, kind === "root" ? { rootId: "root-3" } : {});
    store.close();
    const child = spawn(process.execPath, ["--input-type=module", "-e", `
      import { reopenSyntheticStore } from ${JSON.stringify(moduleUrl.href)};
      const store = reopenSyntheticStore(${JSON.stringify(dir)});
      store.decide(${JSON.stringify(op)}, { fault(at) {
        if (at === ${JSON.stringify(boundary)}) {
          process.send("boundary");
          Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0);
        }
      } });
    `], { stdio: ["ignore", "pipe", "pipe", "ipc"] });
    let stdout = "", stderr = "";
    child.stdout.on("data", (chunk) => { stdout += chunk; });
    child.stderr.on("data", (chunk) => { stderr += chunk; });
    const exited = once(child, "exit");
    t.after(() => { if (child.exitCode === null && child.signalCode === null) child.kill("SIGKILL"); });
    const reached = await Promise.race([
      once(child, "message").then(([message]) => message),
      exited.then(() => "early-exit"),
      new Promise((resolve) => {
        const timer = setTimeout(() => resolve("timeout"), 10_000);
        timer.unref();
        exited.finally(() => clearTimeout(timer));
      }),
    ]);
    assert.equal(reached, "boundary", "child must reach the requested transaction boundary");
    child.kill("SIGKILL");
    await exited;
    assert.equal(stdout, "");
    assert.ok(!stderr.includes("RAW_SECRET_CANARY"));
    const recovered = track(dir, api.reopenSyntheticStore(dir));
    const committed = boundary === "postCommitPublication";
    assert.equal(recovered.inspect().revision, committed ? 3 : 2);
    assert.equal(recovered.inspect().revoked, committed && kind === "revoke" ? 1 : 0);
    assert.equal(recovered.inspect().rootId, committed && kind === "root" ? "root-3" : active.rootId);
    assert.equal(recovered.inspect().rootFloor, committed && kind === "root" ? active.rootFloor + 1 : active.rootFloor);
    assert.equal(recovered.inspect().rightsEpoch, recovered.inspect().rootFloor);
    assert.equal(recovered.decisions().length, committed ? 3 : 2);
    assert.equal(recovered.authorize(auth(active)), false);
    recovered.decide(op);
    assert.equal(recovered.inspect().revoked, kind === "revoke" ? 1 : 0);
    assert.equal(recovered.authorize(auth(active)), false);
    assert.equal(recovered.decisions().length, 3);
  });
 }
}

test("bounded admission refuses before intent; stored IDs remain replayable within explicit TTL", (t) => {
  const { store } = opened(t);
  let last, peakJournalBytes = 0;
  for (let n = 1; n <= api.LIMITS.operations; n++) {
    last = command(store, "root", n, { rootId: `root-${n}` });
    store.decide(last, { fault(at) {
      if (at === "preCommit") peakJournalBytes = Math.max(peakJournalBytes, store.storage().journalBytes);
    } });
  }
  const before = store.storage();
  assert.throws(() => store.decide(command(store, "revoke", 999)), { message: "PROTOTYPE_CAPACITY" });
  assert.equal(store.storage().operations, before.operations);
  assert.equal(store.storage().pendingIntents, 0);
  assert.equal(store.inspect().revision, api.LIMITS.operations);
  assert.equal(store.decide(last).revision, api.LIMITS.operations);
  assert.ok(store.storage().databaseBytes <= api.LIMITS.databaseBytes);
  assert.ok(Number.isInteger(store.storage().journalBytes));
  assert.ok(peakJournalBytes > 0);
  t.diagnostic(`Synthetic cap: ${api.LIMITS.operations} operations; database ${store.storage().databaseBytes} bytes; peak observed decision journal ${peakJournalBytes} bytes. Not a production bound.`);
});

test("sanitized restore creates new lineage, clears credentials/pending and preserves original bytes", (t) => {
  const { store, dir } = opened(t);
  const active = approve(store);
  store.decide(command(store, "pending", 3));
  const sourcePath = join(dir, "private", "prototype.sqlite");
  const before = readFileSync(sourcePath);
  const restoreDir = fixture(t);
  const restored = track(restoreDir, api.sanitizedRestore(store, restoreDir));
  assert.deepEqual(readFileSync(sourcePath), before);
  const clean = restored.inspect();
  assert.notEqual(clean.lineage, active.lineage);
  assert.ok(clean.securityEpoch > active.securityEpoch);
  assert.ok(clean.rightsEpoch > active.rightsEpoch);
  assert.equal(clean.credentialHmac, null);
  assert.equal(clean.pending, 0);
  assert.equal(clean.approved, 0);
  assert.equal(restored.authorize(auth(active)), false);
  assert.throws(() => restored.decide({ ...command(store, "revoke", 4) }), { message: "PROTOTYPE_LINEAGE" });
  assert.equal(restored.decisions().length, 0);
});

test("precondition refusal admits no intent and expired stored IDs never replay", (t) => {
  const { store } = opened(t);
  assert.throws(() => store.decide(command(store, "approve")), { message: "PROTOTYPE_PRECONDITION" });
  assert.equal(store.storage().operations, 0);
  const op = command(store, "pending");
  store.decide(op);
  t.mock.method(Date, "now", () => op.expiresAt + 1);
  assert.throws(() => store.decide(op), { message: "PROTOTYPE_EXPIRED" });
  assert.equal(store.inspect().revision, 1);
});

test("input allowlist rejects secret-bearing properties and returns only static codes", (t) => {
  const { store, dir } = opened(t);
  for (const extra of [
    { tokenRaw: "RAW_SECRET_CANARY" }, { receipt: "RAW_SECRET_CANARY" },
    { kind: "RAW_SECRET_CANARY" }, { id: "RAW_SECRET_CANARY" },
    { rootId: "RAW_SECRET_CANARY" }, { expiresAt: Infinity },
  ]) {
    assert.throws(() => store.decide(command(store, "pending", 1, extra)),
      (error) => /^PROTOTYPE_[A-Z_]+$/.test(error.message));
  }
  for (const name of readdirSync(join(dir, "private"))) {
    assert.ok(!readFileSync(join(dir, "private", name)).includes(Buffer.from("RAW_SECRET_CANARY")));
  }
  assert.equal(store.storage().operations, 0);
  store.close();
  assert.equal(store.authorize(auth({})), false);
  assert.throws(() => store.inspect(), { message: "PROTOTYPE_RECOVERY_REQUIRED" });
});
