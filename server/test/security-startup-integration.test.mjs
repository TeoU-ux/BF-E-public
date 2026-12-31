import assert from "node:assert/strict";
import { test } from "node:test";
import { spawn, spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, renameSync, rmSync, writeFileSync, existsSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { StateInventory } from "../dist/state-inventory.js";
import { SingleInstanceLock } from "../dist/single-instance.js";
import { DeviceTokenStore } from "../dist/device-tokens.js";
import { SecurityStore } from "../dist/security-store.js";
import { RootsStore } from "../dist/roots-store.js";
import { PathGuard } from "../dist/pathguard.js";
import { PairingService } from "../dist/pairing.js";
import { buildApp } from "../dist/app.js";
import { createBridge } from "../dist/bridge-runtime.js";
import { generateMlkemKeyPair } from "../dist/pairing-crypto.js";
import { createServer } from "node:net";
import { request } from "node:https";
import { once } from "node:events";
import { PROTOCOL_VERSION } from "@bfe/protocol";
import { exportBackup, restoreBackup, verifyBackup } from "../dist/backup.js";
import { withStoppedState } from "../../scripts/backup.mjs";
import { AuditLog } from "../dist/audit-log.js";
import { createHash } from "node:crypto";
import { backupReviewedUpdate, preflightSave } from "../dist/save-preflight.js";
import { FileSaveBackups } from "../dist/file-save-backups.js";

function fixture(t) {
  const parent = join(tmpdir(), "opencode");
  mkdirSync(parent, { recursive: true });
  const dir = mkdtempSync(join(parent, "bfe-security-startup-"));
  const old = process.env.BFE_STATE_DIR;
  process.env.BFE_STATE_DIR = join(dir, "state");
  const inventory = new StateInventory();
  inventory.ensurePrivateState();
  const lock = new SingleInstanceLock({ stateDir: inventory.stateDir, bootId: inventory.bootId });
  lock.acquire();
  let core;
  t.after(() => {
    core?.close();
    lock.release();
    if (old === undefined) delete process.env.BFE_STATE_DIR;
    else process.env.BFE_STATE_DIR = old;
    rmSync(dir, { recursive: true, force: true });
  });
  return { inventory, lock, setCore: (value) => (core = value) };
}

test("explicit fresh inventory creates one authority, settings only, and reopens without JSON authority", (t) => {
  const f = fixture(t);
  let core = f.setCore(f.inventory.initializeSecurityState({ allowCreate: true }));
  const { stateDir } = f.inventory;
  assert.equal(core.snapshot().metadata.securityEpoch, 1);
  assert.deepEqual(JSON.parse(readFileSync(join(stateDir, "state-format.json"), "utf8")),
    { stateFormat: "sqlite-security-v1" });
  assert.equal(existsSync(join(stateDir, "tokens.json")), false);
  assert.equal(existsSync(join(stateDir, "pairing.json")), false);
  const config = JSON.parse(readFileSync(join(stateDir, "config.json"), "utf8"));
  assert.equal(Object.hasOwn(config, "roots"), false);
  assert.equal(Object.hasOwn(config, "rootRightsEpoch"), false);
  assert.throws(() => f.inventory.initialize(), /explicit initialization/);
  const before = core.snapshot();
  core.close();
  core = f.setCore(f.inventory.initializeSecurityState({ allowCreate: false }));
  assert.deepEqual(core.snapshot(), before);
});

for (const entry of ["tokens.json", "pairing.json", "config.json", "authority", "security.sqlite", "identity.json"]) {
  test(`fresh security inventory refuses existing ${entry} without creating authority`, (t) => {
    const f = fixture(t);
    if (entry === "authority") mkdirSync(join(f.inventory.stateDir, entry));
    else writeFileSync(join(f.inventory.stateDir, entry), "{}");
    const before = readdirSync(f.inventory.stateDir).sort();
    assert.throws(() => f.inventory.initializeSecurityState({ allowCreate: true }));
    assert.deepEqual(readdirSync(f.inventory.stateDir).sort(), before);
  });
}

test("new-format initialization requires explicit creation and the matching held lock", (t) => {
  const f = fixture(t);
  assert.throws(() => f.inventory.initializeSecurityState({ allowCreate: false }));
  f.lock.release();
  assert.throws(() => f.inventory.initializeSecurityState({ allowCreate: true }));
  assert.equal(existsSync(join(f.inventory.stateDir, "authority")), false);
});

test("new-format initialization refuses another boot's lock", (t) => {
  const f = fixture(t);
  f.lock.release();
  writeFileSync(join(f.inventory.stateDir, "server.lock"), JSON.stringify({ pid: process.pid, bootId: "another-boot" }));
  assert.throws(() => f.inventory.initializeSecurityState({ allowCreate: true }));
  assert.equal(existsSync(join(f.inventory.stateDir, "authority")), false);
});

for (const name of ["security.sqlite-wal", "security.sqlite-shm"]) {
  test(`legacy initialization and unselected startup refuse orphan ${name} without defaults`, (t) => {
    const f = fixture(t);
    const { stateDir } = f.inventory;
    writeFileSync(join(stateDir, name), "synthetic-sidecar");
    const before = readdirSync(stateDir).sort();
    assert.throws(() => f.inventory.initialize(), /explicit initialization/);
    assert.deepEqual(readdirSync(stateDir).sort(), before);
    f.lock.release();
    const index = new URL("../dist/index.js", import.meta.url).href;
    const tls = new URL("../dist/tls-identity.js", import.meta.url).href;
    const env = { ...process.env, BFE_STATE_DIR: stateDir, BFE_BIND: "127.0.0.1",
      BFE_API_PORT: "4710", BFE_ADMIN_PORT: "4711" };
    delete env.BFE_STATE_FORMAT;
    const child = spawnSync(process.execPath, ["--input-type=module", "-e", `
      import assert from "node:assert/strict";
      let listenReached = false, tlsReached = false;
      const { Server } = await import("node:net");
      Server.prototype.listen = () => { listenReached = true; throw new Error("TEST_LISTENER_REACHED"); };
      const { TlsIdentity } = await import(${JSON.stringify(tls)});
      TlsIdentity.prototype.initialize = () => { tlsReached = true; throw new Error("TEST_TLS_REACHED"); };
      try { await import(${JSON.stringify(index)}); }
      catch (error) { console.error(error.message); process.exitCode = 1; }
      assert.equal(listenReached, false);
      assert.equal(tlsReached, false);
    `], { env, encoding: "utf8", timeout: 15_000 });
    assert.equal(child.status, 1);
    assert.equal(child.error, undefined);
    assert.equal(child.stderr.trim(), "BF&E server startup refused.");
    assert.equal(child.stdout, "");
    assert.deepEqual(readdirSync(stateDir), [name]);
    assert.equal(readFileSync(join(stateDir, name), "utf8"), "synthetic-sidecar");
  });
}

test("failed final marker publication closes the core and leaves an unstartable partial bootstrap", (t) => {
  const f = fixture(t);
  const { stateDir } = f.inventory;
  f.lock.release();
  const inventory = new URL("../dist/state-inventory.js", import.meta.url).href;
  const lock = new URL("../dist/single-instance.js", import.meta.url).href;
  const core = new URL("../dist/security-store.js", import.meta.url).href;
  const child = spawnSync(process.execPath, ["--input-type=module", "-e", `
    import assert from "node:assert/strict";
    import fs from "node:fs";
    import { join } from "node:path";
    import { syncBuiltinESMExports } from "node:module";
    const { StateInventory } = await import(${JSON.stringify(inventory)});
    const { SingleInstanceLock } = await import(${JSON.stringify(lock)});
    const { SecurityStore } = await import(${JSON.stringify(core)});
    const inventory = new StateInventory();
    const lock = new SingleInstanceLock({ stateDir: inventory.stateDir, bootId: inventory.bootId });
    lock.acquire();
    let closed = 0;
    const close = SecurityStore.prototype.close;
    SecurityStore.prototype.close = function () { closed++; return close.call(this); };
    const write = fs.writeFileSync;
    fs.writeFileSync = function (path, ...args) {
      if (path === join(inventory.stateDir, "state-format.json")) throw Error("synthetic-private-canary");
      return write.call(this, path, ...args);
    };
    syncBuiltinESMExports();
    try {
      assert.throws(() => inventory.initializeSecurityState({ allowCreate: true }),
        { message: "BF&E security state initialization refused." });
      assert.equal(closed, 1);
      assert.equal(fs.existsSync(join(inventory.stateDir, "state-format.json")), false);
      assert.equal(fs.existsSync(join(inventory.stateDir, "authority", "security.sqlite")), true);
      const before = fs.readFileSync(join(inventory.stateDir, "authority", "security.sqlite"));
      assert.throws(() => inventory.initializeSecurityState({ allowCreate: true }));
      assert.throws(() => inventory.initialize());
      assert.deepEqual(fs.readFileSync(join(inventory.stateDir, "authority", "security.sqlite")), before);
      console.log("bootstrap-closed");
    } finally { lock.release(); }
  `], { env: { ...process.env, BFE_STATE_DIR: stateDir }, encoding: "utf8", timeout: 15_000 });
  assert.equal(child.status, 0);
  assert.equal(child.error, undefined);
  assert.equal(child.stdout.trim(), "bootstrap-closed");
  assert.equal(child.stderr, "");
});

for (const scenario of ["unknown-marker", "missing-database", "tokens", "pairing", "roots", "epoch", "pepper", "missing-admin"]) {
  test(`new-format ${scenario} refuses before opening authority`, (t) => {
    const f = fixture(t);
    const core = f.setCore(f.inventory.initializeSecurityState({ allowCreate: true }));
    core.close();
    if (scenario === "unknown-marker") writeFileSync(join(f.inventory.stateDir, "state-format.json"), '{"stateFormat":"unknown"}');
    if (scenario === "missing-database") rmSync(join(f.inventory.stateDir, "authority", "security.sqlite"));
    if (scenario === "tokens") writeFileSync(join(f.inventory.stateDir, "tokens.json"), "{}");
    if (scenario === "pairing") writeFileSync(join(f.inventory.stateDir, "pairing.json"), "{}");
    if (scenario === "pepper") writeFileSync(join(f.inventory.stateDir, "pepper.bin"), Buffer.alloc(33));
    if (scenario === "missing-admin") rmSync(join(f.inventory.stateDir, "admin.json"));
    if (scenario === "roots" || scenario === "epoch") {
      const path = join(f.inventory.stateDir, "config.json");
      const config = JSON.parse(readFileSync(path, "utf8"));
      config[scenario === "roots" ? "roots" : "rootRightsEpoch"] = scenario === "roots" ? [] : 1;
      writeFileSync(path, JSON.stringify(config));
    }
    const db = join(f.inventory.stateDir, "authority", "security.sqlite");
    const before = existsSync(db) ? readFileSync(db) : null;
    assert.throws(() => f.inventory.initializeSecurityState({ allowCreate: false }));
    assert.deepEqual(existsSync(db) ? readFileSync(db) : null, before);
    assert.equal(existsSync(join(f.inventory.stateDir, "identity.key")), false);
  });
}

test("legacy clean startup still serves verified loopback TLS and releases its lock on cooperative SIGTERM", async (t) => {
  const f = fixture(t);
  const { stateDir } = f.inventory;
  f.lock.release();
  async function freePort() {
    const server = createServer();
    server.listen(0, "127.0.0.1");
    await once(server, "listening");
    const port = server.address().port;
    await new Promise((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
    return port;
  }
  const port = await freePort();
  let adminPort = await freePort();
  if (adminPort === port) adminPort = await freePort();
  assert.notEqual(adminPort, port);
  const index = new URL("../dist/index.js", import.meta.url).href;
  const env = { ...process.env, BFE_STATE_DIR: stateDir, BFE_BIND: "127.0.0.1",
    BFE_API_PORT: String(port), BFE_ADMIN_PORT: String(adminPort) };
  delete env.BFE_STATE_FORMAT;
  const child = spawn(process.execPath, ["--input-type=module", "-e", `
    process.on("message", (message) => { if (message === "shutdown") process.emit("SIGTERM"); });
    await import(${JSON.stringify(index)});
    process.send("ready");
  `], { env, stdio: ["ignore", "pipe", "pipe", "ipc"] });
  let output = "";
  child.stdout.on("data", (chunk) => { output += chunk; });
  child.stderr.on("data", (chunk) => { output += chunk; });
  const exited = once(child, "exit");
  try {
    await new Promise((resolve, reject) => {
      const timeout = setTimeout(() => reject(new Error("synthetic startup timed out")), 20_000);
      child.once("message", (message) => {
        clearTimeout(timeout);
        if (message === "ready") resolve();
        else reject(new Error("unexpected synthetic startup response"));
      });
      child.once("exit", () => { clearTimeout(timeout); reject(new Error("synthetic startup exited early")); });
      child.once("error", (error) => { clearTimeout(timeout); reject(error); });
    });
    const get = (path) => new Promise((resolve, reject) => {
      const req = request({ host: "127.0.0.1", port, path, method: "GET",
        ca: readFileSync(join(stateDir, "identity.crt")), minVersion: "TLSv1.3",
        ecdhCurve: "X25519MLKEM768:SecP256r1MLKEM768", timeout: 5000 }, (response) => {
        response.resume();
        response.once("end", () => resolve(response.statusCode));
      });
      req.once("timeout", () => req.destroy(new Error("synthetic request timed out")));
      req.once("error", reject);
      req.end();
    });
    assert.equal(await get("/api/v1/health"), 200);
    assert.equal(await get("/api/v1/roots"), 401);
    child.send("shutdown");
    const timeout = setTimeout(() => child.kill(), 10_000);
    const [code, signal] = await exited;
    clearTimeout(timeout);
    assert.equal(code, 0);
    assert.equal(signal, null);
    assert.equal(existsSync(join(stateDir, "server.lock")), false);
    assert.equal(existsSync(join(stateDir, "state-format.json")), false);
    assert.equal(output.includes("BF&E server listening"), true);
  } finally {
    if (child.exitCode === null && child.signalCode === null) child.kill();
    await exited;
  }
});

function services(t) {
  const f = fixture(t);
  const securityStore = f.setCore(f.inventory.initializeSecurityState({ allowCreate: true }));
  const stateDir = f.inventory.stateDir;
  const pepper = readFileSync(join(stateDir, "pepper.bin"));
  const tokenStore = new DeviceTokenStore({ stateDir, pepper, securityStore });
  tokenStore.load();
  const guard = new PathGuard({ protectedDirs: [stateDir] });
  const rootsStore = new RootsStore({ stateDir, guard, securityStore });
  rootsStore.load();
  const pairingService = new PairingService({ stateDir, pepper, tokenStore, securityStore,
    serverInfo: { serverId: "11111111-1111-4111-8111-111111111111", url: "https://127.0.0.1:4710",
      fp: `sha256-${"a".repeat(64)}` } });
  return { ...f, securityStore, tokenStore, guard, rootsStore, pairingService };
}

function approve(s, rights = {}) {
  const minted = s.pairingService.mint({ tokenClass: "apk", rights });
  const keys = generateMlkemKeyPair();
  const pending = s.pairingService.exchange({ pairingToken: minted.qr.pair,
    deviceName: "synthetic", ephemeralPublicKeyB64: keys.publicKeySpkiB64 });
  s.pairingService.approvePending(pending.deviceId, s.pairingService.pendingCode(pending.deviceId));
  const delivery = s.pairingService.status(pending.receipt);
  s.pairingService.ack(pending.receipt, delivery.deliveryId);
  return { ...pending, ...delivery };
}

function reviewedUpdate(t) {
  const { inventory, rootsStore: roots, tokenStore, pairingService, lock } = services(t);
  const { stateDir } = inventory;
  const dir = join(stateDir, "..", "shared");
  mkdirSync(dir);
  const root = roots.register(roots.preview({ path: dir, label: "fixture", writable: true }).previewToken);
  const rights = { [root.id]: { read: true, edit: true } };
  const { token } = approve({ pairingService }, rights);
  const device = tokenStore.findByToken(token);
  const original = Buffer.from("\uFEFFfirst\r\nsecond\r\n");
  const file = join(dir, "note.txt");
  writeFileSync(file, original);
  const body = { rootId: root.id, path: "note.txt", content: "updated\r\n", bomPresent: true,
    baseHash: createHash("sha256").update(original).digest("hex") };
  const backups = new FileSaveBackups({ stateDir });
  const reopenAudit = () => new AuditLog({ stateDir, pepper: readFileSync(join(stateDir, "pepper.bin")) });
  const context = { backups, lock, audit: reopenAudit() };
  const prepare = () => preflightSave(roots, device, body);
  const backup = (review, patch, actor = device) =>
    backupReviewedUpdate(roots, actor, { ...body, ...patch }, review, context);
  return { roots, tokenStore, device, rights, dir, file, original, backups, prepare, backup, context, reopenAudit,
    destination: join(stateDir, "backups") };
}

test("private backup has a verified intent before copying and a redacted outcome after verification", (t) => {
  const { backups, prepare, backup, reopenAudit, context: { audit }, device, file } = reviewedUpdate(t);
  const read = () => readFileSync(audit.path, "utf8").trim().split("\n").map(line => JSON.parse(line));
  const save = backups.save.bind(backups);
  t.mock.method(backups, "save", (path, content) => {
    assert.equal(reopenAudit().inspectRecovery().dangling, 1);
    assert.equal(read().at(-1).type, "file.backup");
    save(path, content);
    assert.equal(read().at(-1).outcome, "intent");
  });
  const review = prepare();
  backup(review);
  const [intent, result] = read().slice(-2);
  assert.equal(intent.deviceId, device.deviceId);
  assert.equal(intent.rootId, review.rootId);
  assert.ok(intent.intentId);
  assert.equal(result.intentId, intent.intentId);
  assert.equal(result.type, "outcome");
  assert.equal(result.outcome, "backup_verified");
  for (const secret of [file, "note.txt", "first", "updated", review.hash, review.baseHash, review.sourceId]) {
    assert.equal(JSON.stringify([intent, result]).includes(secret), false);
  }
  assert.equal(reopenAudit().inspectRecovery().status, "clear");
});

for (const stage of ["intent", "copy", "outcome"]) {
  test(`interrupted private backup at ${stage} refuses further work without inventing a decision`, (t) => {
    const { prepare, backup, context: { audit }, backups, reopenAudit, destination, file, original } = reviewedUpdate(t);
    const review = prepare();
    const fail = () => { throw new Error("synthetic interruption"); };
    if (stage === "copy") t.mock.method(backups, "save", fail);
    else t.mock.method(audit, stage === "intent" ? "appendIntent" : "appendOutcome", fail);
    assert.throws(() => backup(review), /synthetic interruption/);
    assert.throws(prepare, { code: "NOT_READY" });
    assert.deepEqual(readFileSync(file), original);
    assert.equal(readdirSync(destination).length, stage === "outcome" ? 2 : 0);
    const fresh = reopenAudit();
    assert.equal(fresh.inspectRecovery().dangling, stage === "intent" ? 0 : 1);
    if (stage !== "intent") {
      assert.throws(() => fresh.reconcileOnStartup(), /recovery required/i);
      assert.equal(fresh.inspectRecovery().status, "ambiguous");
    }
  });
}

for (const defect of ["released lock", "unresolved", "corrupt", "wrong key", "wrong directory", "stale log", "full log"]) {
  test(`private backup refuses ${defect} before writing`, (t) => {
    const { context, reopenAudit, prepare, backup, destination, dir } = reviewedUpdate(t);
    const review = prepare();
    const { audit, lock } = context;
    if (defect === "released lock") lock.release();
    if (defect === "unresolved") audit.appendIntent("prior", { type: "file.backup" });
    if (defect === "corrupt") writeFileSync(audit.path, "invalid\n");
    if (defect === "full log") writeFileSync(audit.path, Buffer.alloc(20_000_000 - 100, 32));
    if (defect === "wrong key") context.audit = new AuditLog({ stateDir: join(audit.path, ".."), pepper: Buffer.alloc(32) });
    if (defect === "wrong directory") context.backups = new FileSaveBackups({ stateDir: join(dir, "other") });
    if (defect === "stale log") {
      audit.append({ type: "read" });
      reopenAudit().append({ type: "later" });
    }
    const before = readFileSync(audit.path);
    assert.throws(() => backup(review));
    assert.ok(readFileSync(audit.path).equals(before));
    assert.deepEqual(readdirSync(destination), []);
    assert.equal(existsSync(join(dir, "other")), false);
  });
}

test("a changed audit tail during the copy leaves the backup undecided and preserves the other writer", (t) => {
  const { context: { audit }, reopenAudit, prepare, backup, backups } = reviewedUpdate(t);
  const save = backups.save.bind(backups);
  t.mock.method(backups, "save", (path, content) => {
    save(path, content);
    reopenAudit().append({ type: "file.read", outcome: "ok" });
  });
  assert.throws(() => backup(prepare()), /audit recovery required/i);
  assert.throws(prepare, { code: "NOT_READY" });
  assert.equal(reopenAudit().inspectRecovery().dangling, 1);
  assert.equal(JSON.parse(readFileSync(audit.path, "utf8").trim().split("\n").at(-1)).type, "file.read");
});

for (const stage of ["appendIntent", "appendOutcome"]) {
  test(`backup blocks after ${stage} persists but reports failure`, (t) => {
    const { prepare, backup, context: { audit }, reopenAudit, destination, file, original } = reviewedUpdate(t);
    const append = audit[stage].bind(audit);
    t.mock.method(audit, stage, (...args) => {
      append(...args);
      throw new Error("failure after flush");
    });
    assert.throws(() => backup(prepare()), /failure after flush/);
    assert.throws(prepare, { code: "NOT_READY" });
    const fresh = reopenAudit();
    const persisted = stage === "appendOutcome";
    assert.equal(fresh.inspectRecovery().status, persisted ? "clear" : "ambiguous");
    assert.equal(fresh.verifyChain().count, persisted ? 2 : 1);
    assert.equal(readdirSync(destination).length, persisted ? 2 : 0);
    assert.deepEqual(readFileSync(file), original);
  });
}

for (const terminal of ["aborted", "ok", "unrelated", "duplicate"]) {
  test(`backup recovery refuses terminal evidence: ${terminal}`, (t) => {
    const { context: { audit }, reopenAudit } = reviewedUpdate(t);
    audit.appendIntent("copy", { type: "file.backup" });
    if (terminal === "unrelated") audit.append({ type: "read", intentId: "copy", outcome: "ok" });
    else if (terminal === "duplicate") {
      audit.appendOutcome("copy", "backup_verified");
      audit.appendOutcome("copy", "backup_verified");
    } else audit.appendOutcome("copy", terminal);
    const fresh = reopenAudit();
    assert.equal(fresh.inspectRecovery().status, terminal === "unrelated" ? "ambiguous" : "invalid");
    assert.throws(() => fresh.reconcileOnStartup(), /recovery required/i);
  });
}

test("a completed backup does not change legacy pairing reconciliation", (t) => {
  const { context: { audit }, reopenAudit } = reviewedUpdate(t);
  audit.appendIntent("copy", { type: "file.backup" });
  audit.appendOutcome("copy", "backup_verified");
  audit.appendIntent("pending", { type: "pairing.approve", deviceId: "synthetic" });
  assert.equal(reopenAudit().reconcileOnStartup(), 1);
  assert.equal(reopenAudit().inspectRecovery().status, "clear");
});

test("a stale APK grant cannot prepare or back up after removal, regrant, or revocation", (t) => {
  const { tokenStore, device, rights, prepare, backup, backups } = reviewedUpdate(t);
  t.mock.method(backups, "save", () => assert.fail("stale authorization reached backup"));
  const denied = { code: "FORBIDDEN", statusCode: 403 };
  const removed = prepare();
  const restored = prepare();
  tokenStore.updateDeviceRights(device.deviceId, {});
  assert.throws(prepare, denied);
  assert.throws(() => backup(removed), denied);
  tokenStore.updateDeviceRights(device.deviceId, rights);
  assert.throws(() => backup(restored), denied);
  const revoked = prepare();
  tokenStore.revokeDevice(device.deviceId);
  assert.throws(() => backup(revoked), denied);
  assert.throws(prepare, denied);
});

test("expired reviews and failed backups require a fresh review and release the source", (t) => {
  const { file, original, prepare, backup, backups } = reviewedUpdate(t);
  const expired = prepare();
  const now = performance.now();
  t.mock.method(performance, "now", () => now + 60_001);
  t.mock.method(backups, "save", () => { throw new Error("synthetic backup failure"); });
  assert.throws(() => backup(expired), { code: "FORBIDDEN" });
  assert.equal(backups.save.mock.callCount(), 0);
  const review = prepare();
  assert.throws(() => backup(review), /synthetic backup failure/);
  assert.throws(() => backup(review), { code: "FORBIDDEN" });
  assert.equal(backups.save.mock.callCount(), 1);
  assert.deepEqual(readFileSync(file), original);
  renameSync(file, file + ".released");
});

test("backup rechecks the approved grant inside the source handle and refuses replay or forged review", (t) => {
  const { tokenStore, roots, prepare, backup, backups } = reviewedUpdate(t);
  t.mock.method(backups, "save", () => assert.fail("invalid review reached backup"));
  const denied = { code: "FORBIDDEN", statusCode: 403 };
  const review = prepare();
  assert.throws(() => backup({ ...review }), denied);
  const inspect = roots.guard.withVerifiedUpdateSource.bind(roots.guard);
  t.mock.method(roots.guard, "withVerifiedUpdateSource", (root, path, limit, consume) =>
    inspect(root, path, limit, (source) => {
      tokenStore.bumpRightsEpoch();
      return consume(source);
    }));
  assert.throws(() => backup(review), denied);
  assert.throws(() => backup(review), denied);
  assert.equal(roots.guard.withVerifiedUpdateSource.mock.callCount(), 1);
});

test("disposable update holds Windows exclusion across the verified backup; original stays intact", (t) => {
  const { dir, file, device, original, backups, prepare, backup, destination } = reviewedUpdate(t);
  const conflict = { code: "CONFLICT", statusCode: 409 };
  for (const patch of [{ content: "other" }, { path: "other.txt" }, { baseHash: "0".repeat(64) }]) {
    assert.throws(() => backup(prepare(), patch), conflict);
  }
  assert.throws(() => backup(prepare(), {}, { ...device, deviceId: "unknown" }), { code: "FORBIDDEN" });
  const swapped = prepare();
  renameSync(file, file + ".parked");
  writeFileSync(file, original);
  const review = prepare();
  assert.equal(swapped.baseHash, review.baseHash);
  assert.notEqual(swapped.sourceId, review.sourceId);
  assert.match(review.sourceId, /^[0-9a-f]{64}$/);
  assert.throws(() => backup(swapped), conflict);
  assert.deepEqual(existsSync(destination) ? readdirSync(destination) : [], []);
  const save = backups.save.bind(backups);
  t.mock.method(backups, "save", (path, content) => {
    assert.throws(() => renameSync(file, file + ".swapped"), { code: /^(EPERM|EBUSY|EACCES)$/ });
    assert.throws(() => writeFileSync(file, "competitor"), { code: /^(EPERM|EBUSY|EACCES)$/ });
    save(path, content);
    const key = join(destination, createHash("sha256").update(path).digest("hex"));
    assert.deepEqual(readFileSync(key + ".bak"), original);
    assert.equal(JSON.parse(readFileSync(key + ".meta.json", "utf8")).contentHash, review.baseHash);
  });
  backup(review);
  assert.throws(() => backup(review), { code: "FORBIDDEN" });
  backups.recover();
  assert.equal(readdirSync(destination).length, 2);
  assert.deepEqual(readdirSync(dir).sort(), ["note.txt", "note.txt.parked"]);
  assert.deepEqual(readFileSync(file), original);
  const stale = prepare();
  writeFileSync(file, "external change");
  assert.throws(() => backup(stale), conflict);
  assert.equal(backups.save.mock.callCount(), 1);
});

test("explicit inventory reopens sanitized restored authority through the core without a header-version assumption", (t) => {
  const s = services(t);
  const oldDevice = approve(s);
  const source = s.securityStore.snapshot();
  s.securityStore.close();
  const pepper = readFileSync(join(s.inventory.stateDir, "pepper.bin"));
  const snapshot = SecurityStore.exportOfflineSnapshot({ stateDir: s.inventory.stateDir, pepper });
  const previous = process.env.BFE_STATE_DIR;
  process.env.BFE_STATE_DIR = join(s.inventory.stateDir, "restored");
  const inventory = new StateInventory();
  inventory.ensurePrivateState();
  const lock = new SingleInstanceLock({ stateDir: inventory.stateDir, bootId: inventory.bootId });
  lock.acquire();
  let restored;
  try {
    restored = SecurityStore.restoreSanitizedSnapshot({ stateDir: inventory.stateDir, pepper, snapshot });
    restored.close();
    for (const name of ["config.json", "pepper.bin", "admin.json", "audit.jsonl", "state-format.json"]) {
      writeFileSync(join(inventory.stateDir, name), readFileSync(join(s.inventory.stateDir, name)), { flag: "wx" });
    }
    restored = inventory.initializeSecurityState({ allowCreate: false });
    const state = restored.snapshot();
    assert.notEqual(state.metadata.lineage, source.metadata.lineage);
    assert.equal(state.metadata.securityEpoch, source.metadata.securityEpoch + 1);
    assert.equal(state.metadata.rightsEpoch, source.metadata.rightsEpoch + 1);
    assert.deepEqual(state.devices, []);
    assert.deepEqual(state.roots, []);
    const tokens = new DeviceTokenStore({ stateDir: inventory.stateDir, pepper, securityStore: restored });
    assert.equal(tokens.findByToken(oldDevice.token), null);
    assert.throws(() => inventory.initialize(), /explicit initialization/);
  } finally {
    restored?.close();
    lock.release();
    if (previous === undefined) delete process.env.BFE_STATE_DIR;
    else process.env.BFE_STATE_DIR = previous;
  }
});

test("API rejects mixed authority compositions before serving", (t) => {
  const s = services(t);
  const legacyTokens = new DeviceTokenStore({ stateDir: s.inventory.stateDir, pepper: Buffer.alloc(32) });
  const legacyRoots = new RootsStore({ stateDir: s.inventory.stateDir, guard: s.guard });
  assert.throws(() => buildApp({ tokenStore: s.tokenStore, rootsStore: legacyRoots }));
  assert.throws(() => buildApp({ tokenStore: legacyTokens, rootsStore: s.rootsStore }));
  assert.throws(() => buildApp({ tokenStore: legacyTokens, pairingService: s.pairingService }));
  assert.throws(() => createBridge(s.tokenStore, legacyRoots, "synthetic-boot"));
});

test("API revalidates the shared authority for each request and refuses a blocked core", async (t) => {
  const s = services(t);
  const approved = approve(s);
  const bridge = createBridge(s.tokenStore, s.rootsStore, "synthetic-boot");
  const app = buildApp({ ...s, bridge });
  t.after(() => app.close());
  for (const url of ["/api/v1/info", "/api/v1/roots"]) {
    assert.equal((await app.inject({ url })).statusCode, 401);
    assert.equal((await app.inject({ url, headers: { authorization: `Bearer ${approved.token}` } })).statusCode, 200);
  }
  s.securityStore.block();
  for (const url of ["/api/v1/info", "/api/v1/roots", "/api/v1/bridge-ticket"]) {
    const response = await app.inject({ method: url.endsWith("bridge-ticket") ? "POST" : "GET",
      url, headers: { authorization: `Bearer ${approved.token}` } });
    assert.equal(response.statusCode, 500);
    assert.deepEqual(response.json(), { error: { code: "INTERNAL", message: "Internal error" } });
  }
});

for (const action of ["block", "revoke", "rights"]) for (const welcomed of [false, true]) {
  test(`bridge ${action} revalidates tickets and ${welcomed ? "welcomed" : "pre-hello"} frames`, async (t) => {
    const s = services(t);
    const approved = approve(s);
    const bridge = createBridge(s.tokenStore, s.rootsStore, "synthetic-boot");
    const identity = { deviceId: approved.deviceId, tokenClass: "apk", rootIds: [],
      rightsEpoch: s.tokenStore.rightsEpoch(), securityEpoch: s.tokenStore.securityEpoch() };
    const connection = () => {
      let handler;
      const closed = [];
      const sent = [];
      return { closed, sent, receive: (frame) => handler(JSON.stringify(frame)),
        sendText: (text) => sent.push(JSON.parse(text)), close: (code) => closed.push(code),
        onMessage: (value) => { handler = value; }, onClose: () => {}, onPong: () => {} };
    };
    const live = connection();
    assert.equal(bridge.hub.attach(live, bridge.tickets.mint(identity)), true);
    if (welcomed) {
      await live.receive({ type: "hello", protocolVersion: PROTOCOL_VERSION, appVersion: "synthetic" });
      assert.equal(live.sent[0]?.type, "welcome");
    }
    const sentBefore = structuredClone(live.sent);
    const pendingTicket = bridge.tickets.mint(identity);
    if (action === "block") s.securityStore.block();
    if (action === "revoke") s.tokenStore.revokeDevice(approved.deviceId);
    if (action === "rights") s.tokenStore.updateDeviceRights(approved.deviceId, {});
    await live.receive(welcomed ? { type: "sync", openFiles: [] } : { type: "hello" });
    assert.deepEqual(live.closed, [4401]);
    assert.deepEqual(live.sent, sentBefore);
    const next = connection();
    assert.equal(bridge.hub.attach(next, pendingTicket), false);
    assert.deepEqual(next.closed, [4401]);
    assert.equal(bridge.hub.connectionCount(), 0);
    bridge.close();
  });
}

for (const scenario of ["unknown-marker", "missing-database", "mixed", "partial"]) {
  test(`entry point refuses ${scenario} before TLS/listeners or legacy defaults`, (t) => {
    const f = fixture(t);
    const { stateDir } = f.inventory;
    if (scenario !== "partial") writeFileSync(join(stateDir, "state-format.json"),
      JSON.stringify({ stateFormat: scenario === "unknown-marker" ? "unknown" : "sqlite-security-v1" }));
    if (scenario === "mixed") writeFileSync(join(stateDir, "tokens.json"), "{}");
    if (scenario === "partial") mkdirSync(join(stateDir, "authority"));
    f.lock.release();
    const index = new URL("../dist/index.js", import.meta.url).href;
    const tls = new URL("../dist/tls-identity.js", import.meta.url).href;
    const env = { ...process.env, BFE_STATE_DIR: stateDir, BFE_STATE_FORMAT: "sqlite-security-v1",
      BFE_BIND: "127.0.0.1", BFE_API_PORT: "4710", BFE_ADMIN_PORT: "4711" };
    if (["unknown-marker", "partial"].includes(scenario)) delete env.BFE_STATE_FORMAT;
    const child = spawnSync(process.execPath, ["--input-type=module", "-e", `
      import assert from "node:assert/strict";
      let listenReached = false, tlsReached = false;
      const { Server } = await import("node:net");
      Server.prototype.listen = () => { listenReached = true; throw new Error("TEST_LISTENER_REACHED"); };
      const { TlsIdentity } = await import(${JSON.stringify(tls)});
      TlsIdentity.prototype.initialize = () => { tlsReached = true; throw new Error("TEST_TLS_REACHED"); };
      try { await import(${JSON.stringify(index)}); }
      catch (error) { console.error(error.message); process.exitCode = 1; }
      assert.equal(listenReached, false);
      assert.equal(tlsReached, false);
    `], { env, encoding: "utf8", timeout: 15_000 });
    assert.equal(child.status, 1);
    assert.equal(child.error, undefined);
    assert.equal(`${child.stdout}${child.stderr}`.includes("TEST_"), false);
    for (const name of ["config.json", "pepper.bin", "pairing.json", "identity.key", "service.json"]) {
      assert.equal(existsSync(join(stateDir, name)), false);
    }
  });
}

async function sqliteRuntime(stateDir, { create = false, token } = {}, inspect) {
  async function freePort() {
    const server = createServer();
    server.listen(0, "127.0.0.1");
    await once(server, "listening");
    const port = server.address().port;
    await new Promise((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
    return port;
  }
  const port = await freePort();
  let adminPort = await freePort();
  if (adminPort === port) adminPort = await freePort();
  assert.notEqual(adminPort, port);
  const env = { ...process.env, BFE_STATE_DIR: stateDir, BFE_BIND: "127.0.0.1",
    BFE_API_PORT: String(port), BFE_ADMIN_PORT: String(adminPort) };
  if (create) env.BFE_STATE_FORMAT = "sqlite-security-v1";
  else delete env.BFE_STATE_FORMAT;
  const index = new URL("../dist/index.js", import.meta.url).href;
  const core = new URL("../dist/security-store.js", import.meta.url).href;
  const lock = new URL("../dist/single-instance.js", import.meta.url).href;
  const child = spawn(process.execPath, ["--input-type=module", "-e", `
    import assert from "node:assert/strict";
    import { existsSync } from "node:fs";
    import { join } from "node:path";
    const { SecurityStore } = await import(${JSON.stringify(core)});
    const { SingleInstanceLock } = await import(${JSON.stringify(lock)});
    let opened = false, closed = false, released = false;
    if (${JSON.stringify(!create)}) SecurityStore.createFresh = () => { throw Error("TEST_UNEXPECTED_CREATE"); };
    for (const name of ${JSON.stringify(create ? ["createFresh", "openExisting"] : ["openExisting"])}) {
      const open = SecurityStore[name];
      SecurityStore[name] = function (...args) { opened = true; return open.apply(this, args); };
    }
    const close = SecurityStore.prototype.close;
    SecurityStore.prototype.close = function () {
      if (!closed) assert.equal(existsSync(join(process.env.BFE_STATE_DIR, "server.lock")), true);
      closed = true;
      return close.call(this);
    };
    const release = SingleInstanceLock.prototype.release;
    SingleInstanceLock.prototype.release = function () {
      if (opened) assert.equal(closed, true, "core must close before lock release");
      released = true;
      return release.call(this);
    };
    process.on("message", (message) => { if (message === "shutdown") process.emit("SIGTERM"); });
    await import(${JSON.stringify(index)});
    process.on("exit", () => {
      assert.equal(opened && closed && released, true);
      console.log("TEST_ORDERED_SHUTDOWN");
    });
    process.send("ready");
  `], { env, stdio: ["ignore", "pipe", "pipe", "ipc"] });
  let output = "";
  child.stdout.on("data", (chunk) => { output += chunk; });
  child.stderr.on("data", (chunk) => { output += chunk; });
  const exited = once(child, "exit");
  try {
    await new Promise((resolve, reject) => {
      const timeout = setTimeout(() => reject(new Error("synthetic SQLite startup timed out")), 20_000);
      child.once("message", (message) => {
        clearTimeout(timeout);
        if (message === "ready") resolve();
        else reject(new Error("unexpected synthetic SQLite startup response"));
      });
      child.once("exit", () => { clearTimeout(timeout); reject(new Error("synthetic SQLite startup exited early")); });
      child.once("error", (error) => { clearTimeout(timeout); reject(error); });
    });
    const call = (path, { method = "GET", authenticated = false, body } = {}) => new Promise((resolve, reject) => {
      const payload = body === undefined ? undefined : JSON.stringify(body);
      const req = request({ host: "127.0.0.1", port, path, method,
        headers: { ...(authenticated && { authorization: `Bearer ${token}` }),
          ...(payload !== undefined && { "content-type": "application/json", "content-length": Buffer.byteLength(payload) }) },
        ca: readFileSync(join(stateDir, "identity.crt")), minVersion: "TLSv1.3",
        ecdhCurve: "X25519MLKEM768:SecP256r1MLKEM768", timeout: 5000 }, (response) => {
        let body = "";
        response.on("data", (chunk) => { body += chunk; });
        response.once("end", () => resolve({ status: response.statusCode, body: JSON.parse(body) }));
      });
      req.once("timeout", () => req.destroy(new Error("synthetic SQLite request timed out")));
      req.once("error", reject);
      req.end(payload);
    });
    assert.equal((await call("/api/v1/health")).status, 200);
    assert.equal((await call("/api/v1/roots")).status, 401);
    await inspect(call);
    child.send("shutdown");
    const timeout = setTimeout(() => child.kill(), 10_000);
    const [code, signal] = await exited;
    clearTimeout(timeout);
    assert.equal(code, 0);
    assert.equal(signal, null);
    assert.equal(existsSync(join(stateDir, "server.lock")), false);
    assert.equal(output.includes("TEST_ORDERED_SHUTDOWN"), true);
    assert.equal(output.includes("TEST_UNEXPECTED_CREATE"), false);
    if (token) assert.equal(output.includes(token), false);
  } finally {
    if (child.exitCode === null && child.signalCode === null) child.kill();
    await exited;
  }
}

test("SQLite explicit fresh TLS startup, marker-only reopen and encrypted sanitized restore reject the snapshot credential", { timeout: 60_000 }, async (t) => {
  const f = fixture(t);
  const { stateDir } = f.inventory;
  f.lock.release();
  await sqliteRuntime(stateDir, { create: true }, async (call) => {
    assert.equal((await call("/api/v1/file", { method: "PUT" })).status, 401);
  });
  assert.deepEqual(JSON.parse(readFileSync(join(stateDir, "state-format.json"), "utf8")),
    { stateFormat: "sqlite-security-v1" });
  assert.equal(existsSync(join(stateDir, "tokens.json")), false);
  assert.equal(existsSync(join(stateDir, "pairing.json")), false);
  const identity = readFileSync(join(stateDir, "identity.json"));
  const pepper = readFileSync(join(stateDir, "pepper.bin"));
  const filesDir = join(stateDir, "..", "editable-files");
  mkdirSync(filesDir);
  const filePath = join(filesDir, "example.txt");
  const fileBytes = Buffer.from("synthetic original file\r\n", "utf8");
  writeFileSync(filePath, fileBytes);
  f.lock.acquire();
  const securityStore = f.setCore(f.inventory.initializeSecurityState({ allowCreate: false }));
  const tokenStore = new DeviceTokenStore({ stateDir, pepper, securityStore });
  const rootsStore = new RootsStore({ stateDir, guard: new PathGuard({ protectedDirs: [stateDir] }), securityStore });
  rootsStore.load();
  const preview = rootsStore.preview({ path: filesDir, label: "Synthetic editable root", writable: true });
  const root = rootsStore.register(preview.previewToken);
  assert.equal(root.writable, true);
  const pairingService = new PairingService({ stateDir, pepper, tokenStore, securityStore,
    serverInfo: { ...JSON.parse(identity), url: "https://127.0.0.1:4710" } });
  const rights = { [root.id]: { read: true, edit: true } };
  const approved = approve({ pairingService }, rights);
  const original = securityStore.snapshot().metadata;
  assert.equal(tokenStore.findByToken(approved.token).deviceId, approved.deviceId);
  assert.deepEqual(tokenStore.getActiveDevice(approved.deviceId).rights, rights);
  const update = { rootId: root.id, path: "example.txt", content: "synthetic changed file\r\n",
    bomPresent: false, baseHash: createHash("sha256").update(fileBytes).digest("hex") };
  securityStore.close();
  f.lock.release();
  const archive = join(stateDir, "synthetic-security-backup.json");
  const passphrase = "synthetic Unit3 encrypted backup passphrase";
  const before = readFileSync(join(stateDir, "authority", "security.sqlite"));
  await withStoppedState(stateDir, () => exportBackup({ stateDir, outPath: archive, passphrase }));
  assert.deepEqual(readFileSync(join(stateDir, "authority", "security.sqlite")), before);
  assert.equal((await verifyBackup({ outPath: archive, passphrase })).files.length > 0, true);
  assert.equal(readFileSync(archive).includes(Buffer.from(approved.token)), false);
  await sqliteRuntime(stateDir, { token: approved.token }, async (call) => {
    const info = await call("/api/v1/info", { authenticated: true });
    assert.equal(info.status, 200);
    assert.equal(info.body.securityEpoch, original.securityEpoch);
    const roots = await call("/api/v1/roots", { authenticated: true });
    assert.equal(roots.status, 200);
    assert.equal(roots.body.roots.some((entry) => entry.rootId === root.id), true);
    const fileUrl = `/api/v1/file?rootId=${encodeURIComponent(root.id)}&path=example.txt`;
    const read = await call(fileUrl, { authenticated: true });
    assert.equal(read.status, 200);
    assert.equal(read.body.content, fileBytes.toString("utf8"));
    assert.equal(read.body.hash, update.baseHash);
    const refused = await call("/api/v1/file", { method: "PUT", authenticated: true, body: update });
    assert.equal(refused.status, 403);
    assert.deepEqual(refused.body, { error: { code: "FORBIDDEN", message: "Forbidden" } });
    assert.deepEqual(readFileSync(filePath), fileBytes);
    const after = await call(fileUrl, { authenticated: true });
    assert.equal(after.status, 200);
    assert.equal(after.body.hash, update.baseHash);
    assert.equal(after.body.content, fileBytes.toString("utf8"));
  });
  assert.deepEqual(readFileSync(join(stateDir, "identity.json")), identity);
  const restored = join(stateDir, "restored-state");
  const epochs = await restoreBackup({ stateDir: restored, inPath: archive, passphrase });
  assert.equal(epochs.securityEpoch, original.securityEpoch + 1);
  assert.equal(epochs.rightsEpoch, original.rightsEpoch + 1);
  assert.deepEqual(readFileSync(join(restored, "identity.json")), identity);
  await withStoppedState(restored, () => {
    const restoredCore = SecurityStore.openExisting({ stateDir: restored, pepper });
    try {
      const state = restoredCore.snapshot();
      assert.notEqual(state.metadata.lineage, original.lineage);
      assert.deepEqual(state.devices, []);
      assert.deepEqual(state.roots, []);
      assert.equal(state.pending, null);
      assert.equal(state.outstanding, null);
    } finally { restoredCore.close(); }
  });
  await sqliteRuntime(restored, { token: approved.token }, async (call) => {
    for (const path of ["/api/v1/info", "/api/v1/roots"]) {
      assert.equal((await call(path, { authenticated: true })).status, 401);
    }
    assert.equal((await call("/api/v1/file", { method: "PUT", authenticated: true, body: update })).status, 401);
    assert.deepEqual(readFileSync(filePath), fileBytes);
  });
  assert.equal(existsSync(join(restored, "tokens.json")), false);
  assert.equal(existsSync(join(restored, "pairing.json")), false);
});

for (const scenario of ["tokens", "pairing", "roots", "epoch", "unknown-marker", "missing-database", "ambiguous-audit", "unfinished-backup", "blocked-core", "tls-failure"]) {
  test(`SQLite ${scenario} startup refuses safely and closes any opened core before releasing its lock`, (t) => {
    const f = fixture(t);
    const { stateDir } = f.inventory;
    const store = f.setCore(f.inventory.initializeSecurityState({ allowCreate: true }));
    store.close();
    const pepper = readFileSync(join(stateDir, "pepper.bin"));
    if (scenario === "tokens" || scenario === "pairing") writeFileSync(join(stateDir, `${scenario}.json`), "{}");
    if (scenario === "roots" || scenario === "epoch") {
      const config = JSON.parse(readFileSync(join(stateDir, "config.json"), "utf8"));
      config[scenario === "roots" ? "roots" : "rootRightsEpoch"] = scenario === "roots" ? [] : 1;
      writeFileSync(join(stateDir, "config.json"), JSON.stringify(config));
    }
    if (scenario === "unknown-marker") writeFileSync(join(stateDir, "state-format.json"), '{"stateFormat":"unknown"}');
    if (scenario === "missing-database") rmSync(join(stateDir, "authority", "security.sqlite"));
    const recoveryRequired = scenario === "ambiguous-audit" || scenario === "unfinished-backup";
    if (recoveryRequired) {
      const audit = new AuditLog({ stateDir, pepper });
      audit.appendIntent("synthetic-unresolved", {
        type: scenario === "unfinished-backup" ? "file.backup" : "pairing.approve", deviceId: "synthetic",
      });
    }
    const before = ["config.json", "pepper.bin", "admin.json", "audit.jsonl", "state-format.json",
      ...(scenario === "missing-database" ? [] : ["authority/security.sqlite"])]
      .map((name) => [name, readFileSync(join(stateDir, name))]);
    f.lock.release();
    const index = new URL("../dist/index.js", import.meta.url).href;
    const core = new URL("../dist/security-store.js", import.meta.url).href;
    const tls = new URL("../dist/tls-identity.js", import.meta.url).href;
    const lock = new URL("../dist/single-instance.js", import.meta.url).href;
    const env = { ...process.env, BFE_STATE_DIR: stateDir, BFE_BIND: "127.0.0.1",
      BFE_API_PORT: "4710", BFE_ADMIN_PORT: "4711" };
    delete env.BFE_STATE_FORMAT;
    const openedExpected = recoveryRequired || ["blocked-core", "tls-failure"].includes(scenario);
    const child = spawnSync(process.execPath, ["--input-type=module", "-e", `
      import assert from "node:assert/strict";
      import { existsSync } from "node:fs";
      import { join } from "node:path";
      let listenReached = false;
      const { Server } = await import("node:net");
      Server.prototype.listen = () => { listenReached = true; throw Error("TEST_LISTENER_REACHED"); };
      const { TlsIdentity } = await import(${JSON.stringify(tls)});
      let tlsReached = false, opened = false, closed = false, released = false;
      TlsIdentity.prototype.initialize = () => {
        tlsReached = true;
        throw Error("synthetic-private-startup-canary");
      };
      const { SecurityStore } = await import(${JSON.stringify(core)});
      const open = SecurityStore.openExisting;
      SecurityStore.openExisting = function (opts) {
        const store = open.call(this, opts);
        opened = true;
        if (${JSON.stringify(scenario === "blocked-core")}) store.block();
        return store;
      };
      const close = SecurityStore.prototype.close;
      SecurityStore.prototype.close = function () {
        if (!closed) assert.equal(existsSync(join(process.env.BFE_STATE_DIR, "server.lock")), true);
        closed = true;
        return close.call(this);
      };
      const { SingleInstanceLock } = await import(${JSON.stringify(lock)});
      const release = SingleInstanceLock.prototype.release;
      SingleInstanceLock.prototype.release = function () {
        if (opened) assert.equal(closed, true);
        released = true;
        return release.call(this);
      };
      try { await import(${JSON.stringify(index)}); assert.fail("startup unexpectedly succeeded"); }
      catch (error) {
        assert.equal(error.message, ${JSON.stringify(recoveryRequired ?
          "BF&E startup recovery required." : "BF&E server startup refused.")});
        assert.equal(opened, ${JSON.stringify(openedExpected)});
        assert.equal(listenReached, false);
        assert.equal(tlsReached, ${JSON.stringify(scenario === "tls-failure")});
        assert.equal(released, true);
        assert.equal(existsSync(join(process.env.BFE_STATE_DIR, "server.lock")), false);
        console.log("TEST_SAFE_REFUSAL");
      }
    `], { env, encoding: "utf8", timeout: 15_000 });
    assert.equal(child.status, 0);
    assert.equal(child.error, undefined);
    assert.equal(child.stdout.trim(), "TEST_SAFE_REFUSAL");
    assert.equal(child.stderr, "");
    for (const [name, bytes] of before) assert.deepEqual(readFileSync(join(stateDir, name)), bytes);
    for (const name of ["identity.key", "identity.crt", "identity.json", "service.json", "server.lock"]) {
      assert.equal(existsSync(join(stateDir, name)), false);
    }
  });
}
