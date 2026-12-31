import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash, createHmac, randomUUID } from "node:crypto";
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, lstatSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { SecurityStore } from "../dist/security-store.js";
import { TlsIdentity } from "../dist/tls-identity.js";
import { ensurePrivateDirectory } from "../dist/windows-state-acl.js";
import { DeviceTokenStore } from "../dist/device-tokens.js";
import { RootsStore } from "../dist/roots-store.js";
import { PathGuard } from "../dist/pathguard.js";
import { buildApp } from "../dist/app.js";
import { BackupError, exportBackup, readEncryptedArchive, restoreBackup, restoreGateBackup, verifyBackup, writeEncryptedArchive } from "../dist/backup.js";
import { withStoppedState, writeStoppedBackup } from "../../scripts/backup.mjs";
import { capturePortableBackup, restorePortableBackup, verifyPortableBackup } from "../../scripts/portable-backup.mjs";
import { validateEvidence } from "../../scripts/evidence-capture.mjs";

const PASS = "synthetic archive passphrase only";
const pepper = Buffer.alloc(32, 93);
const rawToken = "synthetic-archive-token-canary";
const tokenHmac = createHmac("sha256", pepper).update(rawToken).digest("hex");
const hash = (n) => n.toString(16).padStart(64, "0");
let identityFiles;
function privateDir(path) { ensurePrivateDirectory(path); return path; }
function inventory(path) {
  return Object.fromEntries(readdirSync(path).sort().map((name) => {
    const child = join(path, name);
    return [name, lstatSync(child).isDirectory() ? inventory(child) : createHash("sha256").update(readFileSync(child)).digest("hex")];
  }));
}
async function fixture(t) {
  const base = join(tmpdir(), "opencode");
  mkdirSync(base, { recursive: true });
  const home = privateDir(join(base, `bfe-archive-${randomUUID()}`));
  t.after(() => rmSync(home, { recursive: true, force: true }));
  const stateDir = privateDir(join(home, "state"));
  if (!identityFiles) {
    const tls = new TlsIdentity({ stateDir });
    await tls.initialize();
    identityFiles = Object.fromEntries(["identity.json", "identity.key", "identity.crt"].map((name) => [name, readFileSync(join(stateDir, name))]));
  } else for (const [name, data] of Object.entries(identityFiles)) writeFileSync(join(stateDir, name), data, { mode: 0o600 });
  let metadata, operation;
  const now = Date.now();
  await withStoppedState(stateDir, () => {
    const store = SecurityStore.createFresh({ stateDir, pepper, now: () => now });
    try {
      const rights = { root1: { read: true, edit: false } };
      store.execute({ type: "root.register", root: { id: "root1", canonicalPath: "C:\\synthetic", label: "Synthetic", identity: "volume:file", writable: false } });
      store.execute({ type: "pairing.replace", outstanding: { secretHmac: hash(1), expiresAt: now + 120_000, tokenClass: "apk", rights, attempts: 0, nextAttemptAt: 0 } });
      store.execute({ type: "pairing.consume", secretHmac: hash(1), pending: { pendingId: "pending1", deviceId: "device1", receiptHmac: hash(2), expiresAt: now + 600_000, deliveryExpiresAt: null },
        device: { deviceId: "device1", name: "Synthetic", tokenClass: "apk", createdAt: new Date(now).toISOString(), expiresAt: new Date(now + 86400_000).toISOString(), approvedAt: null, tokenHmac: null, issuedSecurityEpoch: null, issuedRightsEpoch: null, rights, revokedAt: null, lastUsedAt: null } });
      operation = store.newOperation();
      store.execute({ type: "pairing.approve", pendingId: "pending1", tokenHmac, deliveryExpiresAt: now + 120_000 }, operation);
      assert.ok(store.authorize({ tokenHmac }));
      metadata = store.snapshot().metadata;
    } finally { store.close(); }
  });
  for (const [name, data] of Object.entries({
    "config.json": JSON.stringify({ profile: "lan-tls", caps: { viewBytes: 1024 } }),
    "pepper.bin": pepper, "admin.json": '{"hash":null}', "audit.jsonl": "",
    "state-format.json": '{"stateFormat":"sqlite-security-v1"}',
  })) writeFileSync(join(stateDir, name), data, { mode: 0o600 });
  const outPath = join(home, "backup.json");
  const capture = (source) => withStoppedState(stateDir, () => exportBackup({ stateDir, passphrase: PASS, outPath, source }));
  return { home, stateDir, outPath, capture, metadata, operation };
}
function assertSanitized(stateDir, metadata, operation) {
  const store = SecurityStore.openExisting({ stateDir, pepper });
  try {
    const state = store.snapshot();
    assert.notEqual(state.metadata.lineage, metadata.lineage);
    assert.ok(state.metadata.securityEpoch > metadata.securityEpoch);
    assert.ok(state.metadata.rightsEpoch > metadata.rightsEpoch);
    assert.deepEqual(state.devices, []);
    assert.deepEqual(state.roots, []);
    assert.equal(state.pending, null);
    assert.equal(state.outstanding, null);
    assert.equal(store.authorize({ tokenHmac }), null);
    assert.equal(store.readDelivery("pending1", hash(2)), null);
    assert.throws(() => store.execute({ type: "rights.advance" }, operation));
  } finally { store.close(); }
  assert.equal(existsSync(join(stateDir, "security.snapshot")), false);
  assert.equal(existsSync(join(stateDir, "tokens.json")), false);
  assert.equal(existsSync(join(stateDir, "pairing.json")), false);
  assert.equal(existsSync(join(stateDir, "server.lock")), false);
  for (const [name, bytes] of Object.entries(identityFiles)) assert.deepEqual(readFileSync(join(stateDir, name)), bytes);
}
test("new-format encrypted roundtrip preserves source bytes, sanitizes lineage and does not spill snapshot bytes", async (t) => {
  const f = await fixture(t);
  const before = inventory(f.stateDir);
  const bytes = Buffer.from("synthetic source\n");
  const source = { head: "a".repeat(40), files: [{ path: "file.txt", tracked: true, sha256: createHash("sha256").update(bytes).digest("hex"), data: bytes.toString("base64") }], deleted: ["removed.txt"] };
  const result = await f.capture(source);
  assert.deepEqual(inventory(f.stateDir), before);
  assert.ok(result.files.includes("security.snapshot"));
  assert.ok(!result.files.includes("authority/security.sqlite"));
  const archive = readFileSync(f.outPath, "utf8");
  assert.ok(!archive.includes(rawToken));
  assert.ok(!archive.includes(tokenHmac));
  const payload = await readEncryptedArchive({ inPath: f.outPath, passphrase: PASS });
  assert.equal(payload.stateArchiveFormat, "sqlite-security-snapshot-v1");
  assert.ok(!Buffer.from(payload.files["security.snapshot"], "base64").includes(Buffer.from(rawToken)));
  assert.ok(Buffer.from(payload.files["security.snapshot"], "base64").includes(Buffer.from(tokenHmac)), "private verifier history remains only inside ciphertext");
  assert.equal((await verifyBackup({ outPath: f.outPath, passphrase: PASS, requireSource: true })).sourceFiles, 1);
  const target = join(f.home, "restored");
  const epochs = await restoreBackup({ stateDir: target, inPath: f.outPath, passphrase: PASS });
  assert.equal(epochs.securityEpoch, f.metadata.securityEpoch + 1);
  assert.equal(epochs.rightsEpoch, f.metadata.rightsEpoch + 1);
  assertSanitized(target, f.metadata, f.operation);
  assert.deepEqual(inventory(f.stateDir), before);
  assert.deepEqual(readFileSync(join(target, "config.json")), readFileSync(join(f.stateDir, "config.json")));
  const gate = join(f.home, "gate");
  const report = await restoreGateBackup({ scratchDir: gate, inPath: f.outPath, passphrase: PASS });
  assert.equal(report.serverId, JSON.parse(identityFiles["identity.json"]).serverId);
  assert.equal(report.fp, JSON.parse(identityFiles["identity.json"]).fp);
  assert.equal(report.sourceFiles, 1);
  assert.deepEqual(readFileSync(join(gate, "repo", "file.txt")), bytes);
  assert.deepEqual(JSON.parse(readFileSync(join(gate, "source-manifest.json"))).deleted, ["removed.txt"]);
  assertSanitized(join(gate, "state"), f.metadata, f.operation);
});
for (const mode of ["missing-marker", "wrong-marker", "mixed-tokens", "mixed-config-roots", "mixed-config-epoch", "oversized-config", "journal", "wal", "shm", "unknown-authority", "unknown-root-db", "missing-admin", "missing-db", "foreign-db", "unresolved"]) {
  test(`new-format capture refuses ${mode} before archive creation`, async (t) => {
    const f = await fixture(t);
    const authority = join(f.stateDir, "authority");
    if (mode === "missing-marker") rmSync(join(f.stateDir, "state-format.json"));
    if (mode === "wrong-marker") writeFileSync(join(f.stateDir, "state-format.json"), '{"stateFormat":"unknown"}');
    if (mode === "mixed-tokens") writeFileSync(join(f.stateDir, "tokens.json"), "{}");
    if (mode === "mixed-config-roots") writeFileSync(join(f.stateDir, "config.json"), '{"roots":[]}');
    if (mode === "mixed-config-epoch") writeFileSync(join(f.stateDir, "config.json"), '{"rootRightsEpoch":12}');
    if (mode === "oversized-config") writeFileSync(join(f.stateDir, "config.json"), " ".repeat(1024 * 1024 + 1));
    if (["journal", "wal", "shm"].includes(mode)) writeFileSync(join(authority, `security.sqlite-${mode}`), "");
    if (mode === "unknown-authority") writeFileSync(join(authority, "other.sqlite"), "");
    if (mode === "unknown-root-db") writeFileSync(join(f.stateDir, "other.sqlite"), "");
    if (mode === "missing-admin") rmSync(join(f.stateDir, "admin.json"));
    if (mode === "missing-db") rmSync(join(authority, "security.sqlite"));
    if (mode === "foreign-db") writeFileSync(join(authority, "security.sqlite"), "foreign database");
    if (mode === "unresolved") {
      const store = SecurityStore.openExisting({ stateDir: f.stateDir, pepper, testFault: (point) => {
        if (point === "intent.committed") throw Error("synthetic unresolved intent");
      } });
      try { assert.throws(() => store.execute({ type: "rights.advance" })); }
      finally { store.close(); }
    }
    const before = inventory(f.stateDir);
    await assert.rejects(f.capture(), (error) => error instanceof BackupError && error.code === "INVALID_STATE");
    assert.equal(existsSync(f.outPath), false);
    assert.deepEqual(inventory(f.stateDir), before);
  });
}
for (const mode of ["snapshot-corrupt", "wrong-pepper", "missing-inner-format", "wrong-inner-format", "missing-snapshot", "mixed-tokens", "missing-admin", "missing-marker", "raw-database"]) {
  test(`new-format verify and restore refuse ${mode} without publishing a destination`, async (t) => {
    const f = await fixture(t);
    await f.capture();
    const payload = await readEncryptedArchive({ inPath: f.outPath, passphrase: PASS });
    if (mode === "snapshot-corrupt") payload.files["security.snapshot"] = Buffer.from('{"format":"bfe-security-snapshot-v1"}').toString("base64");
    if (mode === "wrong-pepper") payload.files["pepper.bin"] = Buffer.alloc(32, 94).toString("base64");
    if (mode === "missing-inner-format") delete payload.stateArchiveFormat;
    if (mode === "wrong-inner-format") payload.stateArchiveFormat = "unknown";
    if (mode === "missing-snapshot") delete payload.files["security.snapshot"];
    if (mode === "mixed-tokens") payload.files["tokens.json"] = Buffer.from("{}").toString("base64");
    if (mode === "missing-admin") delete payload.files["admin.json"];
    if (mode === "missing-marker") delete payload.files["state-format.json"];
    if (mode === "raw-database") payload.files["authority/security.sqlite"] = readFileSync(join(f.stateDir, "authority", "security.sqlite")).toString("base64");
    const corrupt = join(f.home, "invalid.json");
    await writeEncryptedArchive({ outPath: corrupt, passphrase: PASS, payload });
    await assert.rejects(verifyBackup({ outPath: corrupt, passphrase: PASS }), (error) => {
      assert.ok(error instanceof BackupError);
      assert.ok(!error.message.includes(f.home));
      assert.ok(!error.message.includes(tokenHmac));
      return true;
    });
    const target = join(f.home, "not-published");
    await assert.rejects(restoreBackup({ stateDir: target, inPath: corrupt, passphrase: PASS }), BackupError);
    assert.equal(existsSync(target), false);
  });
}
test("new-format capture requires the already-held offline lock", async (t) => {
  const f = await fixture(t);
  await assert.rejects(exportBackup({ stateDir: f.stateDir, outPath: f.outPath, passphrase: PASS }), BackupError);
  assert.equal(existsSync(f.outPath), false);
});
test("normal CLI publisher stages new-format verification before final-directory creation and preserves known-good output", async (t) => {
  const f = await fixture(t);
  const bytes = Buffer.from("synthetic source\n");
  const source = { head: "a".repeat(40), files: [{ path: "file.txt", tracked: true, sha256: createHash("sha256").update(bytes).digest("hex"), data: bytes.toString("base64") }], deleted: [] };
  const outDir = join(f.home, "normal-backup");
  const publish = (target) => withStoppedState(f.stateDir, () => writeStoppedBackup({ stateDir: f.stateDir, passphrase: PASS, outDir: target, source }));
  assert.equal((await publish(outDir)).sourceFiles, 1);
  const before = inventory(outDir);
  await assert.rejects(publish(outDir), { code: "BACKUP_TARGET_EXISTS" });
  assert.deepEqual(inventory(outDir), before);
  rmSync(join(f.stateDir, "admin.json"));
  const refused = join(f.home, "refused");
  await assert.rejects(publish(refused), { code: "INVALID_STATE" });
  assert.equal(existsSync(refused), false);
  assert.deepEqual(inventory(outDir), before);
  assert.ok(!readdirSync(f.home).some((name) => name.startsWith(".bfe-backup-")));
});
for (const mode of ["missing-audit", "corrupt-audit"]) {
  test(`new-format capture retains independent JSONL audit checks: ${mode}`, async (t) => {
    const f = await fixture(t);
    if (mode === "missing-audit") rmSync(join(f.stateDir, "audit.jsonl"));
    else writeFileSync(join(f.stateDir, "audit.jsonl"), '{"untrusted":"synthetic"}\n');
    await assert.rejects(f.capture(), { code: "INVALID_AUDIT" });
    assert.equal(existsSync(f.outPath), false);
  });
}

test("a restored v2 database can be captured and sanitized again without losing inert verifier history", async (t) => {
  const f = await fixture(t);
  await f.capture();
  const first = join(f.home, "first");
  await restoreBackup({ stateDir: first, inPath: f.outPath, passphrase: PASS });
  const before = inventory(first);
  const secondArchive = join(f.home, "second.json");
  await withStoppedState(first, () => exportBackup({ stateDir: first, outPath: secondArchive, passphrase: PASS }));
  assert.deepEqual(inventory(first), before);
  const payload = await readEncryptedArchive({ inPath: secondArchive, passphrase: PASS });
  const snapshot = JSON.parse(Buffer.from(payload.files["security.snapshot"], "base64"));
  assert.equal(snapshot.segments.length, 2);
  assert.equal(snapshot.segments[0].state.devices[0].tokenHmac, tokenHmac);
  assert.deepEqual(snapshot.segments[1].state.devices, []);
  const second = join(f.home, "second");
  const epochs = await restoreBackup({ stateDir: second, inPath: secondArchive, passphrase: PASS });
  assert.equal(epochs.securityEpoch, f.metadata.securityEpoch + 2);
  assert.equal(epochs.rightsEpoch, f.metadata.rightsEpoch + 2);
  assertSanitized(second, f.metadata, f.operation);
});

test("failed final marker publication cleans only owned staging and hides injected paths and secrets", async (t) => {
  const f = await fixture(t);
  await f.capture();
  const before = inventory(f.home);
  const target = join(f.home, "never-published");
  const module = new URL("../dist/backup.js", import.meta.url).href;
  const child = spawnSync(process.execPath, ["--input-type=module", "-e", `
    import assert from "node:assert/strict";
    import fs from "node:fs";
    import { syncBuiltinESMExports } from "node:module";
    const write = fs.writeFileSync;
    fs.writeFileSync = function (path, ...args) {
      if (String(path).endsWith("state-format.json") && String(path).includes(".bfe-restore-")) {
        throw Error(${JSON.stringify(`synthetic SQL ${f.home} ${rawToken} ${tokenHmac}`)});
      }
      return write.call(this, path, ...args);
    };
    syncBuiltinESMExports();
    const { restoreBackup } = await import(${JSON.stringify(module)});
    await assert.rejects(restoreBackup(${JSON.stringify({ stateDir: target, inPath: f.outPath, passphrase: PASS })}),
      { code: "INVALID_STATE", message: "invalid or unsupported security authority state" });
    console.log("static-refusal");
  `], { encoding: "utf8", timeout: 15_000 });
  assert.equal(child.status, 0, child.stderr);
  assert.equal(child.stdout.trim(), "static-refusal");
  assert.equal(child.stderr, "");
  assert.deepEqual(inventory(f.home), before);
  assert.equal(existsSync(target), false);
});
test("portable new-format evidence preserves raw authority inertly and prepares a sanitized runtime", async (t) => {
  const f = await fixture(t);
  const repo = privateDir(join(f.home, "checkout"));
  const git = (...args) => execFileSync("git", ["-c", "core.hooksPath=NUL", "-c", "commit.gpgsign=false", "-C", repo, ...args], { stdio: "ignore" });
  git("init", "--quiet");
  git("config", "user.name", "Fixture"); git("config", "user.email", "fixture@example.test");
  writeFileSync(join(repo, "file.txt"), "synthetic source\n");
  git("add", "file.txt"); git("commit", "--quiet", "-m", "fixture");
  // SQLite can retain free pages above the ordinary evidence-file cap after deletes.
  await withStoppedState(f.stateDir, () => {
    const db = new DatabaseSync(join(f.stateDir, "authority", "security.sqlite"));
    try { db.exec("CREATE TABLE scratch(bytes BLOB); INSERT INTO scratch VALUES(zeroblob(17825792)); DROP TABLE scratch;"); }
    finally { db.close(); }
  });
  assert.ok(lstatSync(join(f.stateDir, "authority", "security.sqlite")).size > 16 * 1024 * 1024);
  writeFileSync(join(f.stateDir, "server.lock"), '{"pid":2147483647,"bootId":"inert"}');
  privateDir(join(f.stateDir, "backups"));
  privateDir(join(f.stateDir, "backups", "inert"));
  writeFileSync(join(f.stateDir, "backups", "inert", "save.bin"), "synthetic saved file");
  const before = inventory(f.stateDir);
  const out = join(f.home, "portable");
  await capturePortableBackup({ repoDir: repo, stateDir: f.stateDir, outDir: out, passphrase: PASS });
  const archivePath = join(out, "evidence.bfe.json");
  const payload = await readEncryptedArchive({ inPath: archivePath, passphrase: PASS });
  assert.equal(payload.kind, "bfe-preservation-v2");
  assert.equal(payload.stateFormat, "sqlite-security-v1");
  assert.ok(!payload.entries.some((entry) => entry.path.endsWith("security.snapshot")));
  await verifyPortableBackup({ archivePath, passphrase: PASS });
  const scratchDir = join(f.home, ".bfe", "restores", "portable");
  await restorePortableBackup({ archivePath, passphrase: PASS, scratchDir, home: f.home });
  assert.deepEqual(inventory(join(scratchDir, "evidence", "state")), before);
  assertSanitized(join(scratchDir, "prepared", "state"), f.metadata, f.operation);
  assert.deepEqual(inventory(f.stateDir), before);
  assert.ok(!readdirSync(scratchDir).some((name) => name.includes("partial") || name.includes("preparation")));
  assert.equal(existsSync(join(scratchDir, "prepared", "state", "backups")), false);
});

test("the actual snapshot credential gets API 200 before capture and 401 after sanitized restore (injected, no listener)", async (t) => {
  const f = await fixture(t);
  async function response(stateDir) {
    return withStoppedState(stateDir, async () => {
      const store = SecurityStore.openExisting({ stateDir, pepper });
      const guard = new PathGuard();
      const tokenStore = new DeviceTokenStore({ stateDir, pepper, securityStore: store });
      const rootsStore = new RootsStore({ stateDir, guard, securityStore: store });
      const app = buildApp({ tokenStore, rootsStore, guard, listenerOrigin: "http://127.0.0.1:4710" });
      try { return await app.inject({ method: "GET", url: "/api/v1/roots", headers: { host: "127.0.0.1:4710", authorization: `Bearer ${rawToken}` } }); }
      finally { await app.close(); store.close(); }
    });
  }
  assert.equal((await response(f.stateDir)).statusCode, 200);
  await f.capture();
  const target = join(f.home, "restored");
  await restoreBackup({ stateDir: target, inPath: f.outPath, passphrase: PASS });
  assert.equal((await response(target)).statusCode, 401);
});

for (const mode of ["downgrade", "wrong-format", "missing-marker", "mixed-tokens", "sidecar", "unknown-authority", "database-corruption"]) {
  test(`portable new-format authenticated manifest refuses ${mode} before extraction`, async (t) => {
    const f = await fixture(t);
    const entries = ["repo", "git", "state", "state/authority"].map((path) => ({ path, type: "directory", sddl: "synthetic-acl" }));
    const file = (path, data) => ({ path, type: "file", sddl: "synthetic-acl", data: data.toString("base64"), sha256: createHash("sha256").update(data).digest("hex") });
    for (const name of readdirSync(f.stateDir)) {
      if (name !== "authority") entries.push(file(`state/${name}`, readFileSync(join(f.stateDir, name))));
    }
    entries.push(file("state/authority/security.sqlite", readFileSync(join(f.stateDir, "authority", "security.sqlite"))));
    const snapshot = { kind: "bfe-preservation-v2", stateFormat: "sqlite-security-v1", createdAt: new Date().toISOString(), repoHead: "a".repeat(40), entries, deleted: [], excluded: [], consistency: "quiescent-double-read-not-atomic" };
    if (mode === "downgrade") { snapshot.kind = "bfe-preservation-v1"; delete snapshot.stateFormat; }
    if (mode === "wrong-format") snapshot.stateFormat = "unknown";
    if (mode === "missing-marker") snapshot.entries = entries.filter((entry) => entry.path !== "state/state-format.json");
    if (mode === "mixed-tokens") entries.push(file("state/tokens.json", Buffer.from("{}")));
    if (mode === "sidecar") entries.push(file("state/authority/security.sqlite-journal", Buffer.alloc(0)));
    if (mode === "unknown-authority") entries.push(file("state/authority/other.db", Buffer.alloc(0)));
    if (mode === "database-corruption") {
      const index = entries.findIndex((entry) => entry.path === "state/authority/security.sqlite");
      entries[index] = file(entries[index].path, Buffer.from("foreign database"));
    }
    assert.throws(() => validateEvidence(snapshot));
    await writeEncryptedArchive({ outPath: f.outPath, passphrase: PASS, payload: snapshot });
    await assert.rejects(verifyPortableBackup({ archivePath: f.outPath, passphrase: PASS }), { code: "ARCHIVE_CONTENT" });
    const scratchDir = join(f.home, ".bfe", "restores", "refused");
    await assert.rejects(restorePortableBackup({ archivePath: f.outPath, passphrase: PASS, scratchDir, home: f.home }), { code: "ARCHIVE_CONTENT" });
    assert.equal(existsSync(scratchDir), false);
    assert.equal(existsSync(join(f.home, ".bfe")), false);
  });
}

function reviewChild(f, body) {
  const child = spawnSync(process.execPath, ["--input-type=module", "-e", `
    import assert from "node:assert/strict";
    import fs from "node:fs";
    import { join, dirname } from "node:path";
    import { syncBuiltinESMExports } from "node:module";
    const f = ${JSON.stringify({ home: f.home, stateDir: f.stateDir, outPath: f.outPath })};
    const secret = ${JSON.stringify(PASS)};
    const modules = ${JSON.stringify({
      backup: new URL("../dist/backup.js", import.meta.url).href,
      script: new URL("../../scripts/backup.mjs", import.meta.url).href,
      evidence: new URL("../../scripts/evidence-capture.mjs", import.meta.url).href,
      portable: new URL("../../scripts/portable-backup.mjs", import.meta.url).href,
      lock: new URL("../dist/single-instance.js", import.meta.url).href,
      acl: new URL("../dist/windows-state-acl.js", import.meta.url).href,
    })};
    const bytes = Buffer.from("synthetic source");
    const source = { head: "a".repeat(40), files: [{ path: "file.txt", tracked: true,
      sha256: (await import("node:crypto")).createHash("sha256").update(bytes).digest("hex"),
      data: bytes.toString("base64") }], deleted: [] };
    ${body}
    console.log("review-pass");
  `], { encoding: "utf8", timeout: 30_000 });
  assert.equal(child.status, 0, child.stderr || child.error?.message);
  assert.equal(child.stdout.trim(), "review-pass");
}

for (const mode of ["bare-current-pid", "same-process-server-lock"]) {
  test(`M1 capture refuses ${mode} and preserves marker bytes`, async (t) => {
    const f = await fixture(t);
    reviewChild(f, `
      const { exportBackup } = await import(modules.backup);
      const path = join(f.stateDir, "server.lock");
      ${mode === "bare-current-pid" ? `
        fs.writeFileSync(path, JSON.stringify({pid:process.pid,bootId:"not-an-offline-owner"}));
      ` : `
        const { SingleInstanceLock } = await import(modules.lock);
        const serverLock = new SingleInstanceLock({stateDir:f.stateDir});
        serverLock.acquire();
      `}
      const before = fs.readFileSync(path);
      await assert.rejects(exportBackup({stateDir:f.stateDir,outPath:f.outPath,passphrase:secret}), {code:"INVALID_STATE"});
      assert.deepEqual(fs.readFileSync(path),before);
      assert.equal(fs.existsSync(f.outPath),false);
    `);
  });
}
test("M1 a marker appearing at offline acquisition is never recovered or deleted", async (t) => {
  const f = await fixture(t);
  reviewChild(f, `
    const path = join(f.stateDir,"server.lock");
    const marker = Buffer.from('{"pid":2147483647,"bootId":"appeared-at-acquisition"}');
    const stat = fs.lstatSync;
    let injected = false;
    fs.lstatSync = function(input, ...args) {
      const value = stat.call(this,input,...args);
      if(input===path && !value && !injected) { injected=true; fs.writeFileSync(path,marker); }
      return value;
    };
    syncBuiltinESMExports();
    const {withStoppedState}=await import(modules.script);
    let entered=false;
    await assert.rejects(withStoppedState(f.stateDir,()=>{entered=true;}));
    assert.equal(injected,true);
    assert.equal(entered,false);
    assert.deepEqual(fs.readFileSync(path),marker);
    assert.equal(fs.existsSync(path+".recovery"),false);
  `);
});
test("M1 native write exclusion prevents same-PID boot-marker substitution", async (t) => {
  const f = await fixture(t);
  reviewChild(f, `
    const {withStoppedState}=await import(modules.script);
    const {assertOfflineStateLock}=await import(modules.backup);
    const path=join(f.stateDir,"server.lock");
    let replacement;
    await withStoppedState(f.stateDir,async()=>{
      const marker=JSON.parse(fs.readFileSync(path,"utf8"));
      replacement=Buffer.from(JSON.stringify({...marker,bootId:"same-pid-other-owner"}));
      assert.throws(()=>fs.writeFileSync(path,replacement));
      assertOfflineStateLock(f.stateDir);
      assert.equal(JSON.parse(fs.readFileSync(path,"utf8")).bootId,marker.bootId);
    });
    assert.equal(fs.existsSync(path),false);
    assert.equal(fs.existsSync(f.outPath),false);
  `);
});
test("M1 delete exclusion prevents same-byte replacement; repeated release leaves a subsequent marker untouched", async (t) => {
  const f = await fixture(t);
  reviewChild(f, `
    const {acquireOfflineStateLock,assertOfflineStateLock}=await import(modules.backup);
    const path=join(f.stateDir,"server.lock");
    let markerBytes, replacement;
    const owned=acquireOfflineStateLock(f.stateDir);
    try {
      markerBytes=fs.readFileSync(path);
      assert.throws(()=>fs.unlinkSync(path));
      assertOfflineStateLock(f.stateDir);
    } finally {owned.release();}
    fs.writeFileSync(path,markerBytes);
    replacement=fs.lstatSync(path);
    assert.throws(()=>assertOfflineStateLock(f.stateDir),{code:"INVALID_STATE"});
    owned.release();
    assert.deepEqual(fs.readFileSync(path),markerBytes);
    assert.equal(fs.lstatSync(path).ino,replacement.ino);
  `);
});
for (const mode of ["partial-write", "flush"]) {
  test(`M1 native ${mode} failure removes only its acquired marker by handle`, async (t) => {
    const f = await fixture(t);
    reviewChild(f, `
      const {default:koffi}=await import("koffi");
      const load=koffi.load;
      let injected=false, disposed=0;
      koffi.load=function(...args){
        const library=load.apply(this,args);
        const func=library.func;
        library.func=function(declaration,...rest){
          const native=func.call(this,declaration,...rest);
          if(String(declaration).includes(" WriteFile(")) return (...values)=>{
            if(${JSON.stringify(mode)}==="partial-write" && !injected){
              injected=true;
              native(values[0],values[1],1,values[3],values[4]);
              return 0;
            }
            return native(...values);
          };
          if(String(declaration).includes(" FlushFileBuffers(")) return (...values)=>{
            if(${JSON.stringify(mode)}==="flush" && !injected){injected=true;return 0;}
            return native(...values);
          };
          if(String(declaration).includes(" SetFileInformationByHandle(")) return (...values)=>{
            disposed++; return native(...values);
          };
          return native;
        };
        return library;
      };
      const {withStoppedState}=await import(modules.script);
      let entered=false;
      await assert.rejects(withStoppedState(f.stateDir,()=>{entered=true;}));
      assert.equal(injected,true);
      assert.equal(entered,false);
      assert.equal(disposed,1);
      assert.equal(fs.existsSync(join(f.stateDir,"server.lock")),false);
      assert.equal(fs.existsSync(join(f.stateDir,"server.lock.recovery")),false);
    `);
  });
}
test("M1 retained native exclusion prevents replacement through disposition and never unlinks a path", async (t) => {
  const f = await fixture(t);
  reviewChild(f, `
    const {default:koffi}=await import("koffi");
    const load=koffi.load;
    let disposition=0, refused=false, pathDeletes=0;
    const path=join(f.stateDir,"server.lock");
    const unlink=fs.unlinkSync;
    fs.unlinkSync=function(input,...args){
      if(input===path) pathDeletes++;
      return unlink.call(this,input,...args);
    };
    koffi.load=function(...args){
      const library=load.apply(this,args),func=library.func;
      library.func=function(declaration,...rest){
        const native=func.call(this,declaration,...rest);
        if(String(declaration).includes(" SetFileInformationByHandle(")) return (...values)=>{
          disposition++;
          assert.throws(()=>fs.renameSync(path,path+".replaced"));
          refused=true;
          return native(...values);
        };
        return native;
      };
      return library;
    };
    syncBuiltinESMExports();
    const {withStoppedState}=await import(modules.script);
    await withStoppedState(f.stateDir,()=>{
      assert.throws(()=>fs.writeFileSync(path,"replacement"));
      assert.throws(()=>fs.renameSync(path,path+".other"));
    });
    assert.equal(disposition,1);
    assert.equal(refused,true);
    assert.equal(pathDeletes,0);
    assert.equal(fs.existsSync(path),false);
    fs.writeFileSync(path,"post-release competing marker");
    assert.equal(fs.readFileSync(path,"utf8"),"post-release competing marker");
  `);
});
test("M2 normal publication refuses a non-private destination parent before staging", async (t) => {
  const f = await fixture(t);
  reviewChild(f, `
    const {ensurePrivateDirectory}=await import(modules.acl);
    const {withStoppedState,writeStoppedBackup}=await import(modules.script);
    const parent=join(f.home,"shared");
    fs.mkdirSync(parent);
    assert.throws(()=>ensurePrivateDirectory(parent));
    await assert.rejects(withStoppedState(f.stateDir,()=>writeStoppedBackup({
      stateDir:f.stateDir,passphrase:secret,outDir:join(parent,"new"),source
    })));
    assert.deepEqual(fs.readdirSync(parent),[]);
  `);
});
test("M2 substituted staging wrapper is neither published nor recursively removed", async (t) => {
  const f = await fixture(t);
  reviewChild(f, `
    const target=join(f.home,"wrapper-output");
    const mkdtemp=fs.mkdtempSync, stat=fs.lstatSync;
    let wrapper, moved, checks=0;
    fs.mkdtempSync=function(prefix,...args){
      const value=mkdtemp.call(this,prefix,...args);
      if(dirname(value)===f.home && String(prefix).includes(".bfe-backup-")) wrapper=value;
      return value;
    };
    fs.lstatSync=function(path,...args){
      const value=stat.call(this,path,...args);
      if(path===target && !value && ++checks===2) {
        moved=wrapper+"-retained";
        fs.renameSync(wrapper,moved);
        fs.mkdirSync(wrapper);
        fs.writeFileSync(join(wrapper,"foreign.txt"),"do not delete");
      }
      return value;
    };
    syncBuiltinESMExports();
    const {withStoppedState,writeStoppedBackup}=await import(modules.script);
    await assert.rejects(withStoppedState(f.stateDir,()=>writeStoppedBackup({
      stateDir:f.stateDir,passphrase:secret,outDir:target,source
    })));
    assert.ok(moved);
    assert.equal(fs.readFileSync(join(wrapper,"foreign.txt"),"utf8"),"do not delete");
    assert.ok(fs.existsSync(join(moved,"private","backup.bfe.json")));
    assert.equal(fs.existsSync(target),false);
  `);
});
test("M2 Windows late empty-directory collision is not replaced or deleted", async (t) => {
  const f = await fixture(t);
  reviewChild(f, `
    const target=join(f.home,"late-output"), stat=fs.lstatSync;
    let checks=0, identity;
    fs.lstatSync=function(path,...args){
      const value=stat.call(this,path,...args);
      if(path===target && !value && ++checks===2) {
        fs.mkdirSync(target); identity=stat(target);
      }
      return value;
    };
    syncBuiltinESMExports();
    const {withStoppedState,writeStoppedBackup}=await import(modules.script);
    await assert.rejects(withStoppedState(f.stateDir,()=>writeStoppedBackup({
      stateDir:f.stateDir,passphrase:secret,outDir:target,source
    })));
    assert.ok(identity);
    assert.equal(stat(target).ino,identity.ino);
    assert.deepEqual(fs.readdirSync(target),[]);
  `);
});
test("M3 normal state aggregate is refused before bulk input reads", async (t) => {
  const f = await fixture(t);
  reviewChild(f, `
    const names=["audit.jsonl","audit.jsonl.1","audit.jsonl.2"];
    for(const name of names) if(!fs.existsSync(join(f.stateDir,name))) fs.writeFileSync(join(f.stateDir,name),"");
    const stat=fs.lstatSync, read=fs.readFileSync;
    let bulkReads=0;
    fs.lstatSync=function(path,...args){
      const value=stat.call(this,path,...args);
      if(names.some(name=>path===join(f.stateDir,name))) {
        const fake=Object.create(value); Object.defineProperty(fake,"size",{value:120*1024*1024}); return fake;
      }
      return value;
    };
    fs.readFileSync=function(path,...args){
      if(String(path).startsWith(f.stateDir) && !String(path).endsWith("server.lock") &&
        !String(path).endsWith("state-format.json")) bulkReads++;
      return read.call(this,path,...args);
    };
    syncBuiltinESMExports();
    const {withStoppedState}=await import(modules.script);
    const {exportBackup}=await import(modules.backup);
    await assert.rejects(withStoppedState(f.stateDir,()=>exportBackup({
      stateDir:f.stateDir,outPath:f.outPath,passphrase:secret
    })),{code:"ARCHIVE_TOO_LARGE"});
    assert.equal(bulkReads,0);
    assert.equal(fs.existsSync(f.outPath),false);
  `);
});
test("M3 generic payload accounts aggregate JSON expansion before serialization", async (t) => {
  const f = await fixture(t);
  reviewChild(f, `
    const stringify=JSON.stringify, byteLength=Buffer.byteLength;
    let serialized=false;
    JSON.stringify=function(value,...args){
      if(value && value.budgetFixture) {serialized=true; throw Error("serialized-before-budget");}
      return stringify.call(this,value,...args);
    };
    Buffer.byteLength=function(value,...args){
      return value==="budget-leaf" ? 200*1024*1024 : byteLength.call(this,value,...args);
    };
    const {writeEncryptedArchive}=await import(modules.backup);
    await assert.rejects(writeEncryptedArchive({payload:{budgetFixture:true,a:"budget-leaf",b:"budget-leaf"},
      passphrase:secret,outPath:f.outPath}),{code:"ARCHIVE_TOO_LARGE"});
    assert.equal(serialized,false);
    assert.equal(fs.existsSync(f.outPath),false);
  `);
});
for (const mode of ["state", "source"]) {
  test(`M3 ${mode} growing file is refused without an unbounded EOF read`, async (t) => {
    const f = await fixture(t);
    reviewChild(f, `
      const target=${mode === "state" ? 'join(f.stateDir,"admin.json")' : 'join(f.home,"growing.txt")'};
      ${mode === "source" ? 'fs.writeFileSync(target,"small");' : ""}
      const stat=fs.lstatSync, read=fs.readFileSync;
      let grew=false, unbounded=0;
      fs.lstatSync=function(path,...args){
        const value=stat.call(this,path,...args);
        if(path===target && !grew) {grew=true;fs.appendFileSync(target,Buffer.alloc(1024*1024));}
        return value;
      };
      fs.readFileSync=function(path,...args){
        if(path===target) unbounded++;
        return read.call(this,path,...args);
      };
      syncBuiltinESMExports();
      const {withStoppedState,captureSource}=await import(modules.script);
      const {exportBackup}=await import(modules.backup);
      ${mode === "state" ? `
        await assert.rejects(withStoppedState(f.stateDir,()=>exportBackup({
          stateDir:f.stateDir,outPath:f.outPath,passphrase:secret
        })));
      ` : `
        const readGit=(_dir,...args)=>Buffer.from(args[0]==="rev-parse" ? "a".repeat(40) :
          args[0]==="ls-files" && args.includes("--others") ? "" : "growing.txt\\0");
        assert.throws(()=>captureSource(f.home,readGit));
      `}
      assert.equal(grew,true);
      assert.equal(unbounded,0);
      assert.equal(fs.existsSync(f.outPath),false);
    `);
  });
}
test("M3 bounded handle growth reads at most the admitted size plus one byte", async (t) => {
  const f = await fixture(t);
  reviewChild(f, `
    const target=join(f.home,"handle-growth.txt");
    fs.writeFileSync(target,"small");
    const open=fs.openSync, read=fs.readSync;
    let handle, grew=false, requested=0;
    fs.openSync=function(path,...args) {
      const fd=open.call(this,path,...args);
      if(path===target) handle=fd;
      return fd;
    };
    fs.readSync=function(fd,buffer,offset,length,...args) {
      if(fd===handle) {
        requested+=length;
        if(!grew) {grew=true;fs.appendFileSync(target,Buffer.alloc(1024*1024));}
      }
      return read.call(this,fd,buffer,offset,length,...args);
    };
    syncBuiltinESMExports();
    const {readBackupFile}=await import(modules.backup);
    assert.throws(()=>readBackupFile(target,5),{code:"INVALID_STATE"});
    assert.equal(grew,true);
    assert.equal(requested,6);
  `);
});
test("M3 metadata preflight counts base64/JSON expansion and preserves the existing payload ceiling", async (t) => {
  const f = await fixture(t);
  reviewChild(f, `
    const {assertBackupPayloadSize,backupBase64Size}=await import(modules.backup);
    for(const value of [{text:'"\\\\\\u0000\\b\\n\\ud800\\ud83d\\ude00'},[null,1,true,""],{optional:undefined},Array(3)]) {
      assert.equal(assertBackupPayloadSize(value),Buffer.byteLength(JSON.stringify(value)));
    }
    const limit=Math.floor((512*1024*1024-4096)*3/4);
    const empty=assertBackupPayloadSize({v:2,data:""});
    assert.equal(assertBackupPayloadSize({v:2,data:""},limit-empty),limit);
    assert.throws(()=>assertBackupPayloadSize({v:2,data:""},limit-empty+1),{code:"ARCHIVE_TOO_LARGE"});
    assert.equal(backupBase64Size(17*1024*1024),4*Math.ceil(17*1024*1024/3));
    const values=["","a","aa","aaa","aaaa"];
    for(const value of values) assert.equal(backupBase64Size(Buffer.byteLength(value)),Buffer.from(value).toString("base64").length);
  `);
});
test("M3 serialization hooks cannot bypass the preflight or allocate input through getters", async (t) => {
  const f = await fixture(t);
  reviewChild(f, `
    const {writeEncryptedArchive}=await import(modules.backup);
    let hooks=0;
    const array=[];
    array.toJSON=()=>{hooks++;return "must not run";};
    const getter={};
    Object.defineProperty(getter,"data",{enumerable:true,get(){hooks++;return "must not run";}});
    for(const payload of [{array},getter]) {
      await assert.rejects(writeEncryptedArchive({payload,passphrase:secret,outPath:f.outPath}));
      assert.equal(hooks,0);
    }
    assert.equal(fs.existsSync(f.outPath),false);
  `);
});
test("M3 portable aggregate is rejected from metadata before any state body read", async (t) => {
  const f = await fixture(t);
  const repo = privateDir(join(f.home, "budget-checkout"));
  const state = privateDir(join(f.home, "budget-state"));
  const git = (...args) => execFileSync("git", ["-c", "core.hooksPath=NUL", "-c", "commit.gpgsign=false", "-C", repo, ...args], { stdio: "ignore" });
  git("init", "--quiet"); git("config", "user.name", "Fixture"); git("config", "user.email", "fixture@example.test");
  writeFileSync(join(repo, "file.txt"), "synthetic");
  git("add", "file.txt"); git("commit", "--quiet", "-m", "fixture");
  for (let index = 0; index < 9; index++) writeFileSync(join(state, `part${index}.bin`), "");
  reviewChild(f, `
    const state=join(f.home,"budget-state"), repo=join(f.home,"budget-checkout");
    const stat=fs.lstatSync, read=fs.readFileSync;
    let stateReads=0;
    fs.lstatSync=function(path,...args) {
      const value=stat.call(this,path,...args);
      if(dirname(String(path))===state && String(path).endsWith(".bin")) {
        const fake=Object.create(value);Object.defineProperty(fake,"size",{value:16*1024*1024});return fake;
      }
      return value;
    };
    fs.readFileSync=function(path,...args) {
      if(dirname(String(path))===state && String(path).endsWith(".bin")) stateReads++;
      return read.call(this,path,...args);
    };
    syncBuiltinESMExports();
    const {captureEvidence}=await import(modules.evidence);
    assert.throws(()=>captureEvidence({repoDir:repo,stateDir:state}));
    assert.equal(stateReads,0);
  `);
});
for (const mode of ["read", "comparison"]) {
  test(`M3 bounded extraction preserves static RESTORE_FILE_CHECK on ${mode} failure`, async (t) => {
    const f = await fixture(t);
    const data = Buffer.from("bounded synthetic evidence");
    await writeEncryptedArchive({ outPath: f.outPath, passphrase: PASS, payload: {
      kind: "bfe-preservation-v1", createdAt: new Date().toISOString(), repoHead: "a".repeat(40),
      deleted: [], excluded: [], consistency: "quiescent-double-read-not-atomic",
      entries: [
        ...["repo", "git", "state"].map((path) => ({ path, type: "directory", sddl: "synthetic-acl" })),
        { path: "state/data.bin", type: "file", sddl: "synthetic-acl", data: data.toString("base64"),
          sha256: createHash("sha256").update(data).digest("hex") },
      ],
    } });
    reviewChild(f, `
      const open=fs.openSync, read=fs.readSync, paths=new Map();
      let injected=false;
      fs.openSync=function(path,...args) {
        const fd=open.call(this,path,...args);paths.set(fd,String(path));return fd;
      };
      fs.readSync=function(fd,buffer,offset,length,...args) {
        const target=paths.get(fd)?.endsWith(join("evidence","state","data.bin"));
        ${mode === "read" ? 'if(target) {injected=true;throw Error("synthetic-private-read-canary");}' : ""}
        const count=read.call(this,fd,buffer,offset,length,...args);
        ${mode === "comparison" ? "if(target && count) {injected=true;buffer[offset]^=1;}" : ""}
        return count;
      };
      syncBuiltinESMExports();
      const {extractPortableBackup}=await import(modules.portable);
      const target=join(f.home,".bfe","restores","bounded-failure");
      await assert.rejects(extractPortableBackup({archivePath:f.outPath,passphrase:secret,
        scratchDir:target,home:f.home}),error=>{
          assert.equal(error.code,"RESTORE_FILE_CHECK");
          assert.equal(error.message.includes("synthetic-private-read-canary"),false);
          assert.equal(error.message.includes(f.home),false);
          return true;
        });
      assert.equal(injected,true);
      assert.equal(fs.existsSync(target),false);
    `);
  });
}
