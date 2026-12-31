import assert from "node:assert/strict";
import { execFileSync, spawn, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { afterEach, beforeEach, test } from "node:test";
import { randomBytes } from "node:crypto";
import {
  capturePortableBackup, extractPortableBackup, restorePortableBackup, verifyPortableBackup,
} from "../../scripts/portable-backup.mjs";
import { AuditLog } from "../dist/audit-log.js";
import { DeviceTokenStore } from "../dist/device-tokens.js";
import { TlsIdentity } from "../dist/tls-identity.js";
import { writeEncryptedArchive } from "../dist/backup.js";
import { assertPrivateFiles, ensurePrivateDirectory } from "../dist/windows-state-acl.js";

const PASS = "portable fixture passphrase only";
let temporary;
let home;
let repo;
let state;
let out;
const git = (...args) => execFileSync("git", [
  "--no-optional-locks", "-c", "core.hooksPath=NUL", "-c", "core.fsmonitor=false",
  "-c", "commit.gpgsign=false", "-C", repo, ...args,
], { stdio: ["ignore", "pipe", "pipe"] });

beforeEach(() => {
  temporary = mkdtempSync(join(tmpdir(), "bfe-portable-"));
  home = join(temporary, "private");
  ensurePrivateDirectory(home);
  repo = join(home, "checkout");
  state = join(home, "state");
  out = join(home, "BU-BFE-fixture");
  ensurePrivateDirectory(repo);
  ensurePrivateDirectory(state);
  git("init", "--quiet");
  git("config", "user.name", "Fixture");
  git("config", "user.email", "fixture@example.test");
  writeFileSync(join(repo, "file.txt"), "committed\n");
  git("add", "file.txt");
  git("commit", "--quiet", "-m", "fixture");
  writeFileSync(join(repo, "file.txt"), "staged\n");
  git("add", "file.txt");
  writeFileSync(join(repo, "file.txt"), "working\r\n");
  writeFileSync(join(repo, "new.txt"), "untracked\n");
  writeFileSync(join(state, "original.bin"), "original state evidence");
});

afterEach(() => {
  rmSync(temporary, { recursive: true, force: true });
});

test("portable capture verifies and extracts exact Git/index and dirty source under a private scratch", async () => {
  state = join(temporary, "legacy-state");
  mkdirSync(state);
  writeFileSync(join(state, "original.bin"), "original state evidence");
  assert.throws(() => ensurePrivateDirectory(state), /current-user-only Windows ACL/);
  const index = readFileSync(join(repo, ".git", "index"));
  const before = git("status", "--porcelain=v1", "-z");
  const result = await capturePortableBackup({ repoDir: repo, stateDir: state, outDir: out, passphrase: PASS });
  const archivePath = join(out, "evidence.bfe.json");
  assert.ok(result.files > 0);
  assertPrivateFiles([archivePath]);
  assert.equal((await verifyPortableBackup({ archivePath, passphrase: PASS })).repoHead, git("rev-parse", "HEAD").toString().trim());
  const text = readFileSync(archivePath, "utf8");
  assert.equal(text.includes("original state evidence"), false);
  assert.equal(text.includes("working"), false);
  const scratchDir = join(home, ".bfe", "restores", "extracted");
  await extractPortableBackup({ archivePath, passphrase: PASS, scratchDir, home });
  const extracted = join(scratchDir, "evidence");
  assert.deepEqual(readFileSync(join(extracted, "git", "index")), index);
  assert.equal(readFileSync(join(extracted, "repo", "file.txt"), "utf8"), "working\r\n");
  assert.equal(readFileSync(join(extracted, "state", "original.bin"), "utf8"), "original state evidence");
  assert.equal(existsSync(join(extracted, "repo", ".git")), false, "Git stays inert and separate from executable worktree");
  ensurePrivateDirectory(join(extracted, "state"));
  assertPrivateFiles([join(extracted, "git", "index"), join(extracted, "state", "original.bin")]);
  assert.deepEqual(git("status", "--porcelain=v1", "-z"), before);
  assert.deepEqual(readFileSync(join(repo, ".git", "index")), index);
  assert.throws(() => ensurePrivateDirectory(state), /current-user-only Windows ACL/, "legacy permissions were not repaired");
});

test("wrong passphrase and changed ciphertext write no scratch destination", async () => {
  await capturePortableBackup({ repoDir: repo, stateDir: state, outDir: out, passphrase: PASS });
  const archivePath = join(out, "evidence.bfe.json");
  const scratchDir = join(home, ".bfe", "restores", "wrong");
  await assert.rejects(extractPortableBackup({ archivePath, passphrase: "wrong", scratchDir, home }));
  assert.equal(existsSync(scratchDir), false);
  const archive = JSON.parse(readFileSync(archivePath, "utf8"));
  archive.data = `${archive.data[0] === "A" ? "B" : "A"}${archive.data.slice(1)}`;
  writeFileSync(archivePath, JSON.stringify(archive));
  await assert.rejects(verifyPortableBackup({ archivePath, passphrase: PASS }));
});

test("existing outputs and out-of-scope restore destinations are never overwritten", async () => {
  await capturePortableBackup({ repoDir: repo, stateDir: state, outDir: out, passphrase: PASS });
  const archivePath = join(out, "evidence.bfe.json");
  const original = readFileSync(archivePath);
  await assert.rejects(capturePortableBackup({ repoDir: repo, stateDir: state, outDir: out, passphrase: PASS }));
  assert.deepEqual(readFileSync(archivePath), original);
  await assert.rejects(extractPortableBackup({ archivePath, passphrase: PASS, scratchDir: join(home, "outside"), home }));
  await assert.rejects(capturePortableBackup({ repoDir: repo, stateDir: state, outDir: join(repo, "backup"), passphrase: PASS }));
  const scratchDir = join(home, ".bfe", "restores", "existing");
  await extractPortableBackup({ archivePath, passphrase: PASS, scratchDir, home });
  const manifest = readFileSync(join(scratchDir, "evidence-manifest.json"));
  await assert.rejects(extractPortableBackup({ archivePath, passphrase: PASS, scratchDir, home }));
  assert.deepEqual(readFileSync(join(scratchDir, "evidence-manifest.json")), manifest);
});

test("source changes during encryption abort publication without rolling back the source", async () => {
  const capture = capturePortableBackup({ repoDir: repo, stateDir: state, outDir: out, passphrase: PASS });
  const failure = assert.rejects(capture, { code: "SOURCE_CHANGED" });
  assert.equal(readdirSync(home).some((name) => name.startsWith(".bfe-backup-")), true, "capture reached private encryption staging");
  writeFileSync(join(repo, "file.txt"), "new edit during encryption\n");
  await failure;
  assert.equal(existsSync(out), false);
  assert.equal(readFileSync(join(repo, "file.txt"), "utf8"), "new edit during encryption\n");
});

test("backup refuses an existing non-private staging parent without changing its permissions", async () => {
  const shared = join(home, "shared");
  mkdirSync(shared);
  const destination = join(shared, "backup");
  await assert.rejects(capturePortableBackup({ repoDir: repo, stateDir: state, outDir: destination, passphrase: PASS }),
    { code: "BACKUP_PARENT" });
  assert.equal(existsSync(destination), false);
  assert.throws(() => ensurePrivateDirectory(shared), /current-user-only Windows ACL/);
});

test("portable capture refuses state junctions and linked state ancestors before creating output", async () => {
  const alias = join(home, "state-alias");
  symlinkSync(state, alias, "junction");
  const child = join(state, "nested");
  mkdirSync(child);
  for (const stateDir of [alias, join(alias, "nested")]) {
    await assert.rejects(capturePortableBackup({ repoDir: repo, stateDir, outDir: out, passphrase: PASS }));
    assert.equal(existsSync(out), false);
  }
});

test("portable capture refuses a missing staged blob without publishing or repairing the repository", async () => {
  const index = readFileSync(join(repo, ".git", "index"));
  const oid = git("rev-parse", ":file.txt").toString().trim();
  const blob = join(repo, ".git", "objects", oid.slice(0, 2), oid.slice(2));
  rmSync(blob); // Corrupt only this disposable fixture's staged-only object.
  assert.throws(() => git("show", ":file.txt"));
  await assert.rejects(capturePortableBackup({ repoDir: repo, stateDir: state, outDir: out, passphrase: PASS }),
    { code: "SOURCE_CHECK" });
  assert.equal(existsSync(out), false);
  assert.equal(existsSync(blob), false, "capture must not repair or rewrite Git");
  assert.deepEqual(readFileSync(join(repo, ".git", "index")), index);
  assert.equal(readFileSync(join(repo, "file.txt"), "utf8"), "working\r\n");
});

test("backup rejects too-short and too-long passphrases without creating output", async () => {
  for (const secret of ["", "short", "a".repeat(1025), null]) {
    await assert.rejects(capturePortableBackup({ repoDir: repo, stateDir: state, outDir: out, passphrase: secret }));
    assert.equal(existsSync(out), false);
  }
});

test("concurrent captures to the same destination publish exactly one verified archive", async () => {
  const captures = await Promise.allSettled([
    capturePortableBackup({ repoDir: repo, stateDir: state, outDir: out, passphrase: PASS }),
    capturePortableBackup({ repoDir: repo, stateDir: state, outDir: out, passphrase: PASS }),
  ]);
  assert.equal(captures.filter((result) => result.status === "fulfilled").length, 1);
  assert.equal(captures.filter((result) => result.status === "rejected").length, 1);
  await verifyPortableBackup({ archivePath: join(out, "evidence.bfe.json"), passphrase: PASS });
});

test("authenticated invalid manifests cannot create a scratch destination", async () => {
  const archivePath = join(home, "invalid-evidence.json");
  const scratchDir = join(home, ".bfe", "restores", "invalid");
  await writeEncryptedArchive({
    outPath: archivePath, passphrase: PASS,
    payload: { kind: "bfe-preservation-v1", entries: [{ path: "state/../../escaped", type: "file", data: "" }] },
  });
  await assert.rejects(extractPortableBackup({ archivePath, passphrase: PASS, scratchDir, home }));
  assert.equal(existsSync(scratchDir), false);
  assert.equal(existsSync(join(home, "escaped")), false);
});

test("an invalid legacy state remains extractable evidence but cannot be prepared as runtime state", async () => {
  await capturePortableBackup({ repoDir: repo, stateDir: state, outDir: out, passphrase: PASS });
  const archivePath = join(out, "evidence.bfe.json");
  const scratchDir = join(home, ".bfe", "restores", "invalid-state");
  await assert.rejects(restorePortableBackup({ archivePath, passphrase: PASS, scratchDir, home }));
  assert.equal(existsSync(scratchDir), false);
  await extractPortableBackup({ archivePath, passphrase: PASS, scratchDir, home });
  assert.equal(readFileSync(join(scratchDir, "evidence", "state", "original.bin"), "utf8"), "original state evidence");
});

test("valid identity and audit cannot conceal missing runtime state during portable restore", async () => {
  const pepper = randomBytes(32);
  writeFileSync(join(state, "pepper.bin"), pepper);
  new AuditLog({ stateDir: state, pepper }).append({ type: "server.boot" });
  const identity = new TlsIdentity({ stateDir: state });
  await identity.initialize();
  const fp = await identity.getFingerprint();
  await capturePortableBackup({ repoDir: repo, stateDir: state, outDir: out, passphrase: PASS });
  const archivePath = join(out, "evidence.bfe.json");
  const archiveBefore = readFileSync(archivePath);
  const scratchDir = join(home, ".bfe", "restores", "incomplete-runtime");
  await assert.rejects(restorePortableBackup({ archivePath, passphrase: PASS, scratchDir, home }),
    { code: "INVALID_STATE" });
  assert.equal(existsSync(scratchDir), false, "incomplete runtime state is never published");
  assert.deepEqual(readFileSync(archivePath), archiveBefore, "the evidence archive remains unchanged");
  await extractPortableBackup({ archivePath, passphrase: PASS, scratchDir, home });
  assert.equal(existsSync(join(scratchDir, "prepared")), false);
  for (const name of ["config.json", "tokens.json", "admin.json", "pairing.json"]) {
    assert.equal(existsSync(join(state, name)), false);
    assert.equal(existsSync(join(scratchDir, "evidence", "state", name)), false);
  }
  assert.deepEqual(readFileSync(join(scratchDir, "evidence", "state", "pepper.bin")), pepper);
  assert.equal(await identity.getFingerprint(), fp);
});

test("prepare restore keeps evidence but makes a separate private state with epochs advanced and tokens revoked", async () => {
  const pepper = randomBytes(32);
  writeFileSync(join(state, "pepper.bin"), pepper);
  writeFileSync(join(state, "config.json"), JSON.stringify({ roots: [], rootRightsEpoch: 9 }));
  writeFileSync(join(state, "admin.json"), JSON.stringify({ hash: "fixture-not-a-credential" }));
  writeFileSync(join(state, "pairing.json"), JSON.stringify({ outstanding: null }));
  new AuditLog({ stateDir: state, pepper }).append({ type: "server.boot" });
  const identity = new TlsIdentity({ stateDir: state });
  await identity.initialize();
  const fp = await identity.getFingerprint();
  const store = new DeviceTokenStore({ stateDir: state, pepper });
  store.load();
  const pending = store.createPendingDevice({
    name: "fixture", tokenClass: "apk", rights: {},
    expiresAt: new Date(Date.now() + 60_000).toISOString(),
  });
  const token = store.approveDevice(pending.deviceId).token;
  const before = readFileSync(join(state, "tokens.json"));
  await capturePortableBackup({ repoDir: repo, stateDir: state, outDir: out, passphrase: PASS });
  const scratchDir = join(home, ".bfe", "restores", "prepared");
  const result = await restorePortableBackup({
    archivePath: join(out, "evidence.bfe.json"), passphrase: PASS, scratchDir, home,
  });
  assert.equal(result.fp, fp);
  assert.equal(result.securityEpoch, store.securityEpoch() + 1);
  assert.equal(result.rightsEpoch, 10);
  const restored = join(scratchDir, "prepared", "state");
  const restoredStore = new DeviceTokenStore({ stateDir: restored, pepper });
  restoredStore.load();
  assert.equal(restoredStore.findByToken(token), null);
  assert.deepEqual(restoredStore.listDevices(), []);
  assert.deepEqual(new AuditLog({ stateDir: restored, pepper }).verifyChain(), { ok: true, count: 1 });
  assert.deepEqual(readFileSync(join(scratchDir, "evidence", "state", "tokens.json")), before);
  assert.deepEqual(readFileSync(join(state, "tokens.json")), before);
  assertPrivateFiles([join(restored, "identity.key"), join(restored, "pepper.bin")]);
  assert.equal(existsSync(join(restored, "server.lock")), false);
});

test("CLI requires a local TTY and explicit stopped-server attestation, without accepting passphrases as arguments", () => {
  for (const args of [
    ["backup", out],
    ["backup", out, "--stopped"],
    ["verify", "missing.json"],
    ["extract", "missing.json", join(home, ".bfe", "restores", "cli")],
    ["restore", "missing.json", join(home, ".bfe", "restores", "cli")],
    ["verify", "missing.json", "--passphrase", "never-accepted"],
  ]) {
    const child = spawnSync(process.execPath, ["scripts/portable-backup.mjs", ...args], {
      cwd: join(import.meta.dirname, "..", ".."), encoding: "utf8",
    });
    assert.notEqual(child.status, 0);
    assert.equal(existsSync(out), false);
    assert.equal(child.stdout.includes("never-accepted") || child.stderr.includes("never-accepted"), false);
  }
});

test("CLI help is available without a TTY, passphrase or state access", () => {
  for (const args of [[], ["--help"]]) {
    const child = spawnSync(process.execPath, ["scripts/portable-backup.mjs", ...args], {
      cwd: join(import.meta.dirname, "..", ".."), encoding: "utf8",
      env: { ...process.env, BFE_STATE_DIR: join(home, "must-not-be-created") },
    });
    assert.equal(child.status, 0);
    assert.match(child.stdout, /Portable preservation backup/);
    assert.equal(existsSync(join(home, "must-not-be-created")), false);
  }
});

test("shared passphrase prompt returns synthetic TTY-stream input without echo", () => {
  const code = `
    import { passphrase } from './scripts/backup.mjs';
    process.stdin.isTTY = true;
    process.stderr.isTTY = true;
    process.stdin.setRawMode = () => {};
    const value = await passphrase('Hidden prompt: ');
    console.log(value === 'synthetic-only-fixture' ? 'MATCH' : 'MISMATCH');
  `;
  const child = spawnSync(process.execPath, ["--input-type=module", "-e", code], {
    cwd: join(import.meta.dirname, "..", ".."), input: "synthetic-only-fixture\r", encoding: "utf8",
  });
  assert.equal(child.status, 0);
  assert.equal(child.stdout.trim(), "MATCH");
  assert.equal((child.stdout + child.stderr).includes("synthetic-only-fixture"), false);
});

async function promptedFailure(first, second, args = ["backup", out, "--stopped"]) {
  const bootstrap = join(home, "tty-bootstrap.mjs");
  writeFileSync(bootstrap, `
    process.stdin.isTTY = true;
    process.stderr.isTTY = true;
    process.stdin.setRawMode = () => {};
  `);
  const child = spawn(process.execPath, ["--import", pathToFileURL(bootstrap).href, "scripts/portable-backup.mjs", ...args], {
    cwd: join(import.meta.dirname, "..", ".."), stdio: ["pipe", "pipe", "pipe"], timeout: 15_000,
    env: { ...process.env, USERPROFILE: home, HOME: home, BFE_STATE_DIR: state },
  });
  let output = "";
  const prompts = args[0] === "backup"
    ? [["New portable backup passphrase: ", first], ["Confirm portable backup passphrase: ", second]]
    : [["Portable backup passphrase: ", first]];
  let sent = 0;
  child.stdout.on("data", (chunk) => { output += chunk; });
  child.stderr.on("data", (chunk) => {
    output += chunk;
    if (sent < prompts.length && output.includes(prompts[sent][0])) {
      child.stdin.write(`${prompts[sent][1]}\r`);
      sent++;
    }
  });
  const status = await new Promise((accept, reject) => {
    child.once("error", reject);
    child.once("close", accept);
  });
  assert.notEqual(status, 0);
  assert.equal(sent, prompts.length, "all expected actual CLI prompts ran");
  for (const [, value] of prompts) assert.equal(output.includes(value), false);
  assert.equal(existsSync(out), false);
  return output;
}

test("CLI identifies mismatched local passphrases without printing either entry", async () => {
  const output = await promptedFailure("synthetic-first-fixture", "synthetic-other-fixture");
  assert.match(output, /\[PASSPHRASE_MISMATCH\]/);
});

test("CLI identifies rejected passphrase length after confirmation without printing the entry", async () => {
  const output = await promptedFailure("short-fixt", "short-fixt");
  assert.match(output, /\[PASSPHRASE_LENGTH\]/);
});

async function emptyEvidenceArchive() {
  const archivePath = join(home, "evidence-fixture.json");
  await writeEncryptedArchive({
    outPath: archivePath, passphrase: PASS,
    payload: {
      kind: "bfe-preservation-v1", createdAt: new Date().toISOString(), repoHead: "a".repeat(40),
      consistency: "quiescent-double-read-not-atomic", deleted: [], excluded: [],
      entries: ["repo", "git", "state"].map((path) => ({ path, type: "directory", sddl: "O:SYG:SYD:" })),
    },
  });
  return archivePath;
}

test("CLI identifies restore-parent refusal without repairing permissions or publishing output", async () => {
  const archivePath = await emptyEvidenceArchive();
  mkdirSync(join(home, ".bfe"));
  const target = join(home, ".bfe", "restores", "refused");
  const output = await promptedFailure(PASS, undefined, ["restore", archivePath, target]);
  assert.match(output, /\[RESTORE_PARENT\]/);
  assert.equal(existsSync(target), false);
  assert.throws(() => ensurePrivateDirectory(join(home, ".bfe")));
});

test("CLI identifies audit-state refusal rather than misreporting a verified archive as restored", async () => {
  const archivePath = await emptyEvidenceArchive();
  const target = join(home, ".bfe", "restores", "invalid-audit");
  const output = await promptedFailure(PASS, undefined, ["restore", archivePath, target]);
  assert.match(output, /\[INVALID_AUDIT\]/);
  assert.equal(existsSync(target), false);
});

test("CLI identifies unreadable archives and out-of-scope restore destinations safely", async () => {
  const archivePath = join(home, "missing-evidence.json");
  const target = join(home, ".bfe", "restores", "missing");
  const missing = await promptedFailure(PASS, undefined, ["restore", archivePath, target]);
  assert.match(missing, /\[DECRYPT_FAILED\]/);
  const outside = await promptedFailure(PASS, undefined, ["restore", archivePath, join(home, "outside")]);
  assert.match(outside, /\[RESTORE_DESTINATION\]/);
  assert.equal(existsSync(target), false);
  assert.equal(existsSync(join(home, "outside")), false);
});
