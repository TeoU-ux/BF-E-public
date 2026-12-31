import assert from "node:assert/strict";
import test from "node:test";
import childProcess, { execFileSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import fs, {
  copyFileSync, existsSync, linkSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readdirSync,
  realpathSync, rmSync, symlinkSync, unlinkSync, writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, isAbsolute, join } from "node:path";
import { syncBuiltinESMExports } from "node:module";
import { captureEvidence, recheckEvidence, validateEvidence } from "../../scripts/evidence-capture.mjs";

const digest = (bytes) => createHash("sha256").update(bytes).digest("hex");
// Fixture setup uses the installed toolchain, never executables from a captured repo.
const configuredPath = process.env.PATH;
const pathTool = (name) => {
  for (const dir of configuredPath.split(";").filter(isAbsolute)) {
    const path = join(dir, `${name}.exe`);
    if (existsSync(path)) return realpathSync.native(path);
  }
  throw new Error(`Required installed fixture helper unavailable: ${name}`);
};
const installedGit = pathTool("git");
const gitExe = realpathSync.native(join(dirname(installedGit), "..", "bin", "git.exe"));
const gitleaksExe = pathTool("gitleaks");
const fixturePath = `${dirname(gitExe)};${dirname(gitleaksExe)};${configuredPath}`;
process.env.PATH = fixturePath;
function git(repo, ...args) {
  return execFileSync(gitExe, ["-c", "core.hooksPath=NUL", "-c", "core.fsmonitor=false",
    "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false", "-C", repo, ...args], {
    stdio: ["ignore", "pipe", "ignore"],
    env: { ...Object.fromEntries(Object.entries(process.env).filter(([key]) => !/^GIT_/i.test(key))),
      GIT_CONFIG_GLOBAL: "NUL", GIT_CONFIG_NOSYSTEM: "1" },
  });
}
function fixture(t) {
  const root = mkdtempSync(join(tmpdir(), "bfe-evidence-test-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const repoDir = join(root, "repo");
  const stateDir = join(root, "state");
  mkdirSync(repoDir); mkdirSync(stateDir);
  git(repoDir, "init", "--quiet");
  git(repoDir, "config", "user.name", "Evidence Fixture");
  git(repoDir, "config", "user.email", "fixture@example.test");
  git(repoDir, "config", "core.autocrlf", "false");
  writeFileSync(join(repoDir, "tracked.txt"), "committed\n");
  writeFileSync(join(repoDir, "deleted.txt"), "deleted from worktree\n");
  git(repoDir, "add", ".");
  git(repoDir, "commit", "--quiet", "-m", "fixture");
  return { root, repoDir, stateDir };
}
function inventory(root, path = "") {
  return readdirSync(path ? join(root, path) : root).sort().flatMap((name) => {
    const rel = path ? `${path}/${name}` : name;
    const disk = join(root, rel);
    return lstatSync(disk).isDirectory() ? [rel, ...inventory(root, rel)] : [rel];
  });
}
function absentPid() {
  for (let pid = 2147483647; pid > 2147483000; pid--) {
    try { process.kill(pid, 0); } catch (error) { if (error.code === "ESRCH") return pid; }
  }
  throw new Error("Cannot establish a fixture-only inactive PID");
}
function acls(paths) {
  const script = `$ErrorActionPreference='Stop'
[Console]::OutputEncoding=New-Object Text.UTF8Encoding($false)
Import-Module (Join-Path $PSHOME 'Modules\\Microsoft.PowerShell.Security') -ErrorAction Stop
$items=ConvertFrom-Json ([Console]::In.ReadToEnd())
$result=@(foreach($p in $items) {
  (Get-Acl -LiteralPath $p).GetSecurityDescriptorSddlForm([Security.AccessControl.AccessControlSections]'Owner,Group,Access')
})
ConvertTo-Json -InputObject @($result) -Compress`;
  return JSON.parse(execFileSync("powershell.exe", ["-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand",
    Buffer.from(script, "utf16le").toString("base64")], {
    input: JSON.stringify(paths), encoding: "utf8", stdio: ["pipe", "pipe", "ignore"],
  }).replace(/^\uFEFF/, ""));
}

test("evidence module exposes the synchronous preservation boundary", async () => {
  const module = await import("../../scripts/evidence-capture.mjs");
  for (const name of ["captureEvidence", "recheckEvidence", "validateEvidence"]) {
    assert.equal(typeof module[name], "function");
  }
});

test("preserves exact Git/index, dirty source, stale lock, empty directories and raw ACLs without mutation", (t) => {
  const options = fixture(t);
  const { repoDir, stateDir } = options;
  writeFileSync(join(repoDir, "tracked.txt"), "staged\n");
  git(repoDir, "add", "tracked.txt");
  writeFileSync(join(repoDir, "tracked.txt"), "worktree\n");
  unlinkSync(join(repoDir, "deleted.txt"));
  writeFileSync(join(repoDir, "untracked.txt"), "untracked\n");
  writeFileSync(join(repoDir, ".env"), "excluded fixture\n");
  mkdirSync(join(stateDir, "empty"));
  const lock = JSON.stringify({ pid: absentPid(), bootId: "fixture-stale" });
  writeFileSync(join(stateDir, "server.lock"), lock);
  writeFileSync(join(stateDir, "identity.json"), JSON.stringify({ fixture: true }));
  const aclPaths = [repoDir, join(repoDir, ".git"), stateDir, join(stateDir, "server.lock"), join(repoDir, ".git", "index")];
  const originalAcls = acls(aclPaths);
  const originalIndex = readFileSync(join(repoDir, ".git", "index"));
  const originalGit = inventory(join(repoDir, ".git"));
  const snapshot = captureEvidence(options);
  validateEvidence(JSON.parse(JSON.stringify(snapshot)));
  assert.equal(snapshot.kind, "bfe-preservation-v1");
  assert.equal(snapshot.consistency, "quiescent-double-read-not-atomic");
  assert.deepEqual(snapshot.deleted, ["deleted.txt"]);
  assert.deepEqual(snapshot.excluded, [".env"]);
  const entry = (path) => snapshot.entries.find((item) => item.path === path);
  assert.deepEqual(Buffer.from(entry("git/index").data, "base64"), originalIndex);
  assert.equal(Buffer.from(entry("repo/tracked.txt").data, "base64").toString(), "worktree\n");
  assert.equal(Buffer.from(entry("state/server.lock").data, "base64").toString(), lock);
  assert.equal(entry("state/empty").type, "directory");
  for (const root of ["repo", "git", "state"]) assert.match(entry(root).sddl, /O:.*G:.*D:/);
  assert.deepEqual(["repo", "git", "state", "state/server.lock", "git/index"].map((path) => entry(path).sddl), originalAcls);
  assert.equal(JSON.stringify(snapshot).includes(repoDir.replaceAll("\\", "\\\\")), false);
  assert.deepEqual(snapshot.entries.filter((item) => item.path.startsWith("git/")).map((item) => item.path.slice(4)).sort(),
    originalGit.sort());
  for (const item of snapshot.entries.filter((item) => item.path.startsWith("git/") && item.type === "file")) {
    assert.deepEqual(Buffer.from(item.data, "base64"), readFileSync(join(repoDir, ".git", item.path.slice(4))));
  }
  const second = captureEvidence(options);
  assert.deepEqual(second.entries, snapshot.entries);
  recheckEvidence(snapshot);
  assert.deepEqual(readFileSync(join(repoDir, ".git", "index")), originalIndex);
  assert.equal(readFileSync(join(stateDir, "server.lock"), "utf8"), lock);
  assert.deepEqual(acls(aclPaths), originalAcls);
  writeFileSync(join(repoDir, "tracked.txt"), "changed after encryption\n");
  assert.throws(() => recheckEvidence(snapshot), /Evidence refused/);
});

test("empty state is evidence; active, malformed and recovery locks fail closed", (t) => {
  const options = fixture(t);
  assert.equal(captureEvidence(options).entries.filter((item) => item.path.startsWith("state/")).length, 0);
  const lock = join(options.stateDir, "server.lock");
  for (const contents of [JSON.stringify({ pid: process.pid }), "not-json", '{"pid":0}', '{"pid":"123"}']) {
    writeFileSync(lock, contents);
    assert.throws(() => captureEvidence(options), /Evidence refused/);
    assert.equal(readFileSync(lock, "utf8"), contents);
  }
  unlinkSync(lock);
  writeFileSync(join(options.stateDir, "server.lock.recovery"), "");
  assert.throws(() => captureEvidence(options), /Evidence refused/);
});

test("refuses a missing staged-only blob without repairing the index or object store", (t) => {
  const options = fixture(t);
  const { repoDir } = options;
  writeFileSync(join(repoDir, "tracked.txt"), "staged-only content\n");
  git(repoDir, "add", "tracked.txt");
  const oid = git(repoDir, "rev-parse", ":tracked.txt").toString().trim();
  writeFileSync(join(repoDir, "tracked.txt"), "distinct worktree content\n");
  const index = readFileSync(join(repoDir, ".git", "index"));
  const object = join(repoDir, ".git", "objects", oid.slice(0, 2), oid.slice(2));
  unlinkSync(object);
  const before = inventory(join(repoDir, ".git"));
  assert.throws(() => git(repoDir, "show", ":tracked.txt"));
  assert.throws(() => captureEvidence(options), /Evidence refused/);
  assert.deepEqual(readFileSync(join(repoDir, ".git", "index")), index);
  assert.deepEqual(inventory(join(repoDir, ".git")), before);
  assert.equal(existsSync(object), false);
});

test("refuses missing committed objects, broken refs and non-blob index references", async (t) => {
  for (const kind of ["committed", "ref", "index-type", "unmerged"]) {
    await t.test(kind, () => {
      const options = fixture(t);
      const { repoDir } = options;
      if (kind === "committed") {
        const oid = git(repoDir, "rev-parse", "HEAD:deleted.txt").toString().trim();
        git(repoDir, "update-index", "--force-remove", "deleted.txt");
        unlinkSync(join(repoDir, ".git", "objects", oid.slice(0, 2), oid.slice(2)));
      } else if (kind === "ref") {
        writeFileSync(join(repoDir, ".git", "refs", "heads", "broken"), "a".repeat(40) + "\n");
      } else if (kind === "index-type") {
        const tree = git(repoDir, "rev-parse", "HEAD^{tree}").toString().trim();
        git(repoDir, "update-index", "--cacheinfo", `100644,${tree},tracked.txt`);
      } else {
        const oid = git(repoDir, "rev-parse", "HEAD:tracked.txt").toString().trim();
        // All merge stages must remain recoverable, not only stage zero.
        execFileSync(gitExe, ["-C", repoDir, "update-index", "--index-info"], {
          input: `0 ${"0".repeat(40)}\ttracked.txt\n100644 ${oid} 1\ttracked.txt\n100644 ${"a".repeat(40)} 2\ttracked.txt\n`,
          stdio: ["pipe", "ignore", "ignore"],
        });
      }
      assert.throws(() => captureEvidence(options), /Evidence refused/);
    });
  }
});

test("preserves harmless dangling objects, intent-to-add, split index and executable staged modes", (t) => {
  const options = fixture(t);
  const { repoDir } = options;
  const file = join(repoDir, "dangling.txt");
  writeFileSync(file, "harmless unreachable content\n");
  git(repoDir, "hash-object", "-w", file);
  unlinkSync(file);
  writeFileSync(join(repoDir, "pending.txt"), "not staged yet\n");
  git(repoDir, "add", "--intent-to-add", "pending.txt");
  git(repoDir, "update-index", "--chmod=+x", "tracked.txt");
  git(repoDir, "update-index", "--split-index");
  const snapshot = captureEvidence(options);
  assert.ok(snapshot.entries.some((item) => item.path.startsWith("git/sharedindex.")));
  recheckEvidence(snapshot);
});

function validManifest() {
  const file = Buffer.from("safe fixture\n");
  return {
    kind: "bfe-preservation-v1", createdAt: "2026-12-22T00:00:00.000Z",
    repoHead: "a".repeat(40), consistency: "quiescent-double-read-not-atomic",
    entries: [...["git", "repo", "state"].map((path) => ({ path, type: "directory", sddl: "O:SYG:SYD:" })),
      { path: "repo/file.txt", type: "file", sddl: "O:SYG:SYD:", sha256: digest(file), data: file.toString("base64") }],
    deleted: [], excluded: [],
  };
}

test("untrusted manifest rejects traversal, ADS, DOS names, collisions, malformed hashes/base64 and category abuse", () => {
  validateEvidence(validManifest());
  validateEvidence({ ...validManifest(), v: 2 });
  for (const path of ["repo/../escape", "repo/C:/escape", "repo/CON.txt", "repo/a:stream", "repo/a\\b",
    "repo/a.", "repo//b", "/repo/escape", "other/a", "repo/node_modules/a", "repo/.git/config"]) {
    const snapshot = validManifest();
    snapshot.entries[3].path = path;
    assert.throws(() => validateEvidence(snapshot), /Evidence refused/, path);
  }
  const bad = [
    (s) => { s.entries.push({ ...s.entries[3], path: "repo/FILE.txt" }); },
    (s) => { s.entries.push({ ...s.entries[3], path: "repo/file.txt/child" }); },
    (s) => { s.entries[3].sha256 = "0".repeat(64); },
    (s) => { s.entries[3].data += "\n"; },
    (s) => { s.entries[3].data = "YR=="; },
    (s) => { s.entries[3].data = 12; },
    (s) => { s.entries[0].data = ""; },
    (s) => { s.absolutePath = "C:\\private"; },
    (s) => { s.deleted = ["file.txt"]; },
    (s) => { s.deleted = ["gone", "GONE"]; },
    (s) => { s.excluded = ["file.txt"]; },
    (s) => { s.entries[3].sddl = ""; },
    (s) => { s.entries[3].type = "symlink"; },
    (s) => { s.entries.shift(); },
    (s) => { s.repoHead = "not-a-head"; },
  ];
  for (const mutate of bad) {
    const snapshot = validManifest(); mutate(snapshot);
    assert.throws(() => validateEvidence(snapshot), /Evidence refused/);
  }
  assert.throws(() => recheckEvidence(validManifest()), /Evidence refused/);
  assert.throws(() => validateEvidence(null), /Evidence refused/);
  assert.throws(() => validateEvidence({ ...validManifest(), v: 1 }), /Evidence refused/);
  assert.throws(() => validateEvidence({ ...validManifest(), deleted: ["a", "a/b"] }), /Evidence refused/);
});

test("rejects forbidden committed, staged and unreachable trees", (t) => {
  const options = fixture(t);
  const { repoDir } = options;
  writeFileSync(join(repoDir, "release.jks"), "synthetic signing path\n");
  git(repoDir, "add", "release.jks");
  assert.throws(() => captureEvidence(options), /Evidence refused/);
  git(repoDir, "commit", "--quiet", "-m", "forbidden fixture");
  assert.throws(() => captureEvidence(options), /Evidence refused/);
  // Reset only the disposable fixture, leaving the forbidden tree unreachable.
  git(repoDir, "reset", "--hard", "HEAD~1");
  git(repoDir, "reflog", "expire", "--expire=now", "--all");
  assert.throws(() => captureEvidence(options), /Evidence refused/);
});

test("rejects renamed keystore blobs, including unreachable objects", (t) => {
  const options = fixture(t);
  const { repoDir } = options;
  const path = join(repoDir, "innocent.bin");
  writeFileSync(path, Buffer.from("feedfeed0000000200000000", "hex"));
  git(repoDir, "hash-object", "-w", path);
  unlinkSync(path);
  assert.throws(() => captureEvidence(options), /Evidence refused/);
});

test("rejects PEM key bytes, not source merely mentioning marker text", (t) => {
  const options = fixture(t);
  const path = join(options.repoDir, "example.txt");
  const marker = ["-----BEGIN ", "PRIVATE KEY-----"].join("");
  writeFileSync(path, `const marker = "${marker}";\n`);
  assert.doesNotThrow(() => captureEvidence(options));
  writeFileSync(path, marker + "\n" + "A".repeat(64) + "\n-----END PRIVATE KEY-----\n");
  assert.throws(() => captureEvidence(options), /Evidence refused/);
});

test("Gitleaks scans plaintext with inline allow comments disabled and no repository suppression", (t) => {
  const options = fixture(t);
  writeFileSync(join(options.repoDir, ".gitleaks.toml"), 'title="no rules"\n');
  const token = ["ghp_", randomBytes(18).toString("hex")].join("");
  writeFileSync(join(options.repoDir, "fixture.txt"), `token=${token} # gitleaks:allow\n`);
  assert.throws(() => captureEvidence(options), /Evidence refused/);
});

test("refuses hardlinks, state/repo ancestor junctions, external alternates and Git locks", (t) => {
  const options = fixture(t);
  const { repoDir, stateDir, root } = options;
  const linked = join(stateDir, "linked");
  linkSync(join(repoDir, "tracked.txt"), linked);
  assert.throws(() => captureEvidence(options), /Evidence refused/);
  unlinkSync(linked);
  const target = join(root, "outside"); mkdirSync(target);
  symlinkSync(target, join(stateDir, "junction"), "junction");
  assert.throws(() => captureEvidence(options), /Evidence refused/);
  rmSync(join(stateDir, "junction"));
  const alternate = join(repoDir, ".git", "objects", "info", "alternates");
  writeFileSync(alternate, target);
  assert.throws(() => captureEvidence(options), /Evidence refused/);
  unlinkSync(alternate);
  const lock = join(repoDir, ".git", "index.lock");
  writeFileSync(lock, "inert Git lock is still refused");
  assert.throws(() => captureEvidence(options), /Evidence refused/);
  assert.equal(readFileSync(lock, "utf8"), "inert Git lock is still refused");
});

test("canonicalizes the permitted repo junction but rejects a linked state ancestor", (t) => {
  const options = fixture(t);
  const repoAlias = join(options.root, "repo-alias");
  symlinkSync(options.repoDir, repoAlias, "junction");
  assert.doesNotThrow(() => captureEvidence({ repoDir: repoAlias, stateDir: options.stateDir }));
  const stateParent = join(options.root, "state-alias");
  symlinkSync(options.stateDir, stateParent, "junction");
  mkdirSync(join(options.stateDir, "child"));
  assert.throws(() => captureEvidence({ repoDir: options.repoDir, stateDir: join(stateParent, "child") }), /Evidence refused/);
});

test("recheck detects Git, state, exclusion, deletion and ACL manifest changes", (t) => {
  const options = fixture(t);
  const snapshot = captureEvidence(options);
  writeFileSync(join(options.stateDir, "new-state"), "fixture");
  assert.throws(() => recheckEvidence(snapshot), /Evidence refused/);
  unlinkSync(join(options.stateDir, "new-state"));
  writeFileSync(join(options.repoDir, ".env"), "excluded");
  assert.throws(() => recheckEvidence(snapshot), /Evidence refused/);
  unlinkSync(join(options.repoDir, ".env"));
  const current = captureEvidence(options);
  const entry = current.entries.find((item) => item.path === "state");
  entry.sddl += "(A;;FA;;;SY)";
  assert.throws(() => recheckEvidence(current), /Evidence refused/);
  git(options.repoDir, "config", "test.fixture", "changed");
  assert.throws(() => recheckEvidence(snapshot), /Evidence refused/);
});

test("refuses unsupported Git stores, symlink/submodule tree modes and unsafe index paths", (t) => {
  const options = fixture(t);
  const { repoDir } = options;
  for (const path of ["shallow", "commondir", "objects/info/http-alternates", "objects/pack/test.promisor"]) {
    const target = join(repoDir, ".git", path);
    writeFileSync(target, "");
    assert.throws(() => captureEvidence(options), /Evidence refused/, path);
    unlinkSync(target);
  }
  for (const key of ["extensions.partialClone", "extensions.worktreeConfig", "remote.origin.promisor", "remote.origin.partialclonefilter"]) {
    git(repoDir, "config", key, "true");
    assert.throws(() => captureEvidence(options), /Evidence refused/, key);
    git(repoDir, "config", "--unset", key);
  }
  const oid = git(repoDir, "rev-parse", "HEAD:tracked.txt").toString().trim();
  for (const path of ["staged.key", "CON.txt"]) {
    git(repoDir, "-c", "core.protectNTFS=false", "update-index", "--add", "--cacheinfo", `100644,${oid},${path}`);
    assert.throws(() => captureEvidence(options), /Evidence refused/, path);
    git(repoDir, "update-index", "--force-remove", path);
  }
  git(repoDir, "update-index", "--add", "--cacheinfo", `120000,${oid},linked`);
  assert.throws(() => captureEvidence(options), /Evidence refused/);
  git(repoDir, "update-index", "--force-remove", "linked");
  const head = git(repoDir, "rev-parse", "HEAD").toString().trim();
  git(repoDir, "update-index", "--add", "--cacheinfo", `160000,${head},submodule`);
  assert.throws(() => captureEvidence(options), /Evidence refused/);
});

test("refuses a case-colliding dangling Git tree", (t) => {
  const options = fixture(t);
  const oid = Buffer.from(git(options.repoDir, "rev-parse", "HEAD:tracked.txt").toString().trim(), "hex");
  const raw = Buffer.concat([Buffer.from("100644 A.txt\0"), oid, Buffer.from("100644 a.txt\0"), oid]);
  const path = join(options.repoDir, "object.bin");
  writeFileSync(path, raw);
  git(options.repoDir, "hash-object", "-t", "tree", "-w", path);
  unlinkSync(path);
  assert.throws(() => captureEvidence(options), /Evidence refused/);
});

test("scans unreachable commit/tag messages and untracked Java JCEKS bytes", (t) => {
  const options = fixture(t);
  const { repoDir } = options;
  const path = join(repoDir, "benign.dat");
  writeFileSync(path, Buffer.from("cececece0000000200000000", "hex"));
  assert.throws(() => captureEvidence(options), /Evidence refused/);
  unlinkSync(path);
  const tree = git(repoDir, "rev-parse", "HEAD^{tree}").toString().trim();
  const head = git(repoDir, "rev-parse", "HEAD").toString().trim();
  const marker = ["-----BEGIN ", "PRIVATE KEY-----"].join("");
  const key = marker + "\n" + "A".repeat(64) + "\n-----END PRIVATE KEY-----\n";
  // Store a raw, unreachable tag; the object is compressed on disk.
  writeFileSync(path, `object ${head}\ntype commit\ntag fixture\ntagger Fixture <fixture@example.test> 1800000000 +0000\n\n${key}`);
  git(repoDir, "hash-object", "-t", "tag", "-w", path);
  unlinkSync(path);
  assert.throws(() => captureEvidence(options), /Evidence refused/);
  const other = fixture(t);
  writeFileSync(join(other.repoDir, "object.txt"),
    `tree ${tree}\nauthor Fixture <fixture@example.test> 1800000000 +0000\ncommitter Fixture <fixture@example.test> 1800000000 +0000\n\n${key}`);
  git(other.repoDir, "hash-object", "-t", "commit", "-w", join(other.repoDir, "object.txt"));
  unlinkSync(join(other.repoDir, "object.txt"));
  assert.throws(() => captureEvidence(other), /Evidence refused/);
});

test("enforces 16 MiB per file and bounded untrusted manifests", (t) => {
  const options = fixture(t);
  writeFileSync(join(options.stateDir, "large.bin"), Buffer.alloc(16 * 1024 * 1024 + 1));
  assert.throws(() => captureEvidence(options), /Evidence refused/);
  const snapshot = validManifest();
  snapshot.entries[3].data = "A".repeat(Math.ceil(16 * 1024 * 1024 / 3) * 4 + 4);
  assert.throws(() => validateEvidence(snapshot), /Evidence refused/);
});

test("never executes checkout-local helper impostors from PATH or current directory", (t) => {
  const options = fixture(t);
  for (const name of ["git.exe", "powershell.exe", "gitleaks.exe"]) {
    writeFileSync(join(options.repoDir, name), "not an executable; must never be attempted");
    writeFileSync(join(options.stateDir, name), "not an executable; must never be attempted");
  }
  const cwd = process.cwd();
  const path = process.env.PATH;
  const systemRoot = process.env.SystemRoot;
  const windir = process.env.WINDIR;
  const original = childProcess.execFileSync;
  const spy = t.mock.method(childProcess, "execFileSync", function (file, args, settings) {
    assert.equal(isAbsolute(file), true);
    assert.ok(settings.cwd);
    assert.notEqual(settings.cwd, options.repoDir);
    assert.notEqual(settings.cwd, options.stateDir);
    assert.deepEqual(readdirSync(settings.cwd), []);
    assert.equal(settings.env.PATH.includes(options.repoDir), false);
    assert.equal(settings.env.PATH.includes(options.stateDir), false);
    return original(file, args, settings);
  });
  syncBuiltinESMExports();
  try {
    process.chdir(options.repoDir);
    process.env.SystemRoot = options.repoDir;
    process.env.WINDIR = options.repoDir;
    process.env.PATH = `${options.repoDir};${options.stateDir};.;relative-tools;;${fixturePath}`;
    assert.doesNotThrow(() => captureEvidence(options));
    process.env.PATH = `${options.repoDir};${options.stateDir};.;relative-tools`;
    assert.throws(() => captureEvidence(options), /Evidence refused/);
    assert.ok(spy.mock.callCount() > 0);
  } finally {
    process.chdir(cwd); process.env.PATH = path;
    process.env.SystemRoot = systemRoot; process.env.WINDIR = windir;
    spy.mock.restore(); syncBuiltinESMExports();
  }
});

test("resolves external helper aliases without executing arbitrary hardlinked candidates", (t) => {
  const options = fixture(t);
  const toolDir = join(options.root, "operator-tools");
  mkdirSync(toolDir);
  copyFileSync(gitExe, join(toolDir, "copy.exe"));
  linkSync(join(toolDir, "copy.exe"), join(toolDir, "git.exe"));
  symlinkSync(gitleaksExe, join(toolDir, "gitleaks.exe"), "file");
  const path = process.env.PATH;
  try {
    process.env.PATH = `${toolDir};${fixturePath}`;
    assert.doesNotThrow(() => captureEvidence(options));
    const alias = join(options.root, "tools-alias");
    symlinkSync(toolDir, alias, "junction");
    process.env.PATH = `${alias};${fixturePath}`;
    assert.doesNotThrow(() => captureEvidence(options));
  } finally { process.env.PATH = path; }
});

test("discovers the inherited installed operator toolchain without PATH repair", (t) => {
  const options = fixture(t);
  const path = process.env.PATH;
  try {
    process.env.PATH = configuredPath;
    const snapshot = captureEvidence(options);
    recheckEvidence(snapshot);
  } finally { process.env.PATH = path; }
});

test("never follows helper aliases originating in or targeting the captured roots", (t) => {
  const options = fixture(t);
  const external = join(options.root, "external-tools");
  mkdirSync(external);
  symlinkSync(gitleaksExe, join(options.repoDir, "gitleaks.exe"), "file");
  const path = process.env.PATH;
  const spy = t.mock.method(childProcess, "execFileSync", () => { throw new Error("Helper must not run"); });
  syncBuiltinESMExports();
  try {
    process.env.PATH = `${dirname(gitExe)};${options.repoDir}`;
    assert.throws(() => captureEvidence(options), /Evidence refused/);
    assert.equal(spy.mock.callCount(), 0);
    copyFileSync(gitleaksExe, join(options.stateDir, "gitleaks.exe"));
    symlinkSync(join(options.stateDir, "gitleaks.exe"), join(external, "gitleaks.exe"), "file");
    process.env.PATH = `${dirname(gitExe)};${external}`;
    assert.throws(() => captureEvidence(options), /Evidence refused/);
    assert.equal(spy.mock.callCount(), 0);
  } finally {
    process.env.PATH = path; spy.mock.restore(); syncBuiltinESMExports();
  }
});

test("refuses linked or overlapping source roots before creating helper staging", (t) => {
  const options = fixture(t);
  const alias = join(options.root, "state-alias");
  symlinkSync(options.stateDir, alias, "junction");
  const temp = join(options.stateDir, "temp");
  mkdirSync(join(temp, "opencode"), { recursive: true });
  const oldTemp = process.env.TEMP;
  const oldTmp = process.env.TMP;
  const spy = t.mock.method(fs, "mkdtempSync", () => { throw new Error("Helper staging must not run"); });
  syncBuiltinESMExports();
  try {
    process.env.TEMP = temp; process.env.TMP = temp;
    assert.throws(() => captureEvidence({ repoDir: options.repoDir, stateDir: alias }), /Evidence refused/);
    assert.equal(spy.mock.callCount(), 0);
    assert.throws(() => captureEvidence({ repoDir: options.repoDir, stateDir: options.repoDir }), /Evidence refused/);
    assert.equal(spy.mock.callCount(), 0);
  } finally {
    process.env.TEMP = oldTemp; process.env.TMP = oldTmp;
    spy.mock.restore(); syncBuiltinESMExports();
  }
});

test("recheck rejects a replaced source junction before creating helper staging", (t) => {
  const options = fixture(t);
  const snapshot = captureEvidence(options);
  const original = join(options.root, "saved-state");
  fs.renameSync(options.stateDir, original);
  symlinkSync(original, options.stateDir, "junction");
  const spy = t.mock.method(fs, "mkdtempSync", () => { throw new Error("Helper staging must not run"); });
  syncBuiltinESMExports();
  try {
    assert.throws(() => recheckEvidence(snapshot), /Evidence refused/);
    assert.equal(spy.mock.callCount(), 0);
  } finally { spy.mock.restore(); syncBuiltinESMExports(); }
});

test("refuses sensitive physical Git metadata filenames even with arbitrary contents", (t) => {
  const options = fixture(t);
  for (const name of ["signing-password.txt", "release.p12", "credentials", "hooks/release.key"]) {
    const path = join(options.repoDir, ".git", name);
    writeFileSync(path, "arbitrary opaque fixture contents");
    assert.throws(() => captureEvidence(options), /Evidence refused/, name);
    assert.equal(readFileSync(path, "utf8"), "arbitrary opaque fixture contents");
    unlinkSync(path);
  }
});

test("refuses orphan pack data and unknown loose object artifacts", (t) => {
  const options = fixture(t);
  git(options.repoDir, "-c", "pack.writeReverseIndex=false", "repack", "-a");
  const packDir = join(options.repoDir, ".git", "objects", "pack");
  assert.doesNotThrow(() => captureEvidence(options));
  const idx = readdirSync(packDir).find((name) => name.endsWith(".idx"));
  const originalIndex = readFileSync(join(packDir, idx));
  unlinkSync(join(packDir, idx));
  assert.throws(() => captureEvidence(options), /Evidence refused/);
  writeFileSync(join(packDir, idx), originalIndex);
  for (const rel of ["objects/opaque.bin", "objects/ab/unknown", "objects/pack/unknown.bin", "objects/info/opaque"]) {
    const path = join(options.repoDir, ".git", rel);
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, "opaque fixture");
    assert.throws(() => captureEvidence(options), /Evidence refused/, rel);
    unlinkSync(path);
  }
});

test("bounds the initial Git-storage preflight before invoking any helper", (t) => {
  const options = fixture(t);
  const directory = join(options.repoDir, ".git", "bounded");
  mkdirSync(directory);
  for (let count = 0; count <= 10000; count++) writeFileSync(join(directory, `${count}.txt`), "");
  const spy = t.mock.method(childProcess, "execFileSync", () => { throw new Error("Helper must not run"); });
  syncBuiltinESMExports();
  try {
    assert.throws(() => captureEvidence(options), /Evidence refused/);
    assert.equal(spy.mock.callCount(), 0);
  } finally { spy.mock.restore(); syncBuiltinESMExports(); }
});
