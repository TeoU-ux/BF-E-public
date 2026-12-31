import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, mock, test } from "node:test";
import { pathToFileURL } from "node:url";
import { extractPortableBackup } from "../../scripts/portable-backup.mjs";
import { writeEncryptedArchive } from "../dist/backup.js";
import { assertPrivateFiles, ensurePrivateDirectory } from "../dist/windows-state-acl.js";

const PASS = "synthetic extraction fixture passphrase";
const CONTENT = "synthetic-private-content";
const RAW = "synthetic-private-error-and-metadata";
const FILE = "diagnostic-private-file.txt";
const MESSAGES = {
  RESTORE_DIRECTORY: "A private evidence directory could not be created or verified. No restore was published.",
  RESTORE_FILE_WRITE: "An evidence file could not be written. No restore was published.",
  RESTORE_FILE_CHECK: "An extracted evidence file could not be read or its contents did not match. No restore was published.",
  RESTORE_FILE_ACL: "Extracted evidence file permissions failed current-user-only verification. No restore was published.",
  RESTORE_MANIFEST: "The evidence manifest could not be written. No restore was published.",
};
let temporary;
let home;
let archivePath;
let scratchDir;
let archiveBefore;

// Inject only at real filesystem boundaries; the archive and restore API stay real.
function injectFault(mode, fs, mock, ensurePrivateDirectory, join, FILE, RAW) {
  const write = fs.writeFileSync;
  const open = fs.openSync;
  const read = fs.readSync;
  const close = fs.closeSync;
  const stat = fs.lstatSync;
  const mkdtemp = fs.mkdtempSync;
  const isFile = (path) => typeof path === "string" && path.endsWith(`\\${FILE}`);
  const failure = () => {
    const error = new Error(RAW);
    error.code = "RESTORE_MANIFEST"; // Untrusted error codes must not be preserved.
    throw error;
  };
  if (mode === "directory-root" || mode === "directory-entry") {
    mock.method(fs, "mkdtempSync", (...args) => {
      const working = mkdtemp(...args);
      const staging = join(working, "private");
      ensurePrivateDirectory(staging);
      if (mode === "directory-entry") ensurePrivateDirectory(join(staging, "evidence"));
      write(join(staging, "evidence", ...(mode === "directory-entry" ? ["repo"] : [])), RAW);
      return working;
    });
  } else if (mode === "write" || mode === "manifest") {
    mock.method(fs, "writeFileSync", (path, ...args) => {
      if (mode === "write" ? isFile(path) : String(path).endsWith("\\evidence-manifest.json")) failure();
      return write(path, ...args);
    });
  } else if (mode === "read" || mode === "comparison") {
    const files = new Set();
    mock.method(fs, "openSync", (path, ...args) => {
      const fd = open(path, ...args);
      if (isFile(path)) files.add(fd);
      return fd;
    });
    mock.method(fs, "closeSync", (fd) => {
      files.delete(fd);
      return close(fd);
    });
    mock.method(fs, "readSync", (fd, buffer, offset, length, position) => {
      if (files.has(fd) && mode === "read") failure();
      const count = read(fd, buffer, offset, length, position);
      if (files.has(fd) && mode === "comparison" && count > 0) buffer[offset] ^= 0xff;
      return count;
    });
  } else if (mode === "acl") {
    mock.method(fs, "lstatSync", (path, ...args) => {
      if (isFile(path)) failure();
      return stat(path, ...args);
    });
  }
}

beforeEach(async () => {
  const base = join(tmpdir(), "opencode");
  fs.mkdirSync(base, { recursive: true });
  temporary = fs.mkdtempSync(join(base, "bfe-extraction-diagnostics-"));
  home = join(temporary, "private");
  ensurePrivateDirectory(home);
  archivePath = join(home, "synthetic-evidence.json");
  scratchDir = join(home, ".bfe", "restores", "synthetic-output");
  await writeEncryptedArchive({
    outPath: archivePath, passphrase: PASS,
    payload: {
      kind: "bfe-preservation-v1", createdAt: new Date().toISOString(), repoHead: "a".repeat(40),
      consistency: "quiescent-double-read-not-atomic", deleted: [], excluded: [],
      entries: [
        ...["repo", "git", "state", "repo/nested"].map((path) => ({
          path, type: "directory", sddl: "O:SYG:SYD:",
        })),
        {
          path: `repo/nested/${FILE}`, type: "file", sddl: "O:SYG:SYD:",
          sha256: createHash("sha256").update(CONTENT).digest("hex"),
          data: Buffer.from(CONTENT).toString("base64"),
        },
      ],
    },
  });
  archiveBefore = fs.readFileSync(archivePath);
});

afterEach(() => {
  mock.restoreAll();
  syncBuiltinESMExports();
  fs.rmSync(temporary, { recursive: true, force: true });
});

const cases = [
  ["directory-root", "RESTORE_DIRECTORY"],
  ["directory-entry", "RESTORE_DIRECTORY"],
  ["write", "RESTORE_FILE_WRITE"],
  ["read", "RESTORE_FILE_CHECK"],
  ["comparison", "RESTORE_FILE_CHECK"],
  ["acl", "RESTORE_FILE_ACL"],
  ["manifest", "RESTORE_MANIFEST"],
];

for (const [mode, code] of cases) {
  test(`extraction identifies ${mode} failure without exposing evidence or publishing output`, async () => {
    injectFault(mode, fs, mock, ensurePrivateDirectory, join, FILE, RAW);
    syncBuiltinESMExports();
    await assert.rejects(extractPortableBackup({ archivePath, passphrase: PASS, scratchDir, home }), (error) => {
      assert.equal(error.code, code);
      assert.equal(error.message, MESSAGES[code]);
      assert.equal(error.cause, undefined);
      return true;
    });
    assert.equal(fs.existsSync(scratchDir), false);
    assert.deepEqual(fs.readdirSync(join(home, ".bfe", "restores")), [], "private staging was cleaned");
    assert.deepEqual(fs.readFileSync(archivePath), archiveBefore);
  });
}

test("synthetic extraction still verifies exact bytes, private ACLs and manifest", async () => {
  const result = await extractPortableBackup({ archivePath, passphrase: PASS, scratchDir, home });
  const file = join(scratchDir, "evidence", "repo", "nested", FILE);
  assert.equal(result.files, 1);
  assert.equal(fs.readFileSync(file, "utf8"), CONTENT);
  assertPrivateFiles([file, join(scratchDir, "evidence-manifest.json")]);
  const manifest = JSON.parse(fs.readFileSync(join(scratchDir, "evidence-manifest.json"), "utf8"));
  assert.equal(Object.hasOwn(manifest.entries.at(-1), "data"), false);
  assert.deepEqual(fs.readFileSync(archivePath), archiveBefore);
});

for (const [mode, code] of cases.filter(([mode]) => !["directory-entry", "comparison"].includes(mode))) {
  test(`actual CLI prints only the static ${code} diagnostic`, async () => {
    const bootstrap = join(home, "synthetic-bootstrap.mjs");
    fs.writeFileSync(bootstrap, `
      import fs from "node:fs";
      import { mock } from "node:test";
      import { syncBuiltinESMExports } from "node:module";
      import { join } from "node:path";
      import { ensurePrivateDirectory } from ${JSON.stringify(pathToFileURL(join(import.meta.dirname, "../dist/windows-state-acl.js")).href)};
      (${injectFault.toString()})(${JSON.stringify(mode)}, fs, mock, ensurePrivateDirectory, join, ${JSON.stringify(FILE)}, ${JSON.stringify(RAW)});
      syncBuiltinESMExports();
      process.stdin.isTTY = true;
      process.stderr.isTTY = true;
      process.stdin.setRawMode = () => {};
    `);
    const child = spawn(process.execPath, [
      "--import", pathToFileURL(bootstrap).href, "scripts/portable-backup.mjs", "extract", archivePath, scratchDir,
    ], {
      cwd: join(import.meta.dirname, "../.."), stdio: ["pipe", "pipe", "pipe"], timeout: 15_000,
      env: { ...process.env, USERPROFILE: home, HOME: home },
    });
    let output = "";
    let sent = false;
    child.stdout.on("data", (chunk) => { output += chunk; });
    child.stderr.on("data", (chunk) => {
      output += chunk;
      if (!sent && output.includes("Portable backup passphrase: ")) {
        sent = true;
        child.stdin.write(`${PASS}\r`);
      }
    });
    const status = await new Promise((accept, reject) => {
      child.once("error", reject);
      child.once("close", accept);
    });
    assert.equal(status, 1);
    assert.equal(sent, true);
    assert.ok(output.includes(`Portable backup failed [${code}]: ${MESSAGES[code]} No original state was migrated.`));
    for (const secret of [PASS, RAW, FILE, CONTENT, home, archivePath, "O:SYG:SYD:"]) {
      assert.equal(output.includes(secret), false, "CLI must not disclose fixture secrets or metadata");
    }
    assert.equal(fs.existsSync(scratchDir), false);
    assert.deepEqual(fs.readdirSync(join(home, ".bfe", "restores")), []);
    assert.deepEqual(fs.readFileSync(archivePath), archiveBefore);
  });
}
