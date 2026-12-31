#!/usr/bin/env node
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { lstatSync, realpathSync, renameSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";
import {
  BackupError, acquireOfflineStateLock, assertOfflineStateLock, backupBase64Size, backupStateFormat,
  createPrivateBackupStage, exportBackup, includeBackupSourcePath, readBackupFile, restoreGateBackup, verifyBackup,
} from "../server/dist/backup.js";
import { StateInventory } from "../server/dist/state-inventory.js";
import { ensurePrivateDirectory } from "../server/dist/windows-state-acl.js";

const repo = fileURLToPath(new URL("..", import.meta.url));
const usage = `Usage (run after building the server, with BF&E stopped):
  node scripts/backup.mjs backup <new BU-BFE directory outside repo and state>
  node scripts/backup.mjs verify <archive file>
  node scripts/backup.mjs restore <archive file> <new directory under ~/.bfe/restores>
Backup and restore use the configured server state path (BFE_STATE_DIR, if set).
Keep the release keystore/passwords outside the checkout. Escrow the backup passphrase separately.
Restore prepares scratch only and reports identity and epochs before any server start.`;

export function canonical(path) {
  const entry = lstatSync(path, { throwIfNoEntry: false });
  if (entry) return realpathSync.native(path);
  const parent = dirname(path);
  if (parent === path) throw new Error("Cannot resolve destination volume.");
  return join(canonical(parent), relative(parent, path));
}

function contains(parent, child) {
  const path = relative(parent, child);
  return path === "" || (!isAbsolute(path) && path !== ".." && !path.startsWith(`..${sep}`));
}

export function outside(path, ...protectedPaths) {
  const target = canonical(resolve(path));
  if (protectedPaths.some((item) => contains(item, target) || contains(target, item))) {
    throw new Error("The destination must be separate from the repository, state and archive.");
  }
  return target;
}

export function restoreDestination(path, home = homedir()) {
  const target = resolve(path);
  const base = join(home, ".bfe", "restores");
  if (target === base || !contains(base, target)) {
    throw new Error("The new scratch destination must be under ~/.bfe/restores.");
  }
  const resolved = canonical(target);
  const privateHome = join(canonical(home), ".bfe");
  const expected = join(privateHome, "restores");
  if (canonical(privateHome) !== privateHome || canonical(expected) !== expected ||
      resolved === expected || !contains(expected, resolved)) {
    throw new Error("The scratch destination must not leave the private restore directory.");
  }
  return resolved;
}

export function prepareRestoreParent(target, home = homedir()) {
  target = restoreDestination(target, home);
  const base = join(home, ".bfe");
  ensurePrivateDirectory(base);
  let parent = join(base, "restores");
  ensurePrivateDirectory(parent);
  for (const segment of relative(parent, dirname(target)).split(sep).filter(Boolean)) {
    parent = join(parent, segment);
    ensurePrivateDirectory(parent);
  }
}

export async function withStoppedState(stateDir, action) {
  const path = join(stateDir, "server.lock");
  // Leave any existing lock untouched, including stale, malformed or linked markers.
  if (lstatSync(path, { throwIfNoEntry: false })) {
    throw new Error("State lock exists; stop BF&E cleanly before retrying.");
  }
  let lock;
  try {
    lock = acquireOfflineStateLock(stateDir);
  } catch {
    throw new Error("Cannot acquire the state lock; stop BF&E cleanly before retrying.");
  }
  try {
    return await action();
  } finally {
    lock.release();
  }
}

/** Caller holds the offline state lock; publish only a completely verified archive. */
export async function writeStoppedBackup({ stateDir, passphrase: secret, outDir, source }) {
  const refuseExisting = () => {
    if (lstatSync(outDir, { throwIfNoEntry: false })) {
      throw new BackupError("BACKUP_TARGET_EXISTS", "backup requires a new directory");
    }
  };
  refuseExisting();
  assertOfflineStateLock(stateDir);
  backupStateFormat(stateDir);
  const stage = createPrivateBackupStage(dirname(outDir), ".bfe-backup-");
  const { staging } = stage;
  try {
    ensurePrivateDirectory(staging);
    const outPath = join(staging, "backup.bfe.json");
    await exportBackup({ stateDir, passphrase: secret, outPath, source });
    const result = await verifyBackup({ outPath, passphrase: secret, requireSource: true });
    refuseExisting();
    assertOfflineStateLock(stateDir);
    stage.verify();
    renameSync(staging, outDir);
    return result;
  } finally {
    stage.cleanup();
  }
}

function git(directory, ...args) {
  const env = Object.fromEntries(Object.entries(process.env).filter(([name]) => !/^GIT_/i.test(name)));
  return execFileSync("git", ["--no-optional-locks", "-C", directory, ...args], {
    env, stdio: ["ignore", "pipe", "ignore"], maxBuffer: 8 * 1024 * 1024,
  });
}

export function planBackupSource(directory, readGit = git) {
  const utf8 = new TextDecoder("utf-8", { fatal: true });
  const head = utf8.decode(readGit(directory, "rev-parse", "--verify", "HEAD")).trim();
  const list = (...args) => utf8.decode(readGit(directory, ...args)).split("\0").filter(Boolean);
  const tracked = new Set([
    ...list("ls-tree", "-r", "--name-only", "-z", head),
    ...list("ls-files", "-z", "--cached"),
  ]);
  const files = [];
  const deleted = [];
  let total = 0;
  let encoded = 0;
  for (const path of [...new Set([...tracked, ...list("ls-files", "-z", "--others", "--exclude-standard")])].sort()) {
    if (!includeBackupSourcePath(path)) continue;
    const segments = path.split("/");
    let resolved = directory;
    let stat;
    for (const [index, segment] of segments.entries()) {
      resolved = join(resolved, segment);
      stat = lstatSync(resolved, { throwIfNoEntry: false });
      if (!stat) break;
      const last = index === segments.length - 1;
      if (last ? !stat.isFile() || stat.nlink !== 1 : !stat.isDirectory()) {
        throw new Error("Cannot capture linked, nested-repository or non-regular source entries.");
      }
    }
    if (!stat) {
      if (!tracked.has(path)) throw new Error("The worktree changed during backup; retry with edits stopped.");
      deleted.push(path);
      continue;
    }
    total += stat.size;
    if (total > 128 * 1024 * 1024) throw new Error("The source snapshot exceeds 128 MiB.");
    encoded += backupBase64Size(stat.size) + Buffer.byteLength(JSON.stringify(path)) + 128;
    if (encoded > Math.floor((512 * 1024 * 1024 - 4096) * 3 / 4)) {
      throw new BackupError("ARCHIVE_TOO_LARGE", "archive exceeds the size limit");
    }
    files.push({ path, tracked: tracked.has(path), disk: resolved, stat });
  }
  return { head, files, deleted };
}

export function captureSource(directory, readGit = git) {
  const source = planBackupSource(directory, readGit);
  return { ...source, files: source.files.map(({ path, tracked, disk, stat }) => {
    const bytes = readBackupFile(disk, stat.size, stat);
    return { path, tracked, sha256: createHash("sha256").update(bytes).digest("hex"), data: bytes.toString("base64") };
  }) };
}

export async function passphrase(label) {
  if (!process.stdin.isTTY || !process.stderr.isTTY) throw new Error("An interactive local terminal is required.");
  // Terminal mode disables console echo; no output stream is attached to readline.
  const input = createInterface({ input: process.stdin, terminal: true, historySize: 0 });
  process.stderr.write(label);
  try {
    const value = await new Promise((accept, reject) => {
      const cancel = () => reject(new Error("Passphrase prompt cancelled."));
      input.once("line", accept);
      input.once("close", cancel);
      input.once("SIGINT", cancel);
    });
    if (!value) throw new Error("Passphrase cannot be empty.");
    return value;
  } finally {
    input.close();
    process.stderr.write("\n");
  }
}

async function main(args) {
  const [command, first, second] = args;
  if (!args.length || (args.length === 1 && command === "--help")) {
    console.log(usage);
    return;
  }
  if (!first || (command === "restore" ? args.length !== 3 || !second :
    !["backup", "verify"].includes(command) || args.length !== 2)) throw new Error(usage);
  if (command === "verify") {
    const result = await verifyBackup({ outPath: first, passphrase: await passphrase("Backup passphrase: ") });
    console.log(`Verified encrypted archive: ${result.files.length} state files, ${result.sourceFiles ?? 0} source files.`);
    return;
  }

  const stateDir = canonical(resolve(new StateInventory().stateDir));
  const repository = canonical(repo);
  if (contains(repository, stateDir) || contains(stateDir, repository)) {
    throw new Error("The server state directory and repository must be separate.");
  }
  if (command === "backup") {
    if (!lstatSync(stateDir, { throwIfNoEntry: false })?.isDirectory()) throw new Error("Server state directory is missing.");
    const destination = outside(first, repository, stateDir);
    const secret = await passphrase("New backup passphrase: ");
    if (secret !== await passphrase("Confirm backup passphrase: ")) throw new Error("Passphrases do not match.");
    const result = await withStoppedState(stateDir, async () => {
      const source = captureSource(repository);
      return writeStoppedBackup({ stateDir, passphrase: secret, outDir: destination, source });
    });
    console.log(`Verified encrypted backup: ${result.files.length} state files, ${result.sourceFiles} source files.`);
  } else {
    const archive = canonical(resolve(first));
    const scratchDir = outside(restoreDestination(second), repository, stateDir, archive);
    prepareRestoreParent(scratchDir);
    const secret = await passphrase("Backup passphrase: ");
    const result = await withStoppedState(stateDir,
      () => restoreGateBackup({ scratchDir, passphrase: secret, inPath: archive }));
    console.log(`Scratch restored: ${result.sourceFiles} source files; snapshot credentials cleared.`);
    console.log(`serverId=${result.serverId} TLS fingerprint=${result.fp} securityEpoch=${result.securityEpoch} rightsEpoch=${result.rightsEpoch}`);
  }
}

if (import.meta.main) {
  try {
    await main(process.argv.slice(2));
  } catch (error) {
    const filesystemError = error?.code && !(error instanceof BackupError);
    console.error(filesystemError ? "Backup command failed; check paths, permissions and Git availability." : error.message);
    process.exitCode = 1;
  }
}
