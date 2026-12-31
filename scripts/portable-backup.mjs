#!/usr/bin/env node
import { createHash } from "node:crypto";
import { lstatSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  BackupError, assertBackupPayloadSize, createPrivateBackupStage, exportBackup, readBackupFile,
  readEncryptedArchive, restoreGateBackup, writeEncryptedArchive,
} from "../server/dist/backup.js";
import { StateInventory } from "../server/dist/state-inventory.js";
import { assertPrivateFiles, ensurePrivateDirectory } from "../server/dist/windows-state-acl.js";
import { canonical, outside, passphrase, prepareRestoreParent, restoreDestination, withStoppedState } from "./backup.mjs";
import { captureEvidence, recheckEvidence, validateEvidence } from "./evidence-capture.mjs";

const usage = `Portable preservation backup (build the server first):
  node scripts/portable-backup.mjs check --stopped
  node scripts/portable-backup.mjs backup <new BU-BFE directory> --stopped
  node scripts/portable-backup.mjs verify <evidence.bfe.json>
  node scripts/portable-backup.mjs extract <evidence.bfe.json> <new ~/.bfe/restores/name>
  node scripts/portable-backup.mjs restore <evidence.bfe.json> <new ~/.bfe/restores/name>
Stop BF&E and automatic launchers; pause editors/builds/Git writers before check/backup.
--stopped attests to that quiescence. Double reads are NOT an atomic filesystem snapshot.
Backup uses BFE_STATE_DIR if set; it never acquires, removes or replaces the original lock.
Gitleaks must be installed. Enter/confirm the passphrase ONLY at the local hidden prompt.
Escrow it separately. No passphrase arguments or environment-variable input are supported.
extract preserves inert original state and Git separately; NEVER start that evidence.
restore ALSO creates prepared/state with credentials cleared and epochs advanced.
Neither command starts a server, runs captured code/hooks, or changes the original state.`;

const failures = {
  PASSPHRASE_MISMATCH: "The two passphrase entries did not match. Retry carefully; neither entry was saved.",
  PASSPHRASE_LENGTH: "Use a passphrase of 12 through 1024 characters.",
  PASSPHRASE_INPUT: "Passphrase input failed or was cancelled. Use an interactive local terminal.",
  DESTINATION: "The backup needs a new directory outside the repository and state.",
  BACKUP_PARENT: "The backup parent could not be created or verified as current-user-only. Choose a new parent name; do not weaken permissions.",
  SOURCE_CHECK: "Source safety checks failed. Run check --stopped after pausing BF&E, editors, builds and Git writers; check installed Git/Gitleaks.",
  STAGING: "Private backup staging could not be created. Check available disk space and destination permissions.",
  ENCRYPTION: "Encrypted archive creation failed. Check available disk space and destination permissions.",
  VERIFICATION: "The encrypted archive or its private permissions could not be verified. No backup was published.",
  SOURCE_CHANGED: "Source or permissions changed during backup. Pause all writers before retrying.",
  PUBLICATION: "The final backup could not be published. Check whether the destination already exists.",
  RESTORE_DESTINATION: "Use a new scratch directory under your home .bfe/restores folder, separate from the archive.",
  RESTORE_PARENT: "The restore parent could not be created or verified as current-user-only. Do not weaken permissions.",
  RESTORE_STAGING: "Private restore staging could not be created. Check available disk space and destination permissions.",
  RESTORE_EXTRACTION: "Evidence extraction or its file/permission verification failed. No restore was published.",
  RESTORE_DIRECTORY: "A private evidence directory could not be created or verified. No restore was published.",
  RESTORE_FILE_WRITE: "An evidence file could not be written. No restore was published.",
  RESTORE_FILE_CHECK: "An extracted evidence file could not be read or its contents did not match. No restore was published.",
  RESTORE_FILE_ACL: "Extracted evidence file permissions failed current-user-only verification. No restore was published.",
  RESTORE_MANIFEST: "The evidence manifest could not be written. No restore was published.",
  RESTORE_PREPARATION: "Runtime-state preparation failed. Keep the original archive; do not start its evidence state.",
  RESTORE_PUBLICATION: "The scratch restore could not be published. Check whether the destination already exists.",
  RESTORE_CLEANUP: "Private staging cleanup failed. Retain the current output for inspection rather than rerunning.",
  ARCHIVE_CONTENT: "The decrypted evidence manifest failed validation. Keep the archive unchanged for inspection.",
  DECRYPT_FAILED: "The archive could not be read or decrypted. Check the selected file and passphrase locally.",
  INVALID_AUDIT: "The preserved state lacks valid retained audit history. Runtime preparation was refused; keep the archive unchanged.",
  INVALID_STATE: "The preserved runtime state failed required-file, identity or epoch validation. Runtime preparation was refused.",
};

class PortableBackupFailure extends Error {
  constructor(code) {
    super(failures[code]);
    this.code = code;
  }
}

function checked(code, action) {
  try {
    return action();
  } catch (error) {
    // Only fixed stage diagnostics are surfaced; never print caught messages or child output.
    if (error instanceof PortableBackupFailure && Object.hasOwn(failures, error.code)) throw error;
    throw new PortableBackupFailure(code);
  }
}

function summary(snapshot) {
  return {
    repoHead: snapshot.repoHead,
    files: snapshot.entries.filter((entry) => entry.type === "file").length,
    directories: snapshot.entries.filter((entry) => entry.type === "directory").length,
    excluded: snapshot.excluded.length,
    consistency: snapshot.consistency,
  };
}

async function load(archivePath, secret) {
  const snapshot = await readEncryptedArchive({ inPath: archivePath, passphrase: secret });
  checked("ARCHIVE_CONTENT", () => validateEvidence(snapshot));
  return snapshot;
}

export async function capturePortableBackup({ repoDir, stateDir, outDir, passphrase: secret }) {
  if (typeof secret !== "string" || secret.length < 12 || secret.length > 1024) {
    throw new PortableBackupFailure("PASSPHRASE_LENGTH");
  }
  const repository = checked("SOURCE_CHECK", () => canonical(resolve(repoDir)));
  const state = resolve(stateDir);
  const canonicalState = checked("SOURCE_CHECK", () => canonical(state));
  const destination = checked("DESTINATION", () => {
    outside(repository, canonicalState);
    const target = outside(outDir, repository, canonicalState);
    if (lstatSync(target, { throwIfNoEntry: false })) throw new Error("Target exists.");
    return target;
  });
  checked("BACKUP_PARENT", () => ensurePrivateDirectory(dirname(destination)));
  const snapshot = checked("SOURCE_CHECK", () => captureEvidence({ repoDir: repository, stateDir: state }));
  const stage = checked("STAGING", () => createPrivateBackupStage(dirname(destination), ".bfe-backup-"));
  const { staging } = stage;
  const partial = join(staging, "evidence.partial.json");
  try {
    checked("STAGING", () => ensurePrivateDirectory(staging));
    await writeEncryptedArchive({ outPath: partial, passphrase: secret, payload: snapshot })
      .catch(() => { throw new PortableBackupFailure("ENCRYPTION"); });
    const verified = await load(partial, secret)
      .catch(() => { throw new PortableBackupFailure("VERIFICATION"); });
    const { v: _version, ...verifiedSnapshot } = verified;
    if (JSON.stringify(verifiedSnapshot) !== JSON.stringify(snapshot)) {
      throw new PortableBackupFailure("VERIFICATION");
    }
    checked("VERIFICATION", () => assertPrivateFiles([partial]));
    checked("SOURCE_CHANGED", () => recheckEvidence(snapshot));
    checked("PUBLICATION", () => {
      renameSync(partial, join(staging, "evidence.bfe.json"));
      if (lstatSync(destination, { throwIfNoEntry: false })) throw new Error("Target appeared.");
      stage.verify();
      renameSync(staging, destination);
    });
    return summary(snapshot);
  } finally {
    // Only our private staging is removed; competing destinations and originals stay untouched.
    checked("PUBLICATION", () => stage.cleanup());
  }
}

export async function verifyPortableBackup({ archivePath, passphrase: secret }) {
  return summary(await load(archivePath, secret));
}

function writeEvidence(snapshot, staging) {
  const evidence = join(staging, "evidence");
  checked("RESTORE_DIRECTORY", () => ensurePrivateDirectory(evidence));
  const files = [];
  for (const entry of [...snapshot.entries].sort((a, b) => a.path.split("/").length - b.path.split("/").length)) {
    const path = join(evidence, ...entry.path.split("/"));
    if (entry.type === "directory") {
      checked("RESTORE_DIRECTORY", () => ensurePrivateDirectory(path));
    } else {
      checked("RESTORE_DIRECTORY", () => ensurePrivateDirectory(dirname(path)));
      checked("RESTORE_FILE_WRITE", () =>
        writeFileSync(path, Buffer.from(entry.data, "base64"), { flag: "wx", mode: 0o600, flush: true }));
      files.push(path);
      checked("RESTORE_FILE_ACL", () => assertPrivateFiles([path]));
      checked("RESTORE_FILE_CHECK", () => {
        if (createHash("sha256").update(readBackupFile(path, Buffer.byteLength(entry.data, "base64"))).digest("hex") !== entry.sha256) {
          throw new Error("Extracted evidence comparison failed.");
        }
      });
    }
  }
  checked("RESTORE_FILE_ACL", () => assertPrivateFiles(files));
  const { entries, ...metadata } = snapshot;
  const manifest = {
    ...metadata,
    warning: "Original credential-bearing state and Git are inert evidence. Do not start it or apply recorded ACLs.",
    entries: entries.map(({ data: _data, ...entry }) => entry),
  };
  checked("RESTORE_MANIFEST", () => {
    assertBackupPayloadSize(manifest);
    writeFileSync(join(staging, "evidence-manifest.json"), JSON.stringify(manifest), { flag: "wx", mode: 0o600, flush: true });
  });
  return evidence;
}

async function install({ archivePath, passphrase: secret, scratchDir, home = homedir() }, prepare) {
  const { archive, target } = checked("RESTORE_DESTINATION", () => {
    const archive = canonical(resolve(archivePath));
    const target = outside(restoreDestination(scratchDir, home), archive);
    if (lstatSync(target, { throwIfNoEntry: false })) throw new Error("Restore target exists.");
    return { archive, target };
  });
  const snapshot = await load(archive, secret);
  checked("RESTORE_PARENT", () => prepareRestoreParent(target, home));
  const stage = checked("RESTORE_STAGING", () => createPrivateBackupStage(dirname(target), ".bfe-evidence-"));
  const { staging } = stage;
  try {
    checked("RESTORE_STAGING", () => ensurePrivateDirectory(staging));
    const evidence = checked("RESTORE_EXTRACTION", () => writeEvidence(snapshot, staging));
    let restored;
    if (prepare) {
      const intermediate = join(staging, "migration.partial.json");
      const derived = join(staging, ".preparation-source");
      try {
        // Normal backup validation and token/epoch sanitization apply only to a derived copy.
        if (snapshot.kind === "bfe-preservation-v2") {
          // Retain original locks in inert evidence; lock only this fresh private derived source.
          ensurePrivateDirectory(derived);
          ensurePrivateDirectory(join(derived, "authority"));
          for (const entry of snapshot.entries) {
            if (entry.type !== "file" || !entry.path.startsWith("state/") || entry.path === "state/server.lock" ||
              entry.path.startsWith("state/backups/")) continue;
            writeFileSync(join(derived, entry.path.slice(6)), Buffer.from(entry.data, "base64"), { flag: "wx", mode: 0o600, flush: true });
          }
          await withStoppedState(derived, () => exportBackup({ stateDir: derived, passphrase: secret, outPath: intermediate }));
        } else {
          await exportBackup({ stateDir: join(evidence, "state"), passphrase: secret, outPath: intermediate });
        }
        restored = await restoreGateBackup({
          scratchDir: join(staging, "prepared"), passphrase: secret, inPath: intermediate,
        });
      } catch (error) {
        if (error instanceof BackupError && Object.hasOwn(failures, error.code)) throw error;
        throw new PortableBackupFailure("RESTORE_PREPARATION");
      } finally {
        checked("RESTORE_CLEANUP", () => stage.verify());
        checked("RESTORE_CLEANUP", () => rmSync(intermediate, { force: true }));
        checked("RESTORE_CLEANUP", () => rmSync(derived, { recursive: true, force: true }));
      }
    }
    checked("RESTORE_PUBLICATION", () => {
      if (lstatSync(target, { throwIfNoEntry: false })) throw new Error("Restore target appeared.");
      stage.verify();
      renameSync(staging, target);
    });
    return { ...summary(snapshot), ...restored };
  } finally {
    checked("RESTORE_CLEANUP", () => stage.cleanup());
  }
}

export async function extractPortableBackup(options) {
  return install(options, false);
}

export async function restorePortableBackup(options) {
  return install(options, true);
}

async function main(args) {
  if (args.length === 0 || (args.length === 1 && args[0] === "--help")) {
    console.log(usage);
    return;
  }
  const [command, first, second] = args;
  const capture = command === "backup" && args.length === 3 && second === "--stopped";
  const check = command === "check" && args.length === 2 && first === "--stopped";
  if (!capture && !check && !(command === "verify" && args.length === 2) &&
      !(["extract", "restore"].includes(command) && args.length === 3)) {
    throw new Error(usage);
  }
  if (capture || check) {
    const repoDir = fileURLToPath(new URL("..", import.meta.url));
    const stateDir = new StateInventory().stateDir;
    if (check) {
      const snapshot = captureEvidence({ repoDir, stateDir });
      recheckEvidence(snapshot);
      console.log(`Preservation preflight passed: ${summary(snapshot).files} files; no archive created. Stop all writers again before backup.`);
      return;
    }
    const secret = await passphrase("New portable backup passphrase: ")
      .catch(() => { throw new PortableBackupFailure("PASSPHRASE_INPUT"); });
    const confirmation = await passphrase("Confirm portable backup passphrase: ")
      .catch(() => { throw new PortableBackupFailure("PASSPHRASE_INPUT"); });
    if (secret !== confirmation) throw new PortableBackupFailure("PASSPHRASE_MISMATCH");
    const result = await capturePortableBackup({ repoDir, stateDir, outDir: first, passphrase: secret });
    console.log(`Verified portable evidence archive: ${result.files} files. Originals unchanged; this is not a phase-gate restore proof.`);
    return;
  }
  const secret = await passphrase("Portable backup passphrase: ")
    .catch(() => { throw new PortableBackupFailure("PASSPHRASE_INPUT"); });
  const options = { archivePath: first, passphrase: secret, scratchDir: second };
  const result = command === "verify" ? await verifyPortableBackup(options) :
    await (command === "restore" ? restorePortableBackup(options) : extractPortableBackup(options));
  console.log(`Portable evidence ${command} verified: ${result.files} files; HEAD ${result.repoHead}.`);
  if (command === "restore") {
    console.log(`Prepared state only: securityEpoch=${result.securityEpoch}, rightsEpoch=${result.rightsEpoch}. Review roots before any isolated startup.`);
  }
}

if (import.meta.main) {
  try {
    await main(process.argv.slice(2));
  } catch (error) {
    console.error(error instanceof PortableBackupFailure || (error instanceof BackupError && Object.hasOwn(failures, error.code))
      ? `Portable backup failed [${error.code}]: ${failures[error.code]} No original state was migrated.`
      : "Portable backup command failed. Check arguments (--help), local TTY, stopped writers, Gitleaks, paths and permissions. No original state was migrated.");
    process.exitCode = 1;
  }
}
