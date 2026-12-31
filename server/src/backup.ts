import { createCipheriv, createDecipheriv, createHash, createPrivateKey, createPublicKey, randomBytes, randomUUID, X509Certificate } from "node:crypto";
import { closeSync, fstatSync, lstatSync, mkdirSync, mkdtempSync, openSync, readdirSync, readSync, renameSync, rmSync, writeFileSync, type Stats } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { tmpdir } from "node:os";
import { hashRaw } from "@node-rs/argon2";
import koffi from "koffi";
import { AUDIT_FILE_NAME, AUDIT_FILES, verifyAuditSnapshot } from "./audit-log.js";
import { assertPrivateFiles, ensurePrivateDirectory } from "./windows-state-acl.js";
import { exportSecuritySnapshot, restoreSecuritySnapshot } from "./security-store-backup.js";
import { SECURITY_STORE_LIMITS } from "./security-store.js";

/**
 * BF&E encrypted backup / restore (docs/SECURITY.md §5.4).
 *
 * V2 wraps a random data key with the Argon2id-derived key. Both GCM operations
 * bind the header with role-separated AAD. V1 is read-only compatibility.
 * The manifest and the allowlisted state (including pepper) are encrypted.
 */

export class BackupError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = "BackupError";
    this.code = code;
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

const VERSION = 2;
const KDF_NAME = "argon2id";
const MEMORY_COST = 65_536; // 64 MiB
const TIME_COST = 3;
const PARALLELISM = 4;
const KEY_LEN = 32;
const NONCE_LEN = 12;
const SALT_LEN = 16;
const TAG_LEN = 16;
const CIPHER = "aes-256-gcm";
const MAX_ARCHIVE_BYTES = 512 * 1024 * 1024;
const MAX_PAYLOAD_BYTES = Math.floor((MAX_ARCHIVE_BYTES - 4096) * 3 / 4);
const SECURITY_ARCHIVE_FORMAT = "sqlite-security-snapshot-v1";
const SECURITY_STATE_FORMAT = "sqlite-security-v1";
const SNAPSHOT_FILE = "security.snapshot";

// Allowlisted state files. `server.lock` is deliberately absent.
const ALLOWED_FILES = [
  "config.json",
  "tokens.json",
  "pairing.json",
  "pepper.bin",
  "identity.key",
  "identity.crt",
  "identity.json",
  "admin.json",
  "service.json",
  ...AUDIT_FILES,
];
const SECURITY_FILES = [...ALLOWED_FILES.filter((name) => name !== "tokens.json" && name !== "pairing.json"),
  "state-format.json", SNAPSHOT_FILE];

type KdfParams = {
  memoryCost: number;
  timeCost: number;
  parallelism: number;
  outputLen: number;
};

type Archive = {
  v: number;
  kdf: KdfParams & { name?: string; salt: string };
  cipher: { name?: string; nonce: string; tag: string };
  wrappedKey?: { nonce: string; tag: string; data: string };
  data: string;
};

export type SourceSnapshot = {
  head: string;
  files: { path: string; tracked: boolean; sha256: string; data: string }[];
  deleted: string[];
};

const STATE_SECRETS = ["pepper.bin", "identity.key", "tokens.json", "admin.json", "pairing.json", SNAPSHOT_FILE];

function invalidSecurityState(): never {
  throw new BackupError("INVALID_STATE", "invalid or unsupported security authority state");
}

function tooLarge(): never {
  throw new BackupError("ARCHIVE_TOO_LARGE", "archive exceeds the size limit");
}

export function backupBase64Size(bytes: number): number {
  return 4 * Math.ceil(bytes / 3);
}

/** Counts inert JSON before serialization; reserved bytes represent not-yet-read base64 data. */
export function assertBackupPayloadSize(value: unknown, reservedBytes = 0): number {
  let total = reservedBytes;
  if (!Number.isSafeInteger(total) || total < 0) tooLarge();
  const ancestors = new Set<object>();
  const add = (count: number) => {
    total += count;
    if (!Number.isSafeInteger(total) || total > MAX_PAYLOAD_BYTES) tooLarge();
  };
  add(0);
  const string = (text: string) => {
    add(Buffer.byteLength(text) + 2);
    for (const match of text.matchAll(/["\\\u0000-\u001f\ud800-\udfff]/g)) {
      const code = match[0].charCodeAt(0), index = match.index;
      if (code >= 0xd800 && code <= 0xdbff && text.charCodeAt(index + 1) >= 0xdc00 && text.charCodeAt(index + 1) <= 0xdfff) continue;
      if (code >= 0xdc00 && code <= 0xdfff && text.charCodeAt(index - 1) >= 0xd800 && text.charCodeAt(index - 1) <= 0xdbff) continue;
      add(code >= 0xd800 ? 3 : code < 32 && ![8, 9, 10, 12, 13].includes(code) ? 5 : 1);
    }
  };
  const visit = (item: unknown): void => {
    if (item === null || item === undefined) { add(4); return; }
    if (typeof item === "string") { string(item); return; }
    if (typeof item === "number") { add(String(Number.isFinite(item) ? item : null).length); return; }
    if (typeof item === "boolean") { add(item ? 4 : 5); return; }
    if (typeof item !== "object" || ancestors.has(item) ||
      ![Array.isArray(item) ? Array.prototype : Object.prototype, null].includes(Object.getPrototypeOf(item))) {
      throw new BackupError("DECRYPT_FAILED", "archive payload must be inert JSON");
    }
    const hook = Object.getOwnPropertyDescriptor(item, "toJSON");
    if (hook && (!Object.hasOwn(hook, "value") || typeof hook.value === "function")) {
      throw new BackupError("DECRYPT_FAILED", "archive payload must be inert JSON");
    }
    ancestors.add(item);
    add(2);
    let count = 0;
    const array = Array.isArray(item);
    if (array && (item.length ? item.length * 3 - 1 : 0) > MAX_PAYLOAD_BYTES - total) tooLarge();
    const keys = array ? (function* () { for (let index = 0; index < item.length; index++) yield String(index); })() : Object.keys(item);
    for (const key of keys) {
      const property = Object.getOwnPropertyDescriptor(item, key) ?? { value: undefined };
      if (!Object.hasOwn(property, "value")) throw new BackupError("DECRYPT_FAILED", "archive payload must be inert JSON");
      if (!Array.isArray(item) && property.value === undefined) continue;
      if (count++) add(1);
      if (!Array.isArray(item)) { string(key); add(1); }
      visit(property.value);
    }
    ancestors.delete(item);
  };
  visit(value);
  return total;
}

function sameObject(a: Stats, b: Stats): boolean {
  return a.dev === b.dev && a.ino === b.ino && a.birthtimeMs === b.birthtimeMs;
}

/** At most the admitted size plus one byte is read; growth never triggers an EOF-sized allocation. */
export function readBackupFile(path: string, maxBytes: number, expected?: Stats): Buffer {
  let fd: number | undefined;
  try {
    const before = expected ?? lstatSync(path);
    if (!before.isFile() || before.nlink !== 1 || !Number.isSafeInteger(before.size) || before.size > maxBytes) invalidSecurityState();
    fd = openSync(path, "r");
    const opened = fstatSync(fd);
    if (!sameObject(before, opened) || opened.size !== before.size || !opened.isFile() || opened.nlink !== 1) invalidSecurityState();
    const bytes = Buffer.alloc(before.size + 1);
    let length = 0;
    while (length < bytes.length) {
      const count = readSync(fd, bytes, length, bytes.length - length, length);
      if (count === 0) break;
      length += count;
    }
    const after = fstatSync(fd), named = lstatSync(path);
    if (length !== before.size || !sameObject(before, after) || !sameObject(after, named) ||
      after.nlink !== 1 || named.nlink !== 1 || after.size !== before.size || named.size !== before.size ||
      before.mtimeMs !== after.mtimeMs || before.ctimeMs !== after.ctimeMs) invalidSecurityState();
    return bytes.subarray(0, length);
  } catch { return invalidSecurityState(); }
  finally { if (fd !== undefined) closeSync(fd); }
}

function offlineLockApi() {
  if (process.platform !== "win32") throw new BackupError("OFFLINE_LOCK_UNAVAILABLE", "verified offline lock is unavailable");
  const kernel = koffi.load("kernel32.dll");
  return {
    create: kernel.func("void *CreateFileW(str16 path, uint32_t access, uint32_t share, void *security, uint32_t creation, uint32_t flags, void *templateFile)"),
    info: kernel.func("int GetFileInformationByHandle(void *handle, void *information)"),
    write: kernel.func("int WriteFile(void *handle, void *buffer, uint32_t size, _Out_ uint32_t *written, void *overlapped)"),
    flush: kernel.func("int FlushFileBuffers(void *handle)"),
    dispose: kernel.func("int SetFileInformationByHandle(void *handle, int informationClass, void *information, uint32_t size)"),
    close: kernel.func("int CloseHandle(void *handle)"),
  };
}
let offlineApi: ReturnType<typeof offlineLockApi> | undefined;
type OfflineMarker = { handle: unknown; path: string; stat: Stats; bytes: Buffer; bootId: string; identity: Buffer };
const offlineMarkers = new Map<string, OfflineMarker>();
const lockKey = (stateDir: string) => process.platform === "win32" ? resolve(stateDir).toLowerCase() : resolve(stateDir);

function ownsMarker(marker: OfflineMarker): boolean {
  try {
    const info = Buffer.alloc(52);
    if (!offlineApi!.info(marker.handle, info) || !info.subarray(28).equals(marker.identity)) return false;
    const stat = lstatSync(marker.path);
    return sameObject(marker.stat, stat) &&
      readBackupFile(marker.path, 4096, stat).equals(marker.bytes);
  } catch { return false; }
}

/** CREATE_NEW and read-sharing only pin this exact marker until handle-based deletion. No recovery. */
export function acquireOfflineStateLock(stateDir: string): { release(): void } {
  ensurePrivateDirectory(stateDir);
  const key = lockKey(stateDir), path = join(stateDir, "server.lock"), bootId = randomUUID();
  const bytes = Buffer.from(JSON.stringify({ pid: process.pid, bootId, startedAt: new Date().toISOString() }));
  const api = offlineApi ??= offlineLockApi();
  // GENERIC_READ | GENERIC_WRITE | DELETE; FILE_SHARE_READ; CREATE_NEW; OPEN_REPARSE_POINT.
  const handle = api.create(path, 0xc0010000, 1, null, 1, 0x00200080, null);
  if (handle === null || koffi.address(handle) === 0xffffffffffffffffn) {
    throw new BackupError("OFFLINE_LOCK_EXISTS", "cannot exclusively acquire offline state lock");
  }
  let marker: OfflineMarker | undefined;
  let released = false;
  const release = () => {
    if (released) return;
    released = true;
    let failed = false;
    try {
      // FILE_DISPOSITION_INFO binds deletion to the retained CREATE_NEW handle, including incomplete writes.
      if (!api.dispose(handle, 4, Buffer.from([1]), 1)) failed = true;
    }
    finally {
      if (marker && offlineMarkers.get(key) === marker) offlineMarkers.delete(key);
      if (!api.close(handle)) failed = true;
    }
    if (failed) throw new BackupError("OFFLINE_LOCK_RELEASE", "offline state lock cleanup failed");
  };
  try {
    const written = [0];
    if (!api.write(handle, bytes, bytes.length, written, null) || written[0] !== bytes.length || !api.flush(handle)) {
      throw new BackupError("OFFLINE_LOCK_WRITE", "offline state lock initialization failed");
    }
    const info = Buffer.alloc(52);
    if (!api.info(handle, info) || (info.readUInt32LE(0) & 0x410) !== 0 || info.readUInt32LE(40) !== 1) invalidSecurityState();
    marker = { handle, path, stat: lstatSync(path), bytes, bootId, identity: Buffer.from(info.subarray(28)) };
    assertPrivateFiles([path]);
    if (!ownsMarker(marker) || offlineMarkers.has(key)) invalidSecurityState();
    offlineMarkers.set(key, marker);
    return { release };
  } catch (error) { release(); throw error; }
}

export function assertOfflineStateLock(stateDir: string): void {
  const marker = offlineMarkers.get(lockKey(stateDir));
  if (!marker || !ownsMarker(marker) || JSON.parse(marker.bytes.toString("utf8")).bootId !== marker.bootId) invalidSecurityState();
}

/** The wrapper identity, its private parent and its only child remain bound through publication/cleanup. */
export function createPrivateBackupStage(parent: string, prefix: string) {
  ensurePrivateDirectory(parent);
  const parentStat = lstatSync(parent);
  const working = mkdtempSync(join(parent, prefix));
  const wrapperStat = lstatSync(working), staging = join(working, "private");
  let childStat: Stats | undefined;
  const checkWrapper = () => {
    if (!sameObject(parentStat, lstatSync(parent))) throw new BackupError("STAGING_CHANGED", "private backup staging ownership changed");
    ensurePrivateDirectory(parent);
    const current = lstatSync(working);
    if (!sameObject(parentStat, lstatSync(parent)) || !sameObject(wrapperStat, current) ||
      !current.isDirectory() || current.isSymbolicLink()) {
      throw new BackupError("STAGING_CHANGED", "private backup staging ownership changed");
    }
  };
  const verify = () => {
    checkWrapper();
    if (!childStat || !sameObject(childStat, lstatSync(staging))) {
      throw new BackupError("STAGING_CHANGED", "private backup staging ownership changed");
    }
    ensurePrivateDirectory(staging);
  };
  const cleanup = () => {
    checkWrapper();
    const child = lstatSync(staging, { throwIfNoEntry: false });
    if ((child && (!childStat || !sameObject(childStat, child))) ||
      readdirSync(working).some((name) => name !== "private")) {
      throw new BackupError("STAGING_CHANGED", "private backup staging ownership changed");
    }
    rmSync(working, { recursive: true, force: true });
  };
  try {
    checkWrapper();
    ensurePrivateDirectory(staging);
    childStat = lstatSync(staging);
    return { working, staging, verify, cleanup };
  } catch (error) {
    try { checkWrapper(); if (readdirSync(working).length === 0) rmSync(working, { recursive: true }); }
    catch { /* Leave any replacement or uncertain wrapper untouched. */ }
    throw error;
  }
}

function privateArchiveStage(prefix: string) {
  const base = join(tmpdir(), "opencode");
  mkdirSync(base, { recursive: true });
  const parent = join(base, "bfe-private-archives");
  ensurePrivateDirectory(parent);
  return createPrivateBackupStage(parent, prefix);
}

/** Explicit selection only; a database without its format marker is never legacy. */
export function backupStateFormat(stateDir: string): "legacy" | "sqlite-security-v1" {
  try {
    const names = readdirSync(stateDir);
    if (!names.includes("state-format.json")) {
      if (names.some((name) => /^(?:authority|state-format\.json|security\.snapshot)$/i.test(name) ||
        /\.(?:sqlite|db)(?:-|$)/i.test(name))) invalidSecurityState();
      return "legacy";
    }
    const path = join(stateDir, "state-format.json");
    const entry = lstatSync(path);
    if (!entry.isFile() || entry.nlink !== 1 || entry.size > 128) invalidSecurityState();
    const marker = JSON.parse(readBackupFile(path, 128, entry).toString("utf8"));
    if (!marker || marker.stateFormat !== SECURITY_STATE_FORMAT || Object.keys(marker).length !== 1) invalidSecurityState();
    const allowed = new Set([...SECURITY_FILES.filter((name) => name !== SNAPSHOT_FILE), "authority", "server.lock", "backups"]);
    for (const name of names) {
      const stat = lstatSync(join(stateDir, name));
      if (!allowed.has(name) || (["authority", "backups"].includes(name) ? !stat.isDirectory() || stat.isSymbolicLink() :
        !stat.isFile() || stat.nlink !== 1)) invalidSecurityState();
    }
    return SECURITY_STATE_FORMAT;
  } catch { return invalidSecurityState(); }
}

function requireOfflineLock(stateDir: string): void {
  assertOfflineStateLock(stateDir);
}

function validateSecurityFiles(files: Record<string, string>): void {
  try {
    for (const name of ["config.json", "pepper.bin", "admin.json", "identity.json", "identity.key",
      "identity.crt", "state-format.json", SNAPSHOT_FILE]) if (!Object.hasOwn(files, name)) invalidSecurityState();
    if (decode(files["state-format.json"]).length > 128 ||
      decode(files["config.json"]).length > 1024 * 1024 || decode(files["pepper.bin"]).length !== 32 ||
      decode(files[SNAPSHOT_FILE]).length > SECURITY_STORE_LIMITS.maxSnapshotBytes) invalidSecurityState();
    const marker = JSON.parse(decode(files["state-format.json"]).toString("utf8"));
    if (!marker || marker.stateFormat !== SECURITY_STATE_FORMAT || Object.keys(marker).length !== 1) invalidSecurityState();
    const config = JSON.parse(decode(files["config.json"]).toString("utf8"));
    if (!config || typeof config !== "object" || Array.isArray(config) ||
      Object.hasOwn(config, "roots") || Object.hasOwn(config, "rootRightsEpoch")) invalidSecurityState();
    const admin = JSON.parse(decode(files["admin.json"]).toString("utf8"));
    if (!admin || typeof admin !== "object" || Array.isArray(admin)) invalidSecurityState();
    identify(files);
  } catch { invalidSecurityState(); }
}

function installSecurityState(files: Record<string, string>, dir: string) {
  const lock = acquireOfflineStateLock(dir);
  try {
    const metadata = restoreSecuritySnapshot({
      stateDir: dir, pepper: decode(files["pepper.bin"]), snapshot: decode(files[SNAPSHOT_FILE]),
    });
    const output = new Map(Object.entries(files)
      .filter(([name]) => ![SNAPSHOT_FILE, "state-format.json", "service.json"].includes(name))
      .map(([name, data]) => [name, decode(data)]));
    installState(output, dir);
    // Publish the explicit format only after the sanitized authority and external files exist.
    writeFileSync(join(dir, "state-format.json"), decode(files["state-format.json"]), { flag: "wx", mode: 0o600, flush: true });
    return { securityEpoch: metadata.securityEpoch, rightsEpoch: metadata.rightsEpoch };
  } catch { return invalidSecurityState(); }
  finally { lock.release(); }
}

function verifySecuritySnapshot(files: Record<string, string>): void {
  // Core restore is also the authenticated snapshot verifier. Its private scratch never becomes runnable output.
  const stage = privateArchiveStage("bfe-archive-check-");
  let lock: ReturnType<typeof acquireOfflineStateLock> | undefined;
  try {
    const state = stage.staging;
    lock = acquireOfflineStateLock(state);
    restoreSecuritySnapshot({ stateDir: state, pepper: decode(files["pepper.bin"]), snapshot: decode(files[SNAPSHOT_FILE]) });
  } catch { invalidSecurityState(); }
  finally {
    lock?.release();
    stage.cleanup();
  }
}

function kdfParams(): KdfParams {
  return { memoryCost: MEMORY_COST, timeCost: TIME_COST, parallelism: PARALLELISM, outputLen: KEY_LEN };
}

function buildAad(kdf: KdfParams, salt: Buffer, nonce: Buffer): Buffer {
  const s = `bfe-backup-v1|argon2id|m=${kdf.memoryCost},t=${kdf.timeCost},p=${kdf.parallelism},len=${kdf.outputLen}|salt=${salt.toString("base64")}|nonce=${nonce.toString("base64")}`;
  return Buffer.from(s, "utf8");
}

function v2Aad(role: "key" | "payload", salt: Buffer, dataNonce: Buffer, wrapNonce: Buffer): Buffer {
  return Buffer.from(`bfe-backup-v2|${role}|${CIPHER}|${KDF_NAME}|${MEMORY_COST},${TIME_COST},${PARALLELISM},${KEY_LEN}|${salt.toString("base64")}|${dataNonce.toString("base64")}|${wrapNonce.toString("base64")}`);
}

function seal(bytes: Buffer, key: Buffer, nonce: Buffer, aad: Buffer) {
  const cipher = createCipheriv(CIPHER, key, nonce, { authTagLength: TAG_LEN });
  cipher.setAAD(aad);
  return {
    nonce: nonce.toString("base64"),
    data: Buffer.concat([cipher.update(bytes), cipher.final()]).toString("base64"),
    tag: cipher.getAuthTag().toString("base64"),
  };
}

function open(data: string, tag: string, key: Buffer, nonce: Buffer, aad: Buffer): Buffer {
  const decipher = createDecipheriv(CIPHER, key, nonce, { authTagLength: TAG_LEN });
  decipher.setAAD(aad);
  decipher.setAuthTag(decode(tag, TAG_LEN));
  return Buffer.concat([decipher.update(decode(data)), decipher.final()]);
}

function decode(data: string, length?: number): Buffer {
  const bytes = Buffer.from(data, "base64");
  if (bytes.toString("base64") !== data || (length !== undefined && bytes.length !== length)) {
    throw new BackupError("DECRYPT_FAILED", "invalid archive encoding");
  }
  return bytes;
}

function readAllowlisted(stateDir: string, source?: SourceSnapshot): Record<string, string> {
  const files: Record<string, string> = {};
  const security = backupStateFormat(stateDir) === SECURITY_STATE_FORMAT;
  if (security) {
    ensurePrivateDirectory(stateDir);
    requireOfflineLock(stateDir);
  }
  const planned: { name: string; path: string; entry: Stats; limit: number }[] = [];
  let encodedSize = 0;
  for (const name of security ? SECURITY_FILES.filter((name) => name !== SNAPSHOT_FILE) : ALLOWED_FILES) {
    const path = join(stateDir, name);
    const entry = lstatSync(path, { throwIfNoEntry: false });
    if (!entry) continue;
    if (!entry.isFile() || entry.nlink !== 1) throw new BackupError("INVALID_STATE", "unsafe state entry");
    if (security) assertPrivateFiles([path]);
    const limit = name === "state-format.json" ? 128 : name === "config.json" ? 1024 * 1024 :
      name === "pepper.bin" ? 32 : 120 * 1024 * 1024;
    if (security && entry.size > limit) throw new BackupError("INVALID_STATE", "state entry exceeds the size limit");
    encodedSize += backupBase64Size(entry.size);
    if (encodedSize > MAX_PAYLOAD_BYTES) tooLarge();
    planned.push({ name, path, entry, limit: security ? limit : MAX_PAYLOAD_BYTES });
  }
  const emptyFiles = Object.fromEntries(planned.map(({ name }) => [name, ""]));
  if (security) emptyFiles[SNAPSHOT_FILE] = "";
  const skeleton = { v: VERSION, createdAt: new Date().toISOString(), files: emptyFiles, source,
    stateArchiveFormat: security ? SECURITY_ARCHIVE_FORMAT : undefined,
    secrets: STATE_SECRETS.filter((name) => Object.hasOwn(emptyFiles, name)) };
  assertBackupPayloadSize(skeleton, encodedSize);
  if (security) {
    try {
      const pepper = planned.find(({ name }) => name === "pepper.bin");
      if (!pepper) invalidSecurityState();
      files["pepper.bin"] = readBackupFile(pepper.path, 32, pepper.entry).toString("base64");
      const snapshot = exportSecuritySnapshot({ stateDir, pepper: decode(files["pepper.bin"] ?? "") });
      requireOfflineLock(stateDir);
      assertBackupPayloadSize(skeleton, encodedSize + backupBase64Size(snapshot.byteLength));
      files[SNAPSHOT_FILE] = Buffer.from(snapshot).toString("base64");
    } catch (error) {
      if (error instanceof BackupError && error.code === "ARCHIVE_TOO_LARGE") throw error;
      invalidSecurityState();
    }
  }
  for (const { name, path, entry, limit } of planned) {
    if (!Object.hasOwn(files, name)) files[name] = readBackupFile(path, limit, entry).toString("base64");
  }
  return files;
}

/** Verify inert raw evidence on an owned private copy, never by opening or recovering its source. */
export function verifyPreservedSecurityState(files: Record<string, string>): void {
  const allowed = new Set([...SECURITY_FILES.filter((name) => name !== SNAPSHOT_FILE), "server.lock", "authority/security.sqlite"]);
  if (!Object.hasOwn(files, "authority/security.sqlite") ||
    Object.keys(files).some((name) => !allowed.has(name))) invalidSecurityState();
  if (decode(files["authority/security.sqlite"]).length > SECURITY_STORE_LIMITS.maxPages * SECURITY_STORE_LIMITS.pageBytes) invalidSecurityState();
  const stage = privateArchiveStage("bfe-evidence-check-");
  const stateDir = stage.staging;
  let lock: ReturnType<typeof acquireOfflineStateLock> | undefined;
  try {
    ensurePrivateDirectory(stateDir);
    ensurePrivateDirectory(join(stateDir, "authority"));
    for (const [name, data] of Object.entries(files)) {
      if (name === "server.lock") continue; // An evidence lock is inert, not ownership of this derived copy.
      writeFileSync(join(stateDir, name), decode(data), { flag: "wx", mode: 0o600, flush: true });
    }
    lock = acquireOfflineStateLock(stateDir);
    const snapshot = readAllowlisted(stateDir);
    validateFiles(snapshot, SECURITY_ARCHIVE_FORMAT);
  } catch { invalidSecurityState(); }
  finally {
    lock?.release();
    stage.cleanup();
  }
}

function validateFiles(files: Record<string, string>, stateArchiveFormat?: unknown): void {
  const security = stateArchiveFormat === SECURITY_ARCHIVE_FORMAT;
  if (stateArchiveFormat !== undefined && !security) invalidSecurityState();
  const allowed = security ? SECURITY_FILES : ALLOWED_FILES;
  for (const [name, data] of Object.entries(files)) {
    if (!allowed.includes(name)) throw new BackupError("UNSAFE_ENTRY", "archive entry is not allowlisted");
    if (typeof data !== "string") throw new BackupError("DECRYPT_FAILED", "invalid archive file encoding");
    decode(data);
  }
  if (security) {
    validateSecurityFiles(files);
    verifySecuritySnapshot(files);
  }
  const invalidAudit = () => new BackupError(
    "INVALID_AUDIT",
    "Missing or invalid retained audit history. If this is an older archive, re-export from the original stopped state if available.",
  );
  if (!Object.hasOwn(files, AUDIT_FILE_NAME)) throw invalidAudit();
  const pepper = Buffer.from(files["pepper.bin"] ?? "", "base64");
  try {
    if (pepper.length === 32 && verifyAuditSnapshot(pepper, (name) => {
      const data = files[name];
      return data === undefined ? undefined : Buffer.from(data, "base64").toString("utf8");
    }).ok) return;
  } catch {
    // Report archive validation without returning audit content.
  }
  throw invalidAudit();
}

export function includeBackupSourcePath(path: string): boolean {
  const segments = path.toLowerCase().split("/");
  if (segments.some((segment) => !segment || segment === "." || segment === ".." ||
      /[<>:"\\|?*\x00-\x1f]|[ .]$|~\d/i.test(segment) ||
      /^(?:con|prn|aux|nul|com[0-9¹²³]|lpt[0-9¹²³])(?:\s*\.|$)/.test(segment))) {
    throw new BackupError("UNSAFE_ENTRY", "unsafe repository path");
  }
  return !segments.some((segment) =>
    /^(?:\.git|\.bfe|\.gradle|\.ssh|\.gnupg|node_modules|backups|local\.properties|\.npmrc|\.pypirc|\.netrc|id_rsa.*|id_ed25519.*)$/.test(segment) ||
    (segment.startsWith(".env") && segment !== ".env.example") ||
    /(?:keystore|password|credentials|signing[-_.]?secrets)/.test(segment) ||
    /\.(?:jks|jceks|ks|bks|pfx|p12|p7b|pem|key|kdbx|apk|aab)$/.test(segment));
}

function validateSource(source: SourceSnapshot): void {
  const invalid = () => new BackupError("UNSAFE_ENTRY", "invalid repository manifest");
  if (!source || typeof source.head !== "string" || !/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/.test(source.head) ||
      !Array.isArray(source.files) || source.files.length === 0 || !Array.isArray(source.deleted)) throw invalid();
  const paths = new Set<string>();
  const directories = new Map<string, string>();
  for (const file of source.files) {
    if (!file || typeof file.path !== "string" || !includeBackupSourcePath(file.path) ||
        typeof file.tracked !== "boolean" || typeof file.data !== "string") throw invalid();
    const bytes = decode(file.data);
    // Detect Java key stores even if the file was renamed.
    const magic = bytes.length >= 4 ? bytes.readUInt32BE() : 0;
    if (magic === 0xfeedfeed || magic === 0xcececece ||
        file.sha256 !== createHash("sha256").update(bytes).digest("hex")) throw invalid();
    const path = file.path.toUpperCase();
    if (paths.has(path)) throw invalid();
    paths.add(path);
    const segments = file.path.split("/");
    for (let depth = 1; depth < segments.length; depth++) {
      const directory = segments.slice(0, depth).join("/");
      const key = directory.toUpperCase();
      if (directories.has(key) && directories.get(key) !== directory) throw invalid();
      directories.set(key, directory);
    }
  }
  for (const path of paths) {
    if (directories.has(path)) throw invalid();
  }
  for (const deleted of source.deleted) {
    if (typeof deleted !== "string" || !includeBackupSourcePath(deleted) ||
        paths.has(deleted.toUpperCase())) throw invalid();
    paths.add(deleted.toUpperCase());
  }
}

function identify(files: Record<string, string>): { serverId: string; fp: string } {
  try {
    const bytes = (name: string) => Buffer.from(files[name], "base64");
    const { serverId, fp } = JSON.parse(bytes("identity.json").toString("utf8"));
    const certificate = new X509Certificate(bytes("identity.crt"));
    const privateKey = createPrivateKey(bytes("identity.key"));
    const spki = certificate.publicKey.export({ type: "spki", format: "der" });
    const fingerprint = `sha256-${createHash("sha256").update(spki).digest("hex")}`;
    if (typeof serverId === "string" && /^[a-zA-Z0-9-]{1,128}$/.test(serverId) &&
        fp === fingerprint && createPublicKey(privateKey).export({ type: "spki", format: "der" }).equals(spki)) {
      return { serverId, fp };
    }
  } catch {
    // Do not surface certificate or key parser diagnostics.
  }
  throw new BackupError("INVALID_STATE", "backup TLS key, certificate or server identity does not match");
}

function validateGateState(files: Record<string, string>) {
  const security = Object.hasOwn(files, SNAPSHOT_FILE);
  for (const name of security ? ["config.json", "admin.json"] : ["config.json", "tokens.json", "pairing.json", "admin.json"]) {
    if (!Object.hasOwn(files, name)) throw new BackupError("INVALID_STATE", "missing required state file");
  }
  if (security) validateSecurityFiles(files);
  else prepareState(files);
  return identify(files);
}

async function deriveKey(passphrase: string, salt: Buffer): Promise<Buffer> {
  return hashRaw(passphrase, { salt, ...kdfParams() });
}

export async function readEncryptedArchive(options: {
  inPath: string;
  passphrase: string;
}): Promise<Record<string, unknown>> {
  const { inPath, passphrase } = options;
  if (!passphrase) throw new BackupError("INVALID_PASSPHRASE", "passphrase must not be empty");
  let raw: string;
  try {
    const entry = lstatSync(inPath);
    if (!entry.isFile() || entry.nlink !== 1 || entry.size > MAX_ARCHIVE_BYTES) throw new Error("unsafe archive");
    const fd = openSync(inPath, "r");
    try {
      const stat = fstatSync(fd);
      if (!stat.isFile() || stat.nlink !== 1 || stat.size > MAX_ARCHIVE_BYTES ||
          stat.dev !== entry.dev || stat.ino !== entry.ino) throw new Error("unsafe archive");
      // One extra byte detects growth without allowing an unbounded read.
      const bytes = Buffer.alloc(stat.size + 1);
      let length = 0;
      while (length < bytes.length) {
        const count = readSync(fd, bytes, length, bytes.length - length, null);
        if (count === 0) break;
        length += count;
      }
      if (length > stat.size || fstatSync(fd).nlink !== 1) throw new Error("archive changed");
      raw = bytes.subarray(0, length).toString("utf8");
    } finally {
      closeSync(fd);
    }
  } catch {
    throw new BackupError("DECRYPT_FAILED", "cannot read archive file");
  }

  let archive: Archive;
  try {
    archive = JSON.parse(raw);
  } catch {
    throw new BackupError("DECRYPT_FAILED", "archive is not valid JSON");
  }
  if (
    (archive?.v !== 1 && archive?.v !== VERSION) ||
    !archive.kdf ||
    typeof archive.kdf.salt !== "string" ||
    archive.kdf.memoryCost !== MEMORY_COST ||
    archive.kdf.timeCost !== TIME_COST ||
    archive.kdf.parallelism !== PARALLELISM ||
    archive.kdf.outputLen !== KEY_LEN ||
    !archive.cipher ||
    typeof archive.cipher.nonce !== "string" ||
    typeof archive.cipher.tag !== "string" ||
    typeof archive.data !== "string"
  ) {
    throw new BackupError("DECRYPT_FAILED", "unsupported archive format");
  }

  const salt = decode(archive.kdf.salt, SALT_LEN);
  const nonce = decode(archive.cipher.nonce, NONCE_LEN);
  const kek = await deriveKey(passphrase, salt);

  let plaintext: Buffer;
  let dek: Buffer | undefined;
  try {
    if (archive.v === 1) {
      plaintext = open(archive.data, archive.cipher.tag, kek, nonce, buildAad(archive.kdf, salt, nonce));
    } else {
      const wrapped = archive.wrappedKey;
      if (!wrapped || typeof wrapped.nonce !== "string" || typeof wrapped.tag !== "string" ||
          typeof wrapped.data !== "string" || wrapped.data.length !== 44 ||
          archive.kdf.name !== KDF_NAME || archive.cipher.name !== CIPHER) {
        throw new BackupError("DECRYPT_FAILED", "invalid wrapped-key header");
      }
      const wrapNonce = decode(wrapped.nonce, NONCE_LEN);
      dek = open(wrapped.data, wrapped.tag, kek, wrapNonce, v2Aad("key", salt, nonce, wrapNonce));
      plaintext = open(archive.data, archive.cipher.tag, dek, nonce, v2Aad("payload", salt, nonce, wrapNonce));
    }
  } catch {
    throw new BackupError("DECRYPT_FAILED", "wrong passphrase or corrupt archive");
  } finally {
    kek.fill(0);
    dek?.fill(0);
  }

  let payload: unknown;
  try {
    payload = JSON.parse(plaintext.toString("utf8"));
  } catch {
    throw new BackupError("DECRYPT_FAILED", "payload is not valid JSON");
  } finally {
    plaintext.fill(0);
  }
  if (!payload || typeof payload !== "object" || Array.isArray(payload) ||
      !("v" in payload) || payload.v !== archive.v) {
    throw new BackupError("DECRYPT_FAILED", "invalid archive payload");
  }
  return payload as Record<string, unknown>;
}

async function decryptArchive(
  archivePath: string,
  passphrase: string,
): Promise<{ files: Record<string, string>; source?: SourceSnapshot }> {
  const payload = await readEncryptedArchive({ inPath: archivePath, passphrase });
  if (typeof payload.files !== "object" ||
      Array.isArray(payload.files) || payload.files === null) {
    throw new BackupError("DECRYPT_FAILED", "payload missing files map");
  }
  const files = payload.files as Record<string, string>;
  if (payload.v === 1 && payload.stateArchiveFormat !== undefined) invalidSecurityState();
  validateFiles(files, payload.stateArchiveFormat);
  const source = payload.v === VERSION ? payload.source as SourceSnapshot | undefined : undefined;
  if (source !== undefined) {
    validateSource(source);
    validateGateState(files);
  }
  return { files, source };
}

export async function exportBackup(options: {
  stateDir: string;
  passphrase: string;
  outPath: string;
  source?: SourceSnapshot;
}): Promise<{ files: string[] }> {
  const { stateDir, passphrase, outPath, source } = options;
  assertBackupPayloadSize({ source });
  const files = readAllowlisted(stateDir, source);
  const stateArchiveFormat = Object.hasOwn(files, SNAPSHOT_FILE) ? SECURITY_ARCHIVE_FORMAT : undefined;
  validateFiles(files, stateArchiveFormat);
  if (source) {
    validateSource(source);
    validateGateState(files);
  }
  await writeEncryptedArchive({
    passphrase, outPath,
    payload: {
      createdAt: new Date().toISOString(), files, source, stateArchiveFormat,
      secrets: STATE_SECRETS.filter((name) => Object.hasOwn(files, name)),
    },
  });
  return { files: Object.keys(files).sort() };
}

export async function writeEncryptedArchive(options: {
  payload: Record<string, unknown>;
  passphrase: string;
  outPath: string;
}): Promise<void> {
  const { payload: object, passphrase, outPath } = options;
  if (!passphrase) throw new BackupError("INVALID_PASSPHRASE", "passphrase must not be empty");
  if (!object || typeof object !== "object" || Array.isArray(object)) {
    throw new BackupError("DECRYPT_FAILED", "invalid archive payload");
  }
  if (Object.values(Object.getOwnPropertyDescriptors(object)).some((property) => !Object.hasOwn(property, "value"))) {
    throw new BackupError("DECRYPT_FAILED", "archive payload must be inert JSON");
  }
  const content = { ...object, v: VERSION };
  assertBackupPayloadSize(content);
  const serializedPayload = JSON.stringify(content);
  // Reserve 4 KiB for the fixed envelope header and base64 rounding.
  if (Buffer.byteLength(serializedPayload) > Math.floor((MAX_ARCHIVE_BYTES - 4096) * 3 / 4)) {
    throw new BackupError("ARCHIVE_TOO_LARGE", "archive exceeds the size limit");
  }
  const payload = Buffer.from(serializedPayload);
  const salt = randomBytes(SALT_LEN);
  const nonce = randomBytes(NONCE_LEN);
  const wrapNonce = randomBytes(NONCE_LEN);
  const kek = await deriveKey(passphrase, salt);
  const dek = randomBytes(KEY_LEN);
  let archive: Archive;
  try {
    const data = seal(payload, dek, nonce, v2Aad("payload", salt, nonce, wrapNonce));
    archive = {
      v: VERSION,
      kdf: { name: KDF_NAME, ...kdfParams(), salt: salt.toString("base64") },
      cipher: { name: CIPHER, nonce: data.nonce, tag: data.tag },
      data: data.data,
      wrappedKey: seal(dek, kek, wrapNonce, v2Aad("key", salt, nonce, wrapNonce)),
    };
  } finally {
    kek.fill(0);
    dek.fill(0);
    payload.fill(0);
  }
  const serializedArchive = JSON.stringify(archive);
  if (Buffer.byteLength(serializedArchive) > MAX_ARCHIVE_BYTES) {
    throw new BackupError("ARCHIVE_TOO_LARGE", "archive exceeds the size limit");
  }
  mkdirSync(dirname(outPath), { recursive: true });
  writeFileSync(outPath, serializedArchive, { flag: "wx", mode: 0o600, flush: true });
}

export async function verifyBackup(options: {
  outPath: string;
  passphrase: string;
  requireSource?: boolean;
}): Promise<{ ok: true; files: string[]; sourceFiles?: number }> {
  const { files, source } = await decryptArchive(options.outPath, options.passphrase);
  if (options.requireSource && !source) throw new BackupError("MISSING_SOURCE", "archive has no source snapshot");
  return { ok: true, files: Object.keys(files).sort(), ...(source && { sourceFiles: source.files.length }) };
}

function prepareState(files: Record<string, string>) {
  const output = new Map(Object.entries(files).map(([name, data]) => [name, Buffer.from(data, "base64")]));
  // Keep the pairing inventory empty before the restored instance first starts.
  output.set("pairing.json", Buffer.from('{"secret":null,"pending":null,"receipts":{},"outstanding":null,"receiptHmac":null}'));
  output.delete("service.json"); // Startup publishes fresh process discovery metadata.

  // Snapshot tokens are revoked: roll both epochs forward (§3.5 / §5.4).
  let tokens: Record<string, unknown>;
  try {
    const parsed: unknown = JSON.parse(output.get("tokens.json")?.toString("utf8") ?? "{}");
    if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new Error("invalid token inventory format");
    }
    tokens = parsed as Record<string, unknown>;
  } catch {
    throw new BackupError("INVALID_STATE", "invalid token inventory");
  }
  const epochs = { securityEpoch: 0, rightsEpoch: 0 };
  const config = JSON.parse(output.get("config.json")?.toString("utf8") ?? "{}");
  const rootRightsEpoch: unknown = config?.rootRightsEpoch;
  if (rootRightsEpoch !== undefined && (typeof rootRightsEpoch !== "number" ||
      !Number.isSafeInteger(rootRightsEpoch) || rootRightsEpoch < 1 || rootRightsEpoch >= Number.MAX_SAFE_INTEGER)) {
    throw new BackupError("INVALID_STATE", "invalid epoch in root registry");
  }
  for (const key of ["securityEpoch", "rightsEpoch"] as const) {
    const epoch = tokens[key] === undefined ? 1 : tokens[key];
    if (typeof epoch !== "number" || !Number.isSafeInteger(epoch) || epoch < 1 ||
        epoch >= Number.MAX_SAFE_INTEGER) {
      throw new BackupError("INVALID_STATE", "invalid epoch in token inventory");
    }
    epochs[key] = (key === "rightsEpoch" && typeof rootRightsEpoch === "number" ? Math.max(epoch, rootRightsEpoch) : epoch) + 1;
  }
  output.set("tokens.json", Buffer.from(JSON.stringify({ ...epochs, devices: [] })));
  return { output, epochs };
}

function installScratch(target: string, write: (dir: string) => void): void {
  if (lstatSync(target, { throwIfNoEntry: false })) {
    throw new BackupError("RESTORE_TARGET_EXISTS", "restore requires a new scratch directory");
  }
  const parent = dirname(target);
  if (!lstatSync(parent, { throwIfNoEntry: false })) {
    throw new BackupError("RESTORE_PARENT_NOT_PRIVATE", "restore parent must already exist and have a private Windows ACL");
  }
  ensurePrivateDirectory(parent);
  const stage = createPrivateBackupStage(parent, ".bfe-restore-");
  const { staging } = stage;
  try {
    ensurePrivateDirectory(staging);
    write(staging);
    if (lstatSync(target, { throwIfNoEntry: false })) {
      throw new BackupError("RESTORE_TARGET_EXISTS", "restore requires a new scratch directory");
    }
    stage.verify();
    renameSync(staging, target);
  } finally {
    stage.cleanup();
  }
}

function installState(output: Map<string, Buffer>, dir: string): void {
  for (const [name, bytes] of output) {
    writeFileSync(join(dir, name), bytes, { flag: "wx", mode: 0o600, flush: true });
  }
}

export async function restoreBackup(options: {
  stateDir: string;
  passphrase: string;
  inPath: string;
}): Promise<{ securityEpoch: number; rightsEpoch: number }> {
  const { files } = await decryptArchive(options.inPath, options.passphrase);
  if (Object.hasOwn(files, SNAPSHOT_FILE)) {
    let epochs = { securityEpoch: 0, rightsEpoch: 0 };
    installScratch(resolve(options.stateDir), (dir) => { epochs = installSecurityState(files, dir); });
    return epochs;
  }
  const { output, epochs } = prepareState(files);
  installScratch(resolve(options.stateDir), (dir) => installState(output, dir));
  return epochs;
}

export async function restoreGateBackup(options: {
  scratchDir: string;
  passphrase: string;
  inPath: string;
}): Promise<{ securityEpoch: number; rightsEpoch: number; serverId: string; fp: string; sourceFiles: number }> {
  const { files, source } = await decryptArchive(options.inPath, options.passphrase);
  const identity = validateGateState(files);
  const security = Object.hasOwn(files, SNAPSHOT_FILE);
  const prepared = security ? undefined : prepareState(files);
  let epochs = prepared?.epochs ?? { securityEpoch: 0, rightsEpoch: 0 };
  installScratch(resolve(options.scratchDir), (dir) => {
    const state = join(dir, "state");
    ensurePrivateDirectory(state);
    if (security) epochs = installSecurityState(files, state);
    else installState(prepared!.output, state);
    if (!source) return;
    for (const file of source.files) {
      const path = join(dir, "repo", file.path);
      mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
      writeFileSync(path, decode(file.data), { flag: "wx", mode: 0o600, flush: true });
    }
    const manifest = {
      head: source.head,
      deleted: source.deleted,
      files: source.files.map(({ path, tracked, sha256 }) => ({ path, tracked, sha256 })),
    };
    writeFileSync(join(dir, "source-manifest.json"), JSON.stringify(manifest, null, 2), { flag: "wx", mode: 0o600, flush: true });
  });
  return { ...epochs, ...identity, sourceFiles: source?.files.length ?? 0 };
}
