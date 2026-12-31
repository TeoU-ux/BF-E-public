import { createHmac, randomUUID, timingSafeEqual } from "node:crypto";
import { closeSync, existsSync, lstatSync, mkdirSync, openSync, readSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { AUDIT_FILE_NAME, deriveAuditKey, recordMac, type AuditRecord } from "./audit-log.js";
import type { DeviceRecord, DevicePublic, RootRights, TokenClass } from "./device-tokens.js";
import type { RootConfig } from "./pathguard.js";
import { assertPrivateFiles, ensurePrivateDirectory } from "./windows-state-acl.js";

export const SECURITY_STORE_FILE = "security.sqlite";
export const SECURITY_STORE_LIMITS = Object.freeze({
  maxOperations: 4096, maxPages: 16384, pageBytes: 4096,
  maxAuditBytes: 8 * 1024 * 1024, maxCommandBytes: 64 * 1024,
  maxDevices: 1024, maxRoots: 128, retryMs: 60_000,
  maxSnapshotBytes: 16 * 1024 * 1024, maxHistorySegments: 16,
  // SQLite's journal_size_limit is a retained-journal limit, NOT peak disk usage.
  retainedJournalBytes: 0,
});
const APPLICATION_ID = 0x42464531;
const VERSION = 1;
const RESTORED_VERSION = 2;
type ErrorCode = "VALIDATION" | "NOT_FRESH" | "IDENTITY" | "INTEGRITY" | "NOT_READY" |
  "UNCERTAIN" | "CONFLICT" | "PRECONDITION" | "CAPACITY" | "OPERATION_INVALID" | "OPERATION_EXPIRED";
export class SecurityStoreError extends Error {
  constructor(public readonly code: ErrorCode) {
    super(`BF&E security store: ${code}.`);
    this.name = "SecurityStoreError";
  }
}
function fail(code: ErrorCode): never { throw new SecurityStoreError(code); }
export interface SecurityMetadata {
  lineage: string;
  revision: number;
  securityEpoch: number;
  rightsEpoch: number;
}
export interface OutstandingPairing {
  secretHmac: string;
  expiresAt: number;
  tokenClass: TokenClass;
  rights: RootRights;
  attempts: number;
  nextAttemptAt: number;
}
export interface PendingPairing {
  pendingId: string;
  deviceId: string;
  receiptHmac: string;
  expiresAt: number;
  deliveryExpiresAt: number | null;
}
export interface SecuritySnapshot {
  metadata: SecurityMetadata;
  devices: DeviceRecord[];
  roots: RootConfig[];
  outstanding: OutstandingPairing | null;
  pending: PendingPairing | null;
}
/** Only surrogates enter these commands. Raw credentials remain in caller memory. */
export type SecurityCommand =
  | { type: "pairing.replace"; outstanding: OutstandingPairing }
  | { type: "pairing.consume"; secretHmac: string; pending: PendingPairing; device: DeviceRecord }
  | { type: "pairing.approve"; pendingId: string; tokenHmac: string; deliveryExpiresAt: number }
  | { type: "pairing.deny" | "pairing.expire" | "pairing.cleanup"; pendingId: string }
  | { type: "pairing.expireOutstanding" }
  | { type: "pairing.cancelOutstanding"; secretHmac: string }
  | { type: "pairing.ack"; pendingId: string; receiptHmac: string }
  | { type: "pairing.attempt"; secretHmac: string; attempts: number; nextAttemptAt: number }
  | { type: "device.revoke"; deviceId: string }
  | { type: "device.delete"; deviceId: string }
  | { type: "rights.advance" }
  | { type: "device.rights"; deviceId: string; rights: RootRights }
  | { type: "device.activity"; deviceId: string; lastUsedAt: string; lastUsedIp?: string }
  | { type: "root.register"; root: RootConfig };
export interface SecurityOperation {
  id: string;
  lineage: string;
  expiresAt: number;
  expectedRevision: number;
  mac: string;
}
export interface SecurityDecision {
  operationId: string;
  outcome: "committed" | "aborted";
  revision: number;
}
interface Options {
  stateDir: string;
  pepper: Uint8Array;
  now?: () => number;
  /** May only lower the frozen admission cap. */
  maxOperations?: number;
  /** Internal deterministic crash-boundary seam; never accepts SQL or state patches. */
  testFault?: (point: "intent.committed" | "decision.beforeCommit" | "decision.committed") => void;
}
interface OperationRow {
  id: string; expires: number; expected: number; command: string; intent: number;
  terminal: number | null; outcome: "committed" | "aborted" | null; revision: number | null;
  ticket: string;
}
interface RestoreAnchor {
  historyMac: string;
  source: SecurityMetadata;
  initialState: SecuritySnapshot;
  mac: string;
}
interface HistorySegment {
  state: SecuritySnapshot;
  operations: OperationRow[];
  records: AuditRecord[];
  anchor: RestoreAnchor | null;
}
interface RestoreHistory {
  segments: HistorySegment[];
  anchor: RestoreAnchor;
}
interface OfflineSnapshot {
  format: "bfe-security-snapshot-v1";
  segments: HistorySegment[];
  mac: string;
}
const object = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);
const exact = (v: unknown, fields: string[], optional: string[] = []): v is Record<string, unknown> =>
  object(v) && fields.every((k) => Object.hasOwn(v, k)) &&
  Object.keys(v).every((k) => fields.includes(k) || optional.includes(k));
const text = (v: unknown, max = 256): v is string =>
  typeof v === "string" && v.trim().length > 0 && v.length <= max && !/[\u0000-\u001f\u007f]/.test(v);
const integer = (v: unknown, min = 0): v is number => typeof v === "number" && Number.isSafeInteger(v) && v >= min;
const timestamp = (v: unknown): v is string =>
  typeof v === "string" && Number.isFinite(Date.parse(v)) && new Date(v).toISOString() === v;
const hash = (v: unknown): v is string => typeof v === "string" && /^[a-f0-9]{64}$/.test(v);
function validRights(v: unknown, tokenClass?: TokenClass): v is RootRights {
  return object(v) && Object.keys(v).length <= SECURITY_STORE_LIMITS.maxRoots &&
    Object.entries(v).every(([id, grant]) => text(id) && !(id in Object.prototype) &&
      exact(grant, ["read", "edit"]) && typeof grant.read === "boolean" &&
      typeof grant.edit === "boolean" && (tokenClass !== "browser" || !grant.edit));
}
function validRoot(v: unknown): v is RootConfig {
  return exact(v, ["id", "canonicalPath", "label", "identity", "writable"]) &&
    text(v.id) && text(v.canonicalPath, 32768) && text(v.label) && text(v.identity, 1024) &&
    typeof v.writable === "boolean";
}
function validOutstanding(v: unknown): v is OutstandingPairing {
  return exact(v, ["secretHmac", "expiresAt", "tokenClass", "rights", "attempts", "nextAttemptAt"]) &&
    hash(v.secretHmac) && integer(v.expiresAt, 1) && (v.tokenClass === "apk" || v.tokenClass === "browser") &&
    validRights(v.rights, v.tokenClass) && integer(v.attempts) && v.attempts <= 5 && integer(v.nextAttemptAt);
}
function validPending(v: unknown): v is PendingPairing {
  return exact(v, ["pendingId", "deviceId", "receiptHmac", "expiresAt", "deliveryExpiresAt"]) &&
    text(v.pendingId) && text(v.deviceId) && hash(v.receiptHmac) && integer(v.expiresAt, 1) &&
    (v.deliveryExpiresAt === null || integer(v.deliveryExpiresAt, 1));
}
function validDevice(v: unknown): v is DeviceRecord {
  if (!exact(v, ["deviceId", "name", "tokenClass", "createdAt", "expiresAt", "approvedAt",
    "tokenHmac", "issuedSecurityEpoch", "issuedRightsEpoch", "rights", "revokedAt", "lastUsedAt"], ["lastUsedIp"]) ||
    !text(v.deviceId) || !text(v.name) || (v.tokenClass !== "apk" && v.tokenClass !== "browser") ||
    !timestamp(v.createdAt) || !timestamp(v.expiresAt) || !validRights(v.rights, v.tokenClass) ||
    (v.revokedAt !== null && !timestamp(v.revokedAt)) ||
    (v.lastUsedAt !== null && !timestamp(v.lastUsedAt)) ||
    (v.lastUsedIp !== undefined && !text(v.lastUsedIp))) return false;
  if (v.approvedAt === null) return v.tokenHmac === null && v.issuedSecurityEpoch === null &&
    v.issuedRightsEpoch === null && v.lastUsedAt === null && v.lastUsedIp === undefined && v.revokedAt === null;
  return timestamp(v.approvedAt) && integer(v.issuedSecurityEpoch, 1) && integer(v.issuedRightsEpoch, 1) &&
    (v.revokedAt === null ? hash(v.tokenHmac) : v.tokenHmac === null) &&
    Date.parse(v.expiresAt) <= Date.parse(v.approvedAt) + (v.tokenClass === "apk" ? 365 * 86400_000 : 12 * 3600_000);
}
function validateCommand(value: unknown): asserts value is SecurityCommand {
  if (!object(value)) fail("VALIDATION");
  let valid = false;
  switch (value.type) {
    case "root.register": valid = exact(value, ["type", "root"]) && validRoot(value.root); break;
    case "pairing.replace": valid = exact(value, ["type", "outstanding"]) && validOutstanding(value.outstanding); break;
    case "pairing.consume": valid = exact(value, ["type", "secretHmac", "pending", "device"]) &&
      hash(value.secretHmac) && validPending(value.pending) && validDevice(value.device); break;
    case "pairing.approve": valid = exact(value, ["type", "pendingId", "tokenHmac", "deliveryExpiresAt"]) &&
      text(value.pendingId) && hash(value.tokenHmac) && integer(value.deliveryExpiresAt, 1); break;
    case "pairing.deny": case "pairing.expire": case "pairing.cleanup":
      valid = exact(value, ["type", "pendingId"]) && text(value.pendingId); break;
    case "pairing.expireOutstanding": valid = exact(value, ["type"]); break;
    case "pairing.cancelOutstanding": valid = exact(value, ["type", "secretHmac"]) && hash(value.secretHmac); break;
    case "rights.advance": valid = exact(value, ["type"]); break;
    case "pairing.ack": valid = exact(value, ["type", "pendingId", "receiptHmac"]) &&
      text(value.pendingId) && hash(value.receiptHmac); break;
    case "pairing.attempt": valid = exact(value, ["type", "secretHmac", "attempts", "nextAttemptAt"]) &&
      hash(value.secretHmac) && integer(value.attempts, 1) && value.attempts <= 5 && integer(value.nextAttemptAt); break;
    case "device.revoke": case "device.delete": valid = exact(value, ["type", "deviceId"]) && text(value.deviceId); break;
    case "device.rights": valid = exact(value, ["type", "deviceId", "rights"]) &&
      text(value.deviceId) && validRights(value.rights); break;
    case "device.activity": valid = exact(value, ["type", "deviceId", "lastUsedAt"], ["lastUsedIp"]) &&
      text(value.deviceId) && timestamp(value.lastUsedAt) && (value.lastUsedIp === undefined || text(value.lastUsedIp)); break;
  }
  if (!valid || Buffer.byteLength(JSON.stringify(value)) > SECURITY_STORE_LIMITS.maxCommandBytes) fail("VALIDATION");
}
function publicDevice(device: DeviceRecord): DevicePublic {
  const { tokenHmac: _ignored, ...rest } = device;
  return rest;
}
function equalHash(a: string, b: string): boolean {
  return hash(a) && hash(b) && timingSafeEqual(Buffer.from(a, "hex"), Buffer.from(b, "hex"));
}
// Stable field ordering authenticates typed objects independently of callers' key order.
function canonical(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  if (object(value)) return `{${Object.keys(value).filter((key) => value[key] !== undefined).sort().map((key) => `${JSON.stringify(key)}:${canonical(value[key])}`).join(",")}}`;
  return JSON.stringify(value);
}
const SCHEMA = `
CREATE TABLE metadata(singleton INTEGER PRIMARY KEY CHECK(singleton=1),lineage TEXT NOT NULL,
 revision INTEGER NOT NULL CHECK(revision>=0),security_epoch INTEGER NOT NULL CHECK(security_epoch>0),
 rights_epoch INTEGER NOT NULL CHECK(rights_epoch>0)) STRICT;
CREATE TABLE devices(id TEXT PRIMARY KEY,record TEXT NOT NULL) STRICT;
CREATE TABLE roots(id TEXT PRIMARY KEY,record TEXT NOT NULL) STRICT;
CREATE TABLE pairing(singleton INTEGER PRIMARY KEY CHECK(singleton=1),outstanding TEXT,pending TEXT) STRICT;
CREATE TABLE audit(seq INTEGER PRIMARY KEY,record TEXT NOT NULL) STRICT;
CREATE TABLE operations(id TEXT PRIMARY KEY,expires INTEGER NOT NULL,expected INTEGER NOT NULL,
 command TEXT NOT NULL,intent INTEGER NOT NULL UNIQUE REFERENCES audit(seq),
 terminal INTEGER UNIQUE REFERENCES audit(seq),outcome TEXT CHECK(outcome IN ('committed','aborted')),
 revision INTEGER,ticket TEXT NOT NULL,
 CHECK((terminal IS NULL AND outcome IS NULL AND revision IS NULL) OR
 (terminal IS NOT NULL AND outcome IS NOT NULL AND revision IS NOT NULL))) STRICT;`;
const RESTORE_SCHEMA = "CREATE TABLE restore_history(singleton INTEGER PRIMARY KEY CHECK(singleton=1),record TEXT NOT NULL) STRICT;";

/**
 * Standalone single-process authority. The caller must hold the existing state
 * lock for this store's entire lifetime. No legacy migration or external effects.
 */
export class SecurityStore {
  readonly #stateDir: string;
  get stateDir(): string { return this.#stateDir; }
  #db: DatabaseSync;
  #key: Buffer;
  #auditKey: Buffer;
  #now: () => number;
  #fault?: Options["testFault"];
  #ready = false;
  #blocked = false;
  #closed = false;
  #maxOperations: number;
  #history?: RestoreHistory;

  private constructor(db: DatabaseSync, opts: Options) {
    this.#stateDir = opts.stateDir;
    this.#db = db;
    this.#key = Buffer.from(opts.pepper);
    this.#auditKey = deriveAuditKey(opts.pepper, AUDIT_FILE_NAME);
    this.#now = opts.now ?? Date.now;
    this.#fault = opts.testFault;
    this.#maxOperations = opts.maxOperations ?? SECURITY_STORE_LIMITS.maxOperations;
  }
  static #options(opts: Options): void {
    if (!(opts.pepper instanceof Uint8Array) || opts.pepper.byteLength < 32 ||
      !integer(opts.maxOperations ?? SECURITY_STORE_LIMITS.maxOperations, 1) ||
      (opts.maxOperations ?? SECURITY_STORE_LIMITS.maxOperations) > SECURITY_STORE_LIMITS.maxOperations) fail("VALIDATION");
  }
  static #privateDirectory(path: string): void {
    if (process.platform === "win32") ensurePrivateDirectory(path);
    else {
      const st = lstatSync(path);
      if (!st.isDirectory() || st.isSymbolicLink() || (st.mode & 0o077) !== 0) fail("IDENTITY");
    }
  }
  static #privateFiles(paths: string[]): void {
    if (process.platform === "win32") assertPrivateFiles(paths);
    else for (const path of paths) {
      const st = lstatSync(path);
      if (!st.isFile() || st.isSymbolicLink() || st.nlink !== 1 || (st.mode & 0o077) !== 0) fail("IDENTITY");
    }
  }
  static #legacyInactive(stateDir: string): void {
    for (const name of ["tokens.json", "pairing.json", "config.json"]) {
      const path = join(stateDir, name);
      if (!existsSync(path)) continue;
      const st = lstatSync(path);
      if (!st.isFile() || st.isSymbolicLink() || st.size > 1024 * 1024) fail("NOT_FRESH");
      const fd = openSync(path, "r");
      let raw: string;
      try { const buf = Buffer.alloc(st.size); readSync(fd, buf, 0, buf.length, 0); raw = buf.toString("utf8"); }
      finally { closeSync(fd); }
      const value: unknown = JSON.parse(raw);
      // Only inventory placeholders are recognized. Epochs/history need migration approval.
      if (!object(value) || Object.keys(value).length !== 0) fail("NOT_FRESH");
    }
  }
  static #existingPath(stateDir: string, allowJournal: boolean): string {
    const dir = join(stateDir, "authority");
    if (!existsSync(dir)) fail("IDENTITY");
    SecurityStore.#privateDirectory(dir);
    const entries = readdirSync(dir);
    if (!entries.includes(SECURITY_STORE_FILE) ||
      entries.some((name) => name !== SECURITY_STORE_FILE && !(allowJournal && name === `${SECURITY_STORE_FILE}-journal`))) fail("IDENTITY");
    const path = join(dir, SECURITY_STORE_FILE);
    SecurityStore.#privateFiles(entries.map((name) => join(dir, name)));
    const fd = openSync(path, "r");
    const header = Buffer.alloc(100);
    try { if (readSync(fd, header, 0, 100, 0) !== 100) fail("IDENTITY"); } finally { closeSync(fd); }
    if (header.subarray(0, 16).toString("binary") !== "SQLite format 3\0" ||
      header[18] !== 1 || header[19] !== 1 || header.readUInt16BE(16) !== 4096 ||
      header.readUInt32BE(68) !== APPLICATION_ID || ![VERSION, RESTORED_VERSION].includes(header.readUInt32BE(60)) ||
      lstatSync(path).size > SECURITY_STORE_LIMITS.maxPages * SECURITY_STORE_LIMITS.pageBytes) fail("IDENTITY");
    return path;
  }
  static createFresh(opts: Options): SecurityStore {
    return SecurityStore.#create(opts);
  }
  static #create(opts: Options, history?: RestoreHistory): SecurityStore {
    SecurityStore.#options(opts);
    let db: DatabaseSync | undefined;
    try {
      SecurityStore.#legacyInactive(opts.stateDir);
      const dir = join(opts.stateDir, "authority");
      if (existsSync(dir)) fail("NOT_FRESH");
      // Windows helper creates a protected directory without altering the parent.
      if (process.platform !== "win32") mkdirSync(dir, { mode: 0o700 });
      SecurityStore.#privateDirectory(dir);
      if (readdirSync(dir).length !== 0) fail("NOT_FRESH");
      const path = join(dir, SECURITY_STORE_FILE);
      const fd = openSync(path, "wx", 0o600); closeSync(fd);
      SecurityStore.#privateFiles([path]);
      db = new DatabaseSync(path, { enableForeignKeyConstraints: true });
      db.exec(`PRAGMA page_size=4096; PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL;
        PRAGMA max_page_count=${SECURITY_STORE_LIMITS.maxPages}; PRAGMA journal_size_limit=0;
        PRAGMA application_id=${APPLICATION_ID}; PRAGMA user_version=${history ? RESTORED_VERSION : VERSION};
        PRAGMA trusted_schema=OFF; PRAGMA busy_timeout=0`);
      db.exec("BEGIN IMMEDIATE");
      db.exec(SCHEMA);
      const store = new SecurityStore(db, opts);
      const m = history?.anchor.initialState.metadata;
      db.prepare("INSERT INTO metadata VALUES(1,?,0,?,?)").run(m?.lineage ?? randomUUID(), m?.securityEpoch ?? 1, m?.rightsEpoch ?? 1);
      db.exec("INSERT INTO pairing VALUES(1,NULL,NULL)");
      if (history) {
        db.exec(RESTORE_SCHEMA);
        db.prepare("INSERT INTO restore_history VALUES(1,?)").run(JSON.stringify(history));
        store.#history = history;
        store.#append("restore.anchor", history.anchor.initialState.metadata.lineage, "restored",
          store.#hmac("restore-anchor", history.anchor));
      }
      db.exec("COMMIT");
      store.#verify();
      store.#ready = true;
      return store;
    } catch (error) {
      try { db?.close(); } catch { /* Do not hide the static refusal. */ }
      if (error instanceof SecurityStoreError) throw error;
      fail("IDENTITY");
    }
  }
  static openExisting(opts: Options): SecurityStore {
    SecurityStore.#options(opts);
    let db: DatabaseSync | undefined;
    try {
      const path = SecurityStore.#existingPath(opts.stateDir, true);
      // A genuine hot rollback journal needs SQLite's writable recovery. Identity above precedes it.
      db = new DatabaseSync(path, { enableForeignKeyConstraints: true });
      db.prepare("PRAGMA schema_version").get();
      const store = new SecurityStore(db, opts);
      store.#verify();
      db.exec(`PRAGMA synchronous=FULL; PRAGMA max_page_count=${SECURITY_STORE_LIMITS.maxPages};
        PRAGMA journal_size_limit=0; PRAGMA trusted_schema=OFF; PRAGMA busy_timeout=0`);
      store.#recover();
      store.#verify();
      store.#ready = true;
      return store;
    } catch (error) {
      try { db?.close(); } catch { /* Preserve refusal. */ }
      if (error instanceof SecurityStoreError) throw error;
      fail("INTEGRITY");
    }
  }
  /**
   * Private archive material, never a public audit export. Caller must hold the
   * existing offline state lock; this method never recovers or writes the source.
   */
  static exportOfflineSnapshot(opts: { stateDir: string; pepper: Uint8Array }): Uint8Array {
    SecurityStore.#options(opts);
    let store: SecurityStore | undefined;
    try {
      const path = SecurityStore.#existingPath(opts.stateDir, false);
      store = new SecurityStore(new DatabaseSync(path, { readOnly: true, enableForeignKeyConstraints: true }), opts);
      store.#db.exec("BEGIN");
      store.#verify();
      if (store.#rows().some((op) => op.terminal === null)) fail("NOT_READY");
      const segments = [...(store.#history?.segments ?? []), store.#segment()];
      store.#verifySegments(segments);
      const base = { format: "bfe-security-snapshot-v1" as const, segments };
      const snapshot: OfflineSnapshot = { ...base, mac: store.#hmac("offline-snapshot", base) };
      // Audit MACs authenticate the established record field order as well as values.
      const bytes = Buffer.from(JSON.stringify(snapshot), "utf8");
      if (bytes.length > SECURITY_STORE_LIMITS.maxSnapshotBytes) fail("CAPACITY");
      store.#db.exec("COMMIT");
      return bytes;
    } catch (error) {
      if (error instanceof SecurityStoreError) throw error;
      fail("INTEGRITY");
    } finally { store?.close(); }
    return fail("INTEGRITY");
  }
  /**
   * Validates all private history before creating authority/. The destination
   * state directory is caller-created, private, fresh and offline-lock-held.
   */
  static restoreSanitizedSnapshot(opts: {
    stateDir: string; pepper: Uint8Array; snapshot: Uint8Array;
  }): SecurityStore {
    SecurityStore.#options(opts);
    const verifier = new SecurityStore(new DatabaseSync(":memory:"), opts);
    let history: RestoreHistory;
    try {
      if (!(opts.snapshot instanceof Uint8Array) || opts.snapshot.byteLength > SECURITY_STORE_LIMITS.maxSnapshotBytes) fail("CAPACITY");
      const snapshot = JSON.parse(Buffer.from(opts.snapshot).toString("utf8")) as OfflineSnapshot;
      if (!exact(snapshot, ["format", "segments", "mac"]) || snapshot.format !== "bfe-security-snapshot-v1" ||
        !hash(snapshot.mac)) fail("INTEGRITY");
      const { mac, ...base } = snapshot;
      if (!equalHash(mac, verifier.#hmac("offline-snapshot", base))) fail("INTEGRITY");
      verifier.#verifySegments(snapshot.segments);
      const initialState = verifier.#sanitizedInitial(snapshot.segments, randomUUID());
      const anchorBase = { historyMac: verifier.#hmac("history", snapshot.segments),
        source: snapshot.segments.at(-1)!.state.metadata, initialState };
      const anchor: RestoreAnchor = { ...anchorBase, mac: verifier.#hmac("restore", anchorBase) };
      verifier.#verifyAnchor(anchor, snapshot.segments);
      history = { segments: snapshot.segments, anchor };
      // Reserve a segment/anchor and storage headroom before touching the destination.
      if (history.segments.length >= SECURITY_STORE_LIMITS.maxHistorySegments ||
        Buffer.byteLength(canonical(history)) > SECURITY_STORE_LIMITS.maxSnapshotBytes - 8192) fail("CAPACITY");
    } catch (error) {
      if (error instanceof SecurityStoreError) throw error;
      fail("INTEGRITY");
    } finally { verifier.close(); }
    return SecurityStore.#create(opts, history);
  }
  #hmac(domain: string, value: unknown): string {
    return createHmac("sha256", this.#key).update(`${domain}\n${canonical(value)}`).digest("hex");
  }
  #time(): number {
    const now = this.#now();
    if (!integer(now, 1)) fail("VALIDATION");
    return now;
  }
  #guard(): void {
    if (!this.#ready || this.#blocked || this.#closed) fail("NOT_READY");
  }
  #state(): SecuritySnapshot {
    const m = this.#db.prepare("SELECT lineage,revision,security_epoch,rights_epoch FROM metadata WHERE singleton=1").get()!;
    const p = this.#db.prepare("SELECT outstanding,pending FROM pairing WHERE singleton=1").get()!;
    return {
      metadata: { lineage: m.lineage as string, revision: m.revision as number,
        securityEpoch: m.security_epoch as number, rightsEpoch: m.rights_epoch as number },
      devices: this.#db.prepare("SELECT record FROM devices ORDER BY id").all().map((r) => JSON.parse(r.record as string) as DeviceRecord),
      roots: this.#db.prepare("SELECT record FROM roots ORDER BY id").all().map((r) => JSON.parse(r.record as string) as RootConfig),
      outstanding: p.outstanding === null ? null : JSON.parse(p.outstanding as string) as OutstandingPairing,
      pending: p.pending === null ? null : JSON.parse(p.pending as string) as PendingPairing,
    };
  }
  #rows(): OperationRow[] {
    return this.#db.prepare("SELECT * FROM operations ORDER BY intent").all() as unknown as OperationRow[];
  }
  #records(): AuditRecord[] {
    return this.#db.prepare("SELECT record FROM audit ORDER BY seq").all().map((r) => JSON.parse(r.record as string) as AuditRecord);
  }
  #validState(state: SecuritySnapshot): void {
    if (!exact(state, ["metadata", "devices", "roots", "outstanding", "pending"]) ||
      !exact(state.metadata, ["lineage", "revision", "securityEpoch", "rightsEpoch"]) ||
      !Array.isArray(state.devices) || !Array.isArray(state.roots)) fail("INTEGRITY");
    const { metadata: m, devices, roots, outstanding, pending } = state;
    if (!text(m.lineage) || !integer(m.revision) || !integer(m.securityEpoch, 1) || !integer(m.rightsEpoch, 1) ||
      devices.length > SECURITY_STORE_LIMITS.maxDevices || roots.length > SECURITY_STORE_LIMITS.maxRoots ||
      !devices.every(validDevice) || !roots.every(validRoot) ||
      (outstanding !== null && !validOutstanding(outstanding)) || (pending !== null && !validPending(pending)) ||
      new Set(devices.map((d) => d.deviceId)).size !== devices.length ||
      new Set(roots.map((r) => r.id)).size !== roots.length ||
      new Set(roots.map((r) => r.canonicalPath.toLowerCase())).size !== roots.length) fail("INTEGRITY");
    const ids = new Set(roots.map((r) => r.id));
    const hashes = devices.flatMap((d) => d.tokenHmac === null ? [] : [d.tokenHmac]);
    if (new Set(hashes).size !== hashes.length) fail("INTEGRITY");
    if (outstanding && pending) fail("INTEGRITY");
    for (const d of devices) {
      if (Object.keys(d.rights).some((id) => !ids.has(id)) ||
        (d.issuedSecurityEpoch ?? 1) > m.securityEpoch || (d.issuedRightsEpoch ?? 1) > m.rightsEpoch ||
        (!d.approvedAt && pending?.deviceId !== d.deviceId)) fail("INTEGRITY");
    }
    if (outstanding && Object.keys(outstanding.rights).some((id) => !ids.has(id))) fail("INTEGRITY");
    if (pending) {
      const d = devices.find((d) => d.deviceId === pending.deviceId);
      if (!d || d.revokedAt || !!d.approvedAt !== (pending.deliveryExpiresAt !== null)) fail("INTEGRITY");
    }
  }
  #verify(): void {
    if (this.#db.prepare("PRAGMA integrity_check").get()?.integrity_check !== "ok" ||
      this.#db.prepare("PRAGMA foreign_key_check").all().length) fail("INTEGRITY");
    // Compare exact schema SQL, rejecting triggers/views/indexes or relaxed constraints.
    const actual = this.#db.prepare("SELECT name,sql FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%' ORDER BY name").all();
    const version = this.#db.prepare("PRAGMA user_version").get()?.user_version;
    if (version !== VERSION && version !== RESTORED_VERSION) fail("IDENTITY");
    const reference = new DatabaseSync(":memory:");
    try {
      reference.exec(SCHEMA + (version === RESTORED_VERSION ? RESTORE_SCHEMA : ""));
      const expected = reference.prepare("SELECT name,sql FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%' ORDER BY name").all();
      if (canonical(actual) !== canonical(expected)) fail("INTEGRITY");
    } finally { reference.close(); }
    this.#history = undefined;
    if (version === RESTORED_VERSION) {
      const historyRows = this.#db.prepare("SELECT record FROM restore_history WHERE singleton=1").all();
      if (historyRows.length !== 1 || this.#db.prepare("SELECT count(*) AS n FROM restore_history").get()?.n !== 1 ||
        typeof historyRows[0].record !== "string" ||
        Buffer.byteLength(historyRows[0].record) > SECURITY_STORE_LIMITS.maxSnapshotBytes) fail("INTEGRITY");
      const history = JSON.parse(historyRows[0].record) as RestoreHistory;
      if (!exact(history, ["segments", "anchor"])) fail("INTEGRITY");
      this.#verifySegments(history.segments);
      this.#verifyAnchor(history.anchor, history.segments);
      this.#history = history;
    }
    const state = this.#state();
    this.#validState(state);
    if (this.#db.prepare("SELECT count(*) AS n FROM metadata").get()?.n !== 1 ||
      this.#db.prepare("SELECT count(*) AS n FROM pairing").get()?.n !== 1) fail("INTEGRITY");
    for (const table of ["devices", "roots"] as const) {
      for (const row of this.#db.prepare(`SELECT id,record FROM ${table}`).all()) {
        const value = JSON.parse(row.record as string) as DeviceRecord & RootConfig;
        if (row.id !== (table === "devices" ? value.deviceId : value.id)) fail("INTEGRITY");
      }
    }
    const records = this.#records();
    const auditRows = this.#db.prepare("SELECT seq FROM audit ORDER BY seq").all();
    const operations = this.#rows();
    if (auditRows.some((row, i) => row.seq !== records[i].seq)) fail("INTEGRITY");
    this.#verifyEvidence({ state, operations, records, anchor: this.#history?.anchor ?? null });
    this.#checkHistoryBounds([...(this.#history?.segments ?? []), this.#segment()]);
  }
  #verifyEvidence({ state, operations, records, anchor }: HistorySegment): void {
    this.#validState(state);
    if (!Array.isArray(operations) || !Array.isArray(records) ||
      operations.length > SECURITY_STORE_LIMITS.maxOperations || records.length > 2 * SECURITY_STORE_LIMITS.maxOperations + 1 ||
      records.reduce((n, r) => n + Buffer.byteLength(JSON.stringify(r)), 0) > SECURITY_STORE_LIMITS.maxAuditBytes) fail("INTEGRITY");
    let previous = "GENESIS";
    for (const [i, record] of records.entries()) {
      if (record.seq !== i + 1 || record.prevMac !== previous || !timestamp(record.ts) ||
        !equalHash(record.mac, recordMac(this.#auditKey, record))) fail("INTEGRITY");
      previous = record.mac;
    }
    let revision = 0;
    let latestStateMac: string | undefined = anchor ? this.#hmac("state", anchor.initialState) : undefined;
    const used = new Set<number>();
    if (anchor) {
      const record = records[0];
      if (!record || record.type !== "restore.anchor" || record.intentId !== state.metadata.lineage ||
        anchor.initialState.metadata.lineage !== state.metadata.lineage ||
        record.outcome !== "restored" || record.reason !== this.#hmac("restore-anchor", anchor) ||
        Object.keys(record).sort().join() !== "intentId,mac,outcome,prevMac,reason,seq,ts,type") fail("INTEGRITY");
      used.add(1);
    }
    let unresolved = false;
    for (const op of operations) {
      if (!exact(op, ["id", "expires", "expected", "command", "intent", "terminal", "outcome", "revision", "ticket"]) ||
        typeof op.command !== "string" || typeof op.ticket !== "string" || !integer(op.intent, 1) ||
        (op.terminal !== null && !integer(op.terminal, 1)) ||
        unresolved || !text(op.id) || !integer(op.expires, 1) || !integer(op.expected) ||
        op.expected !== revision || Buffer.byteLength(op.command) > SECURITY_STORE_LIMITS.maxCommandBytes) fail("INTEGRITY");
      const command: unknown = JSON.parse(op.command);
      try { validateCommand(command); } catch { fail("INTEGRITY"); }
      const ticket: SecurityOperation = JSON.parse(op.ticket);
      const { mac, ...base } = ticket;
      if (!exact(ticket, ["id", "lineage", "expiresAt", "expectedRevision", "mac"]) ||
        ticket.id !== op.id || ticket.lineage !== state.metadata.lineage || ticket.expiresAt !== op.expires ||
        ticket.expectedRevision !== op.expected || !equalHash(mac, this.#hmac("operation", base))) fail("INTEGRITY");
      const intent = records[op.intent - 1];
      if (!intent || op.intent !== used.size + 1 || used.has(op.intent) || intent.type !== command.type || intent.intentId !== op.id ||
        intent.outcome !== "intent" || intent.reason !== this.#hmac("intent", { ticket, command }) ||
        Object.keys(intent).sort().join() !== "intentId,mac,outcome,prevMac,reason,seq,ts,type" ||
        Date.parse(intent.ts) > op.expires || op.expires - Date.parse(intent.ts) > SECURITY_STORE_LIMITS.retryMs) fail("INTEGRITY");
      used.add(op.intent);
      if (op.terminal === null) { unresolved = true; continue; }
      const terminal = records[op.terminal - 1];
      if (!terminal || used.has(op.terminal) || op.terminal !== op.intent + 1 ||
        terminal.intentId !== op.id || terminal.type !== "outcome" ||
        terminal.outcome !== op.outcome || !hash(terminal.reason) ||
        Object.keys(terminal).sort().join() !== "intentId,mac,outcome,prevMac,reason,seq,ts,type") fail("INTEGRITY");
      if (op.outcome === "committed") revision++;
      else if (op.outcome !== "aborted") fail("INTEGRITY");
      if (op.revision !== revision) fail("INTEGRITY");
      latestStateMac = terminal.reason;
      used.add(op.terminal);
    }
    if (used.size !== records.length || revision !== state.metadata.revision) fail("INTEGRITY");
    if (latestStateMac ? latestStateMac !== this.#hmac("state", state) :
      state.devices.length !== 0 || state.roots.length !== 0 || state.pending !== null ||
      state.outstanding !== null || state.metadata.securityEpoch !== 1 || state.metadata.rightsEpoch !== 1) fail("INTEGRITY");
  }
  #segment(): HistorySegment {
    return { state: this.#state(), operations: this.#rows(), records: this.#records(), anchor: this.#history?.anchor ?? null };
  }
  #checkHistoryBounds(segments: HistorySegment[]): void {
    if (!Array.isArray(segments) || segments.length < 1 || segments.length > SECURITY_STORE_LIMITS.maxHistorySegments ||
      segments.reduce((n, s) => n + s.operations.length, 0) > SECURITY_STORE_LIMITS.maxOperations ||
      segments.reduce((n, s) => n + s.records.reduce((m, r) => m + Buffer.byteLength(JSON.stringify(r)), 0), 0) > SECURITY_STORE_LIMITS.maxAuditBytes ||
      Buffer.byteLength(canonical(segments)) > SECURITY_STORE_LIMITS.maxSnapshotBytes - 4096) fail("CAPACITY");
  }
  #verifySegments(segments: HistorySegment[]): void {
    if (!Array.isArray(segments) || segments.length < 1 || segments.length > SECURITY_STORE_LIMITS.maxHistorySegments) fail("INTEGRITY");
    const lineages = new Set<string>();
    for (const [index, segment] of segments.entries()) {
      if (!exact(segment, ["state", "operations", "records", "anchor"])) fail("INTEGRITY");
      if (index === 0 ? segment.anchor !== null : !segment.anchor) fail("INTEGRITY");
      if (segment.anchor) this.#verifyAnchor(segment.anchor, segments.slice(0, index));
      this.#verifyEvidence(segment);
      if (segment.operations.some((op) => op.terminal === null) || lineages.has(segment.state.metadata.lineage)) fail("INTEGRITY");
      lineages.add(segment.state.metadata.lineage);
    }
    this.#checkHistoryBounds(segments);
  }
  #epochFloors(segments: HistorySegment[]): { security: number; rights: number } {
    let security = 1;
    let rights = 1;
    for (const segment of segments) {
      security = Math.max(security, segment.state.metadata.securityEpoch);
      rights = Math.max(rights, segment.state.metadata.rightsEpoch);
      for (const d of segment.state.devices) {
        security = Math.max(security, d.issuedSecurityEpoch ?? 1);
        rights = Math.max(rights, d.issuedRightsEpoch ?? 1);
      }
      for (const op of segment.operations) {
        const command = JSON.parse(op.command) as SecurityCommand;
        if (command.type === "pairing.consume") {
          security = Math.max(security, command.device.issuedSecurityEpoch ?? 1);
          rights = Math.max(rights, command.device.issuedRightsEpoch ?? 1);
        }
      }
    }
    return { security, rights };
  }
  #sanitizedInitial(segments: HistorySegment[], lineage: string): SecuritySnapshot {
    const floors = this.#epochFloors(segments);
    if (!integer(floors.security + 1, 1) || !integer(floors.rights + 1, 1)) fail("CAPACITY");
    return { metadata: { lineage, revision: 0, securityEpoch: floors.security + 1, rightsEpoch: floors.rights + 1 },
      devices: [], roots: [], pending: null, outstanding: null };
  }
  #verifyAnchor(anchor: RestoreAnchor, segments: HistorySegment[]): void {
    if (!exact(anchor, ["historyMac", "source", "initialState", "mac"]) || !segments.length ||
      !hash(anchor.historyMac) || !hash(anchor.mac)) fail("INTEGRITY");
    this.#validState(anchor.initialState);
    const { mac, ...base } = anchor;
    const source = segments.at(-1)!.state.metadata;
    if (!equalHash(mac, this.#hmac("restore", base)) ||
      anchor.historyMac !== this.#hmac("history", segments) || canonical(anchor.source) !== canonical(source) ||
      segments.some((s) => s.state.metadata.lineage === anchor.initialState.metadata.lineage) ||
      canonical(anchor.initialState) !== canonical(this.#sanitizedInitial(segments, anchor.initialState.metadata.lineage))) fail("INTEGRITY");
  }
  #append(type: string, id: string, outcome: string, reason: string): number {
    const tail = this.#db.prepare("SELECT record FROM audit ORDER BY seq DESC LIMIT 1").get();
    const previous = tail ? JSON.parse(tail.record as string) as AuditRecord : undefined;
    const base = { seq: (previous?.seq ?? 0) + 1, ts: new Date(this.#time()).toISOString(),
      type, intentId: id, outcome, reason, prevMac: previous?.mac ?? "GENESIS" };
    const record = { ...base, mac: recordMac(this.#auditKey, base) };
    const bytes = (this.#db.prepare("SELECT coalesce(sum(length(CAST(record AS BLOB))),0) AS n FROM audit").get()!.n as number) +
      this.#historicalAuditBytes();
    if (bytes + Buffer.byteLength(JSON.stringify(record)) > SECURITY_STORE_LIMITS.maxAuditBytes) fail("CAPACITY");
    this.#db.prepare("INSERT INTO audit VALUES(?,?)").run(record.seq, JSON.stringify(record));
    return record.seq;
  }
  #historicalAuditBytes(): number {
    return (this.#history?.segments ?? []).reduce((n, s) =>
      n + s.records.reduce((m, r) => m + Buffer.byteLength(JSON.stringify(r)), 0), 0);
  }
  #historicalOperations(): number {
    return (this.#history?.segments ?? []).reduce((n, s) => n + s.operations.length, 0);
  }
  #recover(): void {
    const unresolved = this.#rows().filter((o) => o.terminal === null);
    if (!unresolved.length) return;
    // Only complete authenticated history establishes that this decision TX did not commit.
    try {
      this.#db.exec("BEGIN IMMEDIATE");
      for (const op of unresolved) {
        const state = this.#state();
        const seq = this.#append("outcome", op.id, "aborted", this.#hmac("state", state));
        this.#db.prepare("UPDATE operations SET terminal=?,outcome='aborted',revision=? WHERE id=? AND terminal IS NULL")
          .run(seq, state.metadata.revision, op.id);
      }
      this.#db.exec("COMMIT");
    } catch { try { this.#db.exec("ROLLBACK"); } catch { /* Uncertain recovery remains blocked. */ } fail("UNCERTAIN"); }
  }
  newOperation(): SecurityOperation {
    this.#guard();
    const { lineage, revision } = this.snapshot().metadata;
    const base = { id: randomUUID(), lineage, expiresAt: this.#time() + SECURITY_STORE_LIMITS.retryMs, expectedRevision: revision };
    return { ...base, mac: this.#hmac("operation", base) };
  }
  execute(command: SecurityCommand, operation = this.newOperation()): SecurityDecision {
    try { return this.#execute(command, operation); }
    catch (error) {
      if (error instanceof SecurityStoreError) throw error;
      this.#ready = false;
      fail("UNCERTAIN");
    }
  }
  #execute(command: SecurityCommand, operation: SecurityOperation): SecurityDecision {
    this.#guard();
    validateCommand(command);
    if (!exact(operation, ["id", "lineage", "expiresAt", "expectedRevision", "mac"]) ||
      !text(operation.id) || !text(operation.lineage) || !integer(operation.expiresAt, 1) ||
      !integer(operation.expectedRevision) || !hash(operation.mac)) fail("OPERATION_INVALID");
    const { mac, ...base } = operation;
    const now = this.#time();
    // Deliberately before cached-result lookup.
    if (operation.expiresAt <= now) fail("OPERATION_EXPIRED");
    if (operation.expiresAt - now > SECURITY_STORE_LIMITS.retryMs ||
      !equalHash(mac, this.#hmac("operation", base))) fail("OPERATION_INVALID");
    const state = this.snapshot();
    if (operation.lineage !== state.metadata.lineage) fail("OPERATION_INVALID");
    const payload = canonical(command);
    const existing = this.#db.prepare("SELECT * FROM operations WHERE id=?").get(operation.id) as unknown as OperationRow | undefined;
    if (existing) {
      if (existing.command !== payload || existing.ticket !== canonical(operation)) fail("CONFLICT");
      if (!existing.outcome || existing.revision === null) fail("NOT_READY");
      return { operationId: existing.id, outcome: existing.outcome, revision: existing.revision };
    }
    if (state.metadata.revision !== operation.expectedRevision) fail("PRECONDITION");
    if (this.#rows().length + this.#historicalOperations() >= this.#maxOperations) fail("CAPACITY");
    // Prevalidate the compound transition before admitting an immutable intent.
    const next = structuredClone(state);
    this.#apply(next, command, now);
    this.#validState(next);
    // Reserve room for both audit records before admitting; no pruning/eviction.
    const auditBytes = (this.#db.prepare("SELECT coalesce(sum(length(CAST(record AS BLOB))),0) AS n FROM audit").get()!.n as number) +
      this.#historicalAuditBytes();
    if (auditBytes + 2048 > SECURITY_STORE_LIMITS.maxAuditBytes) fail("CAPACITY");
    if (Buffer.byteLength(canonical([...(this.#history?.segments ?? []), this.#segment()])) +
      Buffer.byteLength(payload) + Buffer.byteLength(canonical(next)) + 8192 > SECURITY_STORE_LIMITS.maxSnapshotBytes) fail("CAPACITY");
    this.#ready = false;
    try {
      this.#db.exec("BEGIN IMMEDIATE");
      const intent = this.#append(command.type, operation.id, "intent", this.#hmac("intent", { ticket: operation, command }));
      this.#db.prepare("INSERT INTO operations(id,expires,expected,command,intent,ticket) VALUES(?,?,?,?,?,?)")
        .run(operation.id, operation.expiresAt, operation.expectedRevision, payload, intent, canonical(operation));
      this.#db.exec("COMMIT");
      this.#fault?.("intent.committed");
      this.#db.exec("BEGIN IMMEDIATE");
      const current = this.#state();
      if (current.metadata.revision !== operation.expectedRevision) fail("PRECONDITION");
      // Recompute from the authoritative TX read, not an earlier projection.
      const decisionTime = this.#time();
      if (operation.expiresAt <= decisionTime) fail("OPERATION_EXPIRED");
      this.#apply(current, command, decisionTime);
      this.#validState(current);
      this.#write(current);
      const terminal = this.#append("outcome", operation.id, "committed", this.#hmac("state", this.#state()));
      this.#db.prepare("UPDATE operations SET terminal=?,outcome='committed',revision=? WHERE id=? AND terminal IS NULL")
        .run(terminal, current.metadata.revision, operation.id);
      this.#fault?.("decision.beforeCommit");
      this.#db.exec("COMMIT");
      this.#fault?.("decision.committed");
      this.#ready = true;
      return { operationId: operation.id, outcome: "committed", revision: current.metadata.revision };
    } catch {
      try { this.#db.exec("ROLLBACK"); } catch { /* COMMIT may already have succeeded. */ }
      // Never infer abort, serve authorization, or deliver from an uncertain handle.
      fail("UNCERTAIN");
    }
  }
  #write(state: SecuritySnapshot): void {
    const m = state.metadata;
    this.#db.prepare("UPDATE metadata SET revision=?,security_epoch=?,rights_epoch=? WHERE singleton=1")
      .run(m.revision, m.securityEpoch, m.rightsEpoch);
    this.#db.exec("DELETE FROM devices; DELETE FROM roots");
    for (const device of state.devices) this.#db.prepare("INSERT INTO devices VALUES(?,?)").run(device.deviceId, JSON.stringify(device));
    for (const root of state.roots) this.#db.prepare("INSERT INTO roots VALUES(?,?)").run(root.id, JSON.stringify(root));
    this.#db.prepare("UPDATE pairing SET outstanding=?,pending=? WHERE singleton=1")
      .run(state.outstanding === null ? null : JSON.stringify(state.outstanding), state.pending === null ? null : JSON.stringify(state.pending));
  }
  #apply(state: SecuritySnapshot, command: SecurityCommand, now: number): void {
    const iso = new Date(now).toISOString();
    const removePending = () => {
      if (state.pending) state.devices = state.devices.filter((d) => d.deviceId !== state.pending!.deviceId);
      state.pending = null;
    };
    const pending = (id: string) => {
      if (!state.pending || state.pending.pendingId !== id) fail("PRECONDITION");
      return state.pending;
    };
    const device = (id: string) => state.devices.find((d) => d.deviceId === id) ?? fail("PRECONDITION");
    const live = (d: DeviceRecord) => d.approvedAt !== null && d.revokedAt === null &&
      d.tokenHmac !== null && d.issuedSecurityEpoch === state.metadata.securityEpoch && Date.parse(d.expiresAt) > now;
    switch (command.type) {
      case "root.register": {
        if (state.roots.some((r) => r.id === command.root.id)) fail("PRECONDITION");
        // Do not transfer old grants to a new filesystem identity.
        const old = state.roots.find((r) => r.canonicalPath.toLowerCase() === command.root.canonicalPath.toLowerCase());
        if (old) fail("PRECONDITION");
        state.roots.push(structuredClone(command.root));
        state.roots.sort((a, b) => a.id < b.id ? -1 : a.id > b.id ? 1 : 0);
        state.metadata.rightsEpoch++;
        break;
      }
      case "pairing.replace":
        if (command.outstanding.expiresAt <= now || command.outstanding.expiresAt > now + 120_000 ||
          command.outstanding.attempts !== 0 || command.outstanding.nextAttemptAt !== 0) fail("PRECONDITION");
        removePending(); state.outstanding = structuredClone(command.outstanding); break;
      case "pairing.consume": {
        const o = state.outstanding;
        if (!o || !equalHash(o.secretHmac, command.secretHmac) || o.expiresAt <= now ||
          o.attempts >= 5 || o.nextAttemptAt > now || state.pending ||
          command.pending.deviceId !== command.device.deviceId || command.pending.deliveryExpiresAt !== null ||
          command.pending.expiresAt <= now || command.pending.expiresAt > now + 600_000 ||
          command.device.approvedAt !== null || command.device.tokenClass !== o.tokenClass ||
          canonical(command.device.rights) !== canonical(o.rights) || Date.parse(command.device.createdAt) > now ||
          Date.parse(command.device.expiresAt) <= now || state.devices.some((d) => d.deviceId === command.device.deviceId)) fail("PRECONDITION");
        state.outstanding = null; state.pending = structuredClone(command.pending);
        state.devices.push(structuredClone(command.device));
        state.devices.sort((a, b) => a.deviceId < b.deviceId ? -1 : a.deviceId > b.deviceId ? 1 : 0);
        break;
      }
      case "pairing.approve": {
        const p = pending(command.pendingId);
        const d = device(p.deviceId);
        if (p.expiresAt <= now || p.deliveryExpiresAt !== null || d.approvedAt ||
          Date.parse(d.expiresAt) <= now || command.deliveryExpiresAt <= now ||
          command.deliveryExpiresAt > now + 120_000) fail("PRECONDITION");
        d.approvedAt = iso; d.tokenHmac = command.tokenHmac;
        d.issuedSecurityEpoch = state.metadata.securityEpoch; d.issuedRightsEpoch = state.metadata.rightsEpoch;
        d.expiresAt = new Date(Math.min(Date.parse(d.expiresAt), now + (d.tokenClass === "apk" ? 365 * 86400_000 : 12 * 3600_000))).toISOString();
        p.deliveryExpiresAt = command.deliveryExpiresAt;
        break;
      }
      case "pairing.deny": case "pairing.cleanup": case "pairing.expire": {
        const p = pending(command.pendingId);
        if (command.type === "pairing.expire" && Math.min(p.expiresAt, p.deliveryExpiresAt ?? Infinity) > now) fail("PRECONDITION");
        removePending(); break;
      }
      case "pairing.expireOutstanding":
        if (!state.outstanding || state.outstanding.expiresAt > now) fail("PRECONDITION");
        state.outstanding = null; break;
      case "pairing.cancelOutstanding":
        if (!state.outstanding || !equalHash(state.outstanding.secretHmac, command.secretHmac) ||
          state.outstanding.expiresAt <= now) fail("PRECONDITION");
        state.outstanding = null; break;
      case "pairing.ack": {
        const p = pending(command.pendingId);
        if (!equalHash(p.receiptHmac, command.receiptHmac) || p.expiresAt <= now ||
          p.deliveryExpiresAt === null || p.deliveryExpiresAt <= now || !live(device(p.deviceId))) fail("PRECONDITION");
        state.pending = null; break;
      }
      case "pairing.attempt": {
        const o = state.outstanding;
        if (!o || !equalHash(o.secretHmac, command.secretHmac) || o.expiresAt <= now ||
          command.attempts !== o.attempts + 1 || command.nextAttemptAt < now || command.nextAttemptAt > o.expiresAt) fail("PRECONDITION");
        o.attempts = command.attempts; o.nextAttemptAt = command.nextAttemptAt; break;
      }
      case "device.revoke": {
        const d = device(command.deviceId);
        if (!d.approvedAt) fail("PRECONDITION");
        d.revokedAt = iso; d.tokenHmac = null;
        if (state.pending?.deviceId === d.deviceId) state.pending = null;
        break;
      }
      case "device.delete":
        state.devices = state.devices.filter((d) => d.deviceId !== command.deviceId);
        if (state.pending?.deviceId === command.deviceId) state.pending = null;
        break;
      case "rights.advance":
        state.metadata.rightsEpoch++;
        break;
      case "device.rights": {
        const d = device(command.deviceId);
        if (d.tokenClass === "browser" && !validRights(command.rights, "browser")) fail("PRECONDITION");
        d.rights = structuredClone(command.rights); state.metadata.rightsEpoch++;
        if (d.approvedAt) d.issuedRightsEpoch = state.metadata.rightsEpoch;
        break;
      }
      case "device.activity": {
        const d = device(command.deviceId);
        if (!live(d) || Date.parse(command.lastUsedAt) > now ||
          (d.lastUsedAt !== null && command.lastUsedAt < d.lastUsedAt)) fail("PRECONDITION");
        d.lastUsedAt = command.lastUsedAt;
        if (command.lastUsedIp !== undefined) d.lastUsedIp = command.lastUsedIp;
        break;
      }
    }
    state.metadata.revision++;
    if (!integer(state.metadata.revision) || !integer(state.metadata.rightsEpoch, 1)) fail("CAPACITY");
  }
  #coherent<T>(read: (state: SecuritySnapshot) => T): T {
    this.#guard();
    try {
      this.#db.exec("BEGIN");
      if (this.#db.prepare("SELECT 1 FROM operations WHERE terminal IS NULL LIMIT 1").get()) fail("NOT_READY");
      const result = read(this.#state());
      this.#db.exec("COMMIT");
      return result;
    } catch (error) {
      this.#ready = false;
      try { this.#db.exec("ROLLBACK"); } catch { /* Read handle cannot authorize after uncertainty. */ }
      if (error instanceof SecurityStoreError) throw error;
      fail("NOT_READY");
    }
  }
  snapshot(): SecuritySnapshot {
    return this.#coherent((state) => state);
  }
  authorize(input: { tokenHmac?: string; deviceId?: string }): {
    device: DevicePublic; metadata: SecurityMetadata; roots: RootConfig[];
  } | null {
    return this.#coherent((state) => {
      if ((!input.tokenHmac && !input.deviceId) || (input.tokenHmac !== undefined && !hash(input.tokenHmac))) return null;
      const d = state.devices.find((d) => input.tokenHmac !== undefined
        ? d.tokenHmac !== null && equalHash(d.tokenHmac, input.tokenHmac) && (input.deviceId === undefined || d.deviceId === input.deviceId)
        : d.deviceId === input.deviceId);
      if (!d || !d.approvedAt || !d.tokenHmac || d.revokedAt ||
        d.issuedSecurityEpoch !== state.metadata.securityEpoch || Date.parse(d.expiresAt) <= this.#time()) return null;
      return { device: publicDevice(d), metadata: state.metadata, roots: state.roots };
    });
  }
  readDelivery(pendingId: string, receiptHmac: string): DevicePublic | null {
    return this.#coherent((state) => {
      const p = state.pending;
      const now = this.#time();
      if (!p || p.pendingId !== pendingId || !equalHash(p.receiptHmac, receiptHmac) ||
        p.expiresAt <= now || p.deliveryExpiresAt === null || p.deliveryExpiresAt <= now) return null;
      const d = state.devices.find((d) => d.deviceId === p.deviceId);
      return d?.approvedAt && d.tokenHmac && !d.revokedAt &&
        d.issuedSecurityEpoch === state.metadata.securityEpoch && Date.parse(d.expiresAt) > now ? publicDevice(d) : null;
    });
  }
  auditRecords(): AuditRecord[] {
    this.#guard();
    try { return this.#records(); }
    catch { this.#ready = false; fail("NOT_READY"); }
  }
  resourceUsage(): { databasePages: number; databaseBytes: number; operations: number; auditBytes: number; peakJournalBound: null } {
    this.#guard();
    try {
      const pages = this.#db.prepare("PRAGMA page_count").get()!.page_count as number;
      return { databasePages: pages, databaseBytes: pages * SECURITY_STORE_LIMITS.pageBytes,
        operations: this.#rows().length + this.#historicalOperations(),
        auditBytes: (this.#db.prepare("SELECT coalesce(sum(length(CAST(record AS BLOB))),0) AS n FROM audit").get()!.n as number) +
          this.#historicalAuditBytes(),
        peakJournalBound: null };
    } catch { this.#ready = false; fail("NOT_READY"); }
  }
  /** Trusted callers latch failed postcommit invalidation; only verified reopen restores readiness. */
  block(): void {
    this.#blocked = true;
    this.#ready = false;
  }
  close(): void {
    if (this.#closed) return;
    this.#ready = false; this.#closed = true;
    try { this.#db.close(); } catch { fail("UNCERTAIN"); }
    finally { this.#key.fill(0); this.#auditKey.fill(0); }
  }
}
