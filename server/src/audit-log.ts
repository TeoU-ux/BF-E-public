import { createHmac, timingSafeEqual } from "node:crypto";
import { assertPrivateFiles } from "./windows-state-acl.js";
import {
  appendFileSync,
  closeSync,
  existsSync,
  fsyncSync,
  openSync,
  readFileSync,
  renameSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";

export interface AuditEventInput {
  type: string;
  intentId?: string;
  deviceId?: string;
  rootId?: string;
  relPath?: string;
  outcome?: string;
  reason?: string;
  srcClass?: string;
}

export interface AuditRecoveryInspection {
  status: "clear" | "ambiguous" | "invalid";
  code: "RECOVERY_CLEAR" | "RECOVERY_DANGLING" | "RECOVERY_RETAINED_PREFIX" |
    "RECOVERY_ORPHAN_OUTCOME" | "RECOVERY_CONFLICT" | "RECOVERY_CHAIN_INVALID";
  /** Well-formed intent records, including reused IDs. */
  intents: number;
  /** Unique, nonconflicting retained intent IDs with a terminal outcome. */
  resolved: number;
  /** Unique, nonconflicting retained intent IDs without a terminal outcome. */
  dangling: number;
  /** Conflicting IDs plus malformed recovery records without usable evidence. */
  conflicts: number;
  /** Terminal records with no matching retained intent. */
  orphans: number;
}

/** Committed token-store state used to resolve dangling pairing intents. */
export interface DeviceReconcileEvidence {
  existingDeviceIds?: ReadonlySet<string>;
  revokedDeviceIds?: ReadonlySet<string>;
  approvedDeviceIds?: ReadonlySet<string>;
}

export interface AuditRecord extends AuditEventInput {
  seq: number;
  ts: string;
  prevMac: string;
  mac: string;
  rotationVersion?: 1;
  rotationPruned?: boolean;
}

const GENESIS_MAC = "GENESIS";
const MAX_FILE_BYTES = 20_000_000;
const MAX_ROTATED = 4;
const LEGACY_MAX_ROTATED = 5;
const LEGACY_READ_BYTES = 20 * 1024 * 1024 * (LEGACY_MAX_ROTATED + 1);
export const AUDIT_FILE_NAME = "audit.jsonl";
const FLOOD_FILE_NAME = "audit-unauth.jsonl";
type AuditFileName = typeof AUDIT_FILE_NAME | typeof FLOOD_FILE_NAME;
const segments = (name: AuditFileName) =>
  Array.from({ length: LEGACY_MAX_ROTATED + 1 }, (_, index) =>
    index === LEGACY_MAX_ROTATED ? name : `${name}.${LEGACY_MAX_ROTATED - index}`);
export const AUDIT_FILES = Object.freeze([...segments(AUDIT_FILE_NAME), ...segments(FLOOD_FILE_NAME)]);
const CONTROL_CHARS = /[\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069\ufeff]/g;
type ExchangeDenialReason = "credentials" | "backoff" | "key" | "validation" | "version";
type SourceClass = "direct" | "serve";

type ReadSegment = (name: string) => string | undefined;

class LegacyIntentAdmissionError extends Error {}

function readRecords(readSegment: ReadSegment, name: AuditFileName) {
  const records: AuditRecord[] = [];
  const slots: { rotation?: AuditRecord; count: number; terminated: boolean }[] = [];
  let legacyFull = false;
  let sawRotation = false;
  let sawVersionedRotation = false;
  let validLayout = true;
  for (const [index, segment] of segments(name).entries()) {
    const text = readSegment(segment);
    if (text === undefined) {
      if (sawRotation) validLayout = false;
      continue;
    }
    if (index === 0) legacyFull = true;
    const firstIndex = records.length;
    let rotation: AuditRecord | undefined;
    if (segment !== name) sawRotation = true;
    for (const line of text.split("\n")) {
      if (!line.trim()) continue;
      let record: AuditRecord;
      try {
        record = JSON.parse(line) as AuditRecord;
      } catch {
        throw new Error("BF&E audit chain verification failed: invalid record.");
      }
      if (record?.rotationVersion !== undefined || record?.rotationPruned !== undefined) {
        if (records.length !== firstIndex || record.type !== "audit.overflow" || record.outcome !== "rotated" ||
            record.rotationVersion !== 1 || typeof record.rotationPruned !== "boolean") {
          validLayout = false;
        } else {
          rotation = record;
        }
      }
      records.push(record);
    }
    const count = records.length - firstIndex;
    const terminated = count === 0 || text.slice(text.trimEnd().length).includes("\n");
    if (sawRotation && segment !== name && count === 0) validLayout = false;
    if (sawVersionedRotation && !rotation) validLayout = false;
    if (rotation && (count < 2 || !terminated || Buffer.byteLength(text) > MAX_FILE_BYTES)) {
      validLayout = false;
    }
    sawVersionedRotation ||= rotation !== undefined;
    slots.push({ rotation, count, terminated });
  }
  if (legacyFull && sawVersionedRotation) validLayout = false;
  return { records, slots, legacyFull, validLayout };
}

export function deriveAuditKey(pepper: Uint8Array, name: AuditFileName): Buffer {
  return createHmac("sha256", pepper).update(name === AUDIT_FILE_NAME ? "bfe-audit-v1" : "bfe-audit-unauth-v1").digest();
}

export function recordMac(key: Buffer, record: Omit<AuditRecord, "mac"> & { mac?: string }): string {
  const { mac: _ignored, ...rest } = record;
  return createHmac("sha256", key).update(`${record.prevMac}\n${JSON.stringify(rest)}`).digest("hex");
}

function verifyRecords(key: Buffer, { records, slots, legacyFull, validLayout }: ReturnType<typeof readRecords>) {
  if (!validLayout) return { ok: false, count: records.length, reason: "incomplete audit rotation" };
  const first = records[0];
  // The old layout used .5 as its retention boundary. In the new layout all five
  // segments must be versioned and the signed active marker must attest eviction.
  const versionedPrune = slots.length === MAX_ROTATED + 1 && slots.every(({ rotation }) => rotation) &&
    slots.at(-1)?.rotation?.rotationPruned === true;
  const pruned = (legacyFull || versionedPrune) && first?.seq > 1;
  if ((pruned && (typeof first.prevMac !== "string" || !/^[a-f0-9]{64}$/.test(first.prevMac))) ||
      (!pruned && slots.some(({ rotation }) => rotation?.rotationPruned))) {
    return { ok: false, count: records.length, reason: "invalid audit truncation" };
  }
  let prevMac = pruned ? first.prevMac : GENESIS_MAC;
  let seq = pruned ? first.seq : 1;
  for (const [index, record] of records.entries()) {
    if (!Number.isSafeInteger(record?.seq) || record.seq !== seq) {
      return { ok: false, count: records.length, line: index + 1, reason: "sequence mismatch" };
    }
    if (record.prevMac !== prevMac) {
      return { ok: false, count: records.length, line: index + 1, reason: "prevMac mismatch" };
    }
    if (record.mac !== recordMac(key, record)) {
      return { ok: false, count: records.length, line: index + 1, reason: "mac mismatch" };
    }
    prevMac = record.mac;
    seq += 1;
  }
  return { ok: true, count: records.length };
}

export function verifyAuditSnapshot(pepper: Uint8Array, readSegment: ReadSegment) {
  const security = verifyRecords(deriveAuditKey(pepper, AUDIT_FILE_NAME), readRecords(readSegment, AUDIT_FILE_NAME));
  if (!security.ok) return security;
  const flood = verifyRecords(deriveAuditKey(pepper, FLOOD_FILE_NAME), readRecords(readSegment, FLOOD_FILE_NAME));
  if (!flood.ok) return flood;
  return { ok: true, count: security.count + flood.count };
}

function sanitize(value: string | undefined): string | undefined {
  if (value === undefined) return undefined;
  return value.replace(CONTROL_CHARS, "").slice(0, 256);
}

/**
 * Append-only audit log (docs/SECURITY.md §8.2): JSON-lines in the state dir,
 * HMAC-SHA-256 hash chain keyed from the pepper, intent-before-commit support,
 * startup reconciliation of dangling intents, and bounded rotation.
 */
export class AuditLog {
  #stateDir: string;
  #name: AuditFileName;
  #auditKey: Buffer;
  #flood?: AuditLog;
  #lastDenial = new Map<string, number>();
  #lastSeq = 0;
  #lastMac = GENESIS_MAC;
  #loaded = false;
  #activeHasRecords = false;
  #versionedSegments = 0;
  #failure?: { error: unknown };

  constructor(opts: { stateDir: string; pepper: Uint8Array }, name: AuditFileName = AUDIT_FILE_NAME) {
    this.#stateDir = opts.stateDir;
    this.#name = name;
    this.#auditKey = deriveAuditKey(opts.pepper, name);
    if (name === AUDIT_FILE_NAME) this.#flood = new AuditLog(opts, FLOOD_FILE_NAME);
  }

  get path(): string {
    return join(this.#stateDir, this.#name);
  }

  append(event: AuditEventInput): AuditRecord {
    if (this.#failure) throw this.#failure.error;
    try {
      const sizes = segments(this.#name).map((name) =>
        statSync(join(this.#stateDir, name), { throwIfNoEntry: false })?.size);
      if (sizes[0] !== undefined || sizes.some((size) => size !== undefined && size > MAX_FILE_BYTES)) {
        throw new Error("BF&E audit retention limit: legacy layout is read-only.");
      }
      this.#loadTail();
      let record = this.#newRecord(event, this.#lastSeq, this.#lastMac);
      // Until the cap, each rotation adds one occupied slot and one versioned segment.
      // If more than the oldest slot is unversioned, no future eviction can
      // safely complete an intent admitted on this history.
      if (record.outcome === "intent" && record.type !== "outcome" &&
          this.#versionedSegments < sizes.slice(1, -1).filter((size) => size !== undefined).length) {
        throw new LegacyIntentAdmissionError("BF&E audit retention limit: legacy layout cannot safely admit an intent.");
      }
      let bytes = Buffer.from(`${JSON.stringify(record)}\n`);
      if ((sizes.at(-1) ?? 0) + bytes.length > MAX_FILE_BYTES) {
        const prune = sizes[1] !== undefined;
        // Never evict a prefix if the survivors cannot prove a versioned layout.
        if (!this.#activeHasRecords || (prune && this.#versionedSegments < MAX_ROTATED)) {
          throw new Error("BF&E audit retention limit: cannot prove the rotated layout.");
        }
        const marker = this.#newRecord(
          { type: "audit.overflow", outcome: "rotated" }, this.#lastSeq, this.#lastMac, prune,
        );
        record = this.#newRecord(event, marker.seq, marker.mac);
        bytes = Buffer.from(`${JSON.stringify(marker)}\n${JSON.stringify(record)}\n`);
        if (bytes.length > MAX_FILE_BYTES) throw new Error("BF&E audit retention limit: rotation record too large.");
        this.#rotate(prune);
        this.#versionedSegments = Math.min(this.#versionedSegments + 1, MAX_ROTATED + 1);
      }
      this.#appendRecord(record, bytes);
      return record;
    } catch (error) {
      if (!(error instanceof LegacyIntentAdmissionError)) this.#failure = { error };
      throw error;
    }
  }

  appendIntent(intentId: string, event: AuditEventInput): AuditRecord {
    return this.append({ ...event, intentId, outcome: event.outcome ?? "intent" });
  }

  appendOutcome(intentId: string, outcome: string): AuditRecord {
    return this.append({ type: "outcome", intentId, outcome });
  }

  /** Synchronous rehearsal only: reserve room for both fixed-size records without pruning history. */
  assertBackupReady(stateDir: string, pending?: string): void {
    if (this.#failure || this.#name !== AUDIT_FILE_NAME || this.#stateDir !== stateDir) {
      throw new Error("BF&E backup audit unavailable.");
    }
    const path = join(stateDir, "pepper.bin");
    assertPrivateFiles([path, this.path, ...AUDIT_FILES.map(name => join(stateDir, name))
      .filter(file => file !== this.path && existsSync(file))]);
    if (statSync(path).size !== 32 || statSync(this.path).size > MAX_FILE_BYTES - (pending ? 1024 : 4096)) {
      throw new Error("BF&E backup audit capacity or key unavailable.");
    }
    const pepper = readFileSync(path);
    try {
      const evidence = this.#inspectRecovery(true, pending);
      if (!timingSafeEqual(this.#auditKey, deriveAuditKey(pepper, this.#name)) ||
          (pending ? evidence.code !== "RECOVERY_DANGLING" || evidence.dangling !== 1 : evidence.status !== "clear")) {
        throw new Error("BF&E backup audit recovery required.");
      }
    } finally { pepper.fill(0); }
  }

  recordExchangeDenial(srcClass: SourceClass, reason: ExchangeDenialReason, now = Date.now()): void {
    if (this.#flood && this.#flood.#failure) throw this.#flood.#failure.error;
    // A fixed set of reason/source keys; write the first denial per rolling minute.
    const key = `${srcClass}:${reason}`;
    const last = this.#lastDenial.get(key);
    if (last !== undefined && now >= last && now - last < 60_000) return;
    this.#flood?.append({ type: "pairing.exchange", outcome: "denied", reason, srcClass });
    this.#lastDenial.set(key, now);
  }

  verifyChain(): { ok: boolean; count: number; line?: number; reason?: string } {
    const security = verifyRecords(this.#auditKey, readRecords(this.#readSegment, this.#name));
    if (!security.ok || !this.#flood) return security;
    const flood = this.#flood.verifyChain();
    return flood.ok ? { ok: true, count: security.count + flood.count } : flood;
  }

  /**
   * Read retained evidence only; never infer a historical commit from current state.
   * Requires quiescent files: this is not an atomic snapshot or proof of a commit.
   */
  inspectRecovery(): AuditRecoveryInspection {
    return this.#inspectRecovery(false);
  }

  #inspectRecovery(requireCurrentTail: boolean, pending?: string): AuditRecoveryInspection {
    const result: AuditRecoveryInspection = {
      status: "invalid", code: "RECOVERY_CHAIN_INVALID",
      intents: 0, resolved: 0, dangling: 0, conflicts: 0, orphans: 0,
    };
    let snapshot: ReturnType<typeof readRecords>;
    try {
      const readSnapshot = (log: AuditLog) => {
        let bytes = 0;
        return readRecords((name) => {
          const path = join(log.#stateDir, name);
          if (!existsSync(path)) return undefined;
          bytes += statSync(path).size;
          if (bytes > LEGACY_READ_BYTES) throw new Error("Audit retention limit.");
          return log.#readSegment(name);
        }, log.#name);
      };
      snapshot = readSnapshot(this);
      if (!verifyRecords(this.#auditKey, snapshot).ok) return result;
      const last = snapshot.records.at(-1);
      if (pending && (snapshot.records[0]?.seq !== 1 || last?.type !== "file.backup" ||
          last.intentId !== pending || last.outcome !== "intent")) return result;
      if (requireCurrentTail && (snapshot.slots.at(-1)?.terminated === false ||
          (this.#loaded && (last?.mac ?? GENESIS_MAC) !== this.#lastMac))) return result;
      if (this.#flood && !verifyRecords(this.#flood.#auditKey, readSnapshot(this.#flood)).ok) return result;
    } catch {
      return result;
    }

    type Evidence = {
      intent?: AuditRecord;
      outcome?: string;
      outcomes: number;
      prepared: boolean;
      deviceId?: string;
      rootId?: string;
      conflict: boolean;
    };
    const evidence = new Map<string, Evidence>();
    for (const record of snapshot.records) {
      const intent = record.outcome === "intent" && record.type !== "outcome";
      const terminal = record.type === "outcome";
      const ready = record.type === "roots.register.ready";
      if (!intent && !terminal && !ready) continue;
      if (typeof record.intentId !== "string" || !record.intentId || record.intentId.length > 256 ||
          (terminal && (typeof record.outcome !== "string" || !record.outcome || record.outcome === "intent"))) {
        result.conflicts += 1;
        continue;
      }
      let state = evidence.get(record.intentId);
      if (!state) {
        state = { outcomes: 0, prepared: false, conflict: false };
        evidence.set(record.intentId, state);
      }
      if (intent) {
        result.intents += 1;
        if (state.intent || state.outcomes || state.prepared) state.conflict = true;
        state.intent ??= record;
      }
      if (terminal) {
        if (state.outcome !== undefined && state.outcome !== record.outcome) state.conflict = true;
        state.outcome = record.outcome;
        state.outcomes += 1;
      }
      if (ready) {
        state.prepared = true;
        if (!record.rootId) state.conflict = true;
      }
      for (const field of ["deviceId", "rootId"] as const) {
        const value = record[field];
        if (value === undefined) continue;
        if (typeof value !== "string" || !value || value.length > 256 ||
            (state[field] !== undefined && state[field] !== value)) state.conflict = true;
        state[field] = value;
      }
    }
    // Even apparently complete visible pairs cannot account for intents in a dropped prefix.
    const pruned = snapshot.records[0]?.seq > 1;
    for (const state of evidence.values()) {
      if (!state.intent) result.orphans += state.outcomes;
      if (state.intent?.type === "file.backup" && state.outcomes &&
          (state.outcomes !== 1 || state.outcome !== "backup_verified")) state.conflict = true;
      if (state.prepared && (state.intent ? state.intent.type !== "roots.register" : !pruned)) state.conflict = true;
      if (state.conflict) result.conflicts += 1;
      else if (state.intent) {
        if (state.outcomes) result.resolved += 1;
        else result.dangling += 1;
      }
    }
    if (result.conflicts) result.code = "RECOVERY_CONFLICT";
    else if (result.orphans && !pruned) result.code = "RECOVERY_ORPHAN_OUTCOME";
    else if (result.dangling) {
      result.status = "ambiguous";
      result.code = "RECOVERY_DANGLING";
    } else if (pruned) {
      result.status = "ambiguous";
      result.code = "RECOVERY_RETAINED_PREFIX";
    } else {
      result.status = "clear";
      result.code = "RECOVERY_CLEAR";
    }
    return result;
  }

  /** Reconcile unfinished intents against the committed state, when available. */
  reconcileOnStartup(
    registeredRootIds: ReadonlySet<string> = new Set(),
    deviceEvidence?: DeviceReconcileEvidence,
  ): number {
    const snapshot = readRecords(this.#readSegment, this.#name);
    if (!verifyRecords(this.#auditKey, snapshot).ok || this.#flood?.verifyChain().ok === false) {
      throw new Error("BF&E audit chain verification failed.");
    }
    const completed = new Set<string>();
    const verifiedBackups = new Set<string>();
    const intents: AuditRecord[] = [];
    const preparedRoots = new Map<string, string>();
    for (const record of snapshot.records) {
      if (!record.intentId) continue;
      if (record.outcome === "intent") {
        intents.push(record);
      } else if (record.type === "roots.register.ready" && record.rootId) {
        preparedRoots.set(record.intentId, record.rootId);
      } else if (record.outcome) {
        completed.add(record.intentId);
        if (record.type === "outcome" && record.outcome === "backup_verified") verifiedBackups.add(record.intentId);
      }
    }
    const backups = intents.filter(r => r.type === "file.backup");
    if (backups.length && (snapshot.records[0]?.seq !== 1 || this.inspectRecovery().status === "invalid" ||
        backups.some(r => !r.intentId || !verifiedBackups.has(r.intentId)))) {
      throw new Error("BF&E file backup recovery required.");
    }
    let reconciled = 0;
    for (const intent of intents) {
      const { intentId } = intent;
      if (!intentId || completed.has(intentId)) continue;
      const rootId = intent.type === "roots.register" ? preparedRoots.get(intentId) : undefined;
      let outcome = "aborted";
      if (rootId && registeredRootIds.has(rootId)) {
        outcome = "ok";
      } else if (deviceEvidence && intent.deviceId) {
        const existing = deviceEvidence.existingDeviceIds ?? new Set<string>();
        const absent = !existing.has(intent.deviceId);
        if (intent.type === "pairing.deny" && absent) {
          outcome = "denied";
        } else if (intent.type === "device.revoke" &&
            (absent || (deviceEvidence.revokedDeviceIds?.has(intent.deviceId) ?? false))) {
          outcome = "ok";
        } else if (intent.type === "pairing.approve" &&
            (deviceEvidence.approvedDeviceIds?.has(intent.deviceId) ?? false)) {
          outcome = "ok";
        }
      }
      this.append({ type: "outcome", intentId, rootId, deviceId: intent.deviceId, outcome });
      reconciled += 1;
    }
    return reconciled;
  }

  #loadTail(): void {
    if (this.#loaded) return;
    const snapshot = readRecords(this.#readSegment, this.#name);
    if (!verifyRecords(this.#auditKey, snapshot).ok || snapshot.slots.at(-1)?.terminated === false) {
      throw new Error("BF&E audit chain verification failed: cannot append to retained history.");
    }
    const last = snapshot.records.at(-1);
    if (last) {
      this.#lastSeq = last.seq;
      this.#lastMac = last.mac;
    }
    for (let index = snapshot.slots.length - 1; index >= 0 && snapshot.slots[index].rotation; index--) {
      this.#versionedSegments += 1;
    }
    this.#activeHasRecords = (snapshot.slots.at(-1)?.count ?? 0) > 0;
    this.#loaded = true;
  }

  #readSegment = (name: string): string | undefined => {
    const path = join(this.#stateDir, name);
    return existsSync(path) ? readFileSync(path, "utf8") : undefined;
  };

  #newRecord(event: AuditEventInput, previousSeq: number, prevMac: string, rotationPruned?: boolean): AuditRecord {
    const seq = previousSeq + 1;
    if (!Number.isSafeInteger(seq)) throw new Error("BF&E audit sequence limit.");
    const base: Omit<AuditRecord, "mac"> = {
      seq,
      ts: new Date().toISOString(),
      type: sanitize(event.type) ?? "unknown",
      ...(event.intentId !== undefined ? { intentId: sanitize(event.intentId) } : {}),
      ...(event.deviceId !== undefined ? { deviceId: sanitize(event.deviceId) } : {}),
      ...(event.rootId !== undefined ? { rootId: sanitize(event.rootId) } : {}),
      ...(event.relPath !== undefined ? { relPath: sanitize(event.relPath) } : {}),
      ...(event.outcome !== undefined ? { outcome: sanitize(event.outcome) } : {}),
      ...(event.reason !== undefined ? { reason: sanitize(event.reason) } : {}),
      ...(event.srcClass !== undefined ? { srcClass: sanitize(event.srcClass) } : {}),
      ...(rotationPruned !== undefined ? { rotationVersion: 1, rotationPruned } : {}),
      prevMac,
    };
    const mac = recordMac(this.#auditKey, base);
    return { ...base, mac };
  }

  #appendRecord(record: AuditRecord, bytes: Buffer): void {
    const fd = openSync(this.path, "a");
    try {
      appendFileSync(fd, bytes);
      fsyncSync(fd);
    } catch (error) {
      try { closeSync(fd); } catch { /* Preserve the original write failure. */ }
      throw error;
    }
    closeSync(fd);
    this.#lastSeq = record.seq;
    this.#lastMac = record.mac;
    this.#activeHasRecords = true;
  }

  #rotate(prune: boolean): void {
    if (prune) unlinkSync(`${this.path}.${MAX_ROTATED}`);
    for (let i = MAX_ROTATED - 1; i >= 1; i--) {
      const from = `${this.path}.${i}`;
      if (existsSync(from)) renameSync(from, `${this.path}.${i + 1}`);
    }
    renameSync(this.path, `${this.path}.1`);
    writeFileSync(this.path, "", { flag: "wx" });
  }
}
