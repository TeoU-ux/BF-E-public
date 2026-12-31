import { randomUUID } from "node:crypto";
import type { AuditLog } from "./audit-log.js";
import { digest } from "./bridge-runtime.js";
import type { DevicePublic } from "./device-tokens.js";
import type { FileSaveBackups } from "./file-save-backups.js";
import { PathGuardError, type RootConfig } from "./pathguard.js";
import type { RootsStore } from "./roots-store.js";
import type { SingleInstanceLock } from "./single-instance.js";

const EDIT_CAP = 1_048_576;
const fields = ["rootId", "path", "content", "bomPresent", "baseHash"];
const unpairedSurrogate = /[\uD800-\uDFFF]/u;
const protectedFolder = /(?:^|[\\/])(?:startup|\.git)(?:[\\/]|$)/i;
const invalid = () => new PathGuardError("Invalid update", "VALIDATION", 400);
const forbidden = () => new PathGuardError("Forbidden", "FORBIDDEN", 403);
const conflict = () => new PathGuardError("File changed", "CONFLICT", 409);
const unsupported = () => new PathGuardError("Unsupported encoding", "UNSUPPORTED_ENCODING", 415);

function updateBody(body: unknown) {
  if (!body || typeof body !== "object" || Array.isArray(body) ||
      Object.keys(body).length !== fields.length || !fields.every((field) => Object.hasOwn(body, field))) {
    throw invalid();
  }
  const { rootId, path, content, bomPresent, baseHash } = body as Record<string, unknown>;
  if (typeof rootId !== "string" || !rootId || typeof path !== "string" || !path ||
      unpairedSurrogate.test(path) || typeof content !== "string" || typeof bomPresent !== "boolean" ||
      typeof baseHash !== "string" || !/^[a-f0-9]{64}$/.test(baseHash)) throw invalid();
  return { rootId, path, content, bomPresent, baseHash };
}

function newline(text: string) {
  if (text.includes("\0")) throw new PathGuardError("Binary content", "BINARY", 415);
  if (!text.includes("\r")) return text.includes("\n") ? "lf" : "none";
  return /[\r\n]/.test(text.replaceAll("\r\n", "")) ? "unsupported" : "crlf";
}

type Snapshot = Readonly<{
  deviceId: string; rootId: string; path: string; baseHash: string;
  sourceId: string; hash: string; bytes: Buffer;
}>;

type Grant = { roots: RootsStore; epoch: number; security: number; expires: number };
type BackupContext = { backups: FileSaveBackups; lock: SingleInstanceLock; audit: AuditLog };
const reviews = new WeakMap<Snapshot, Grant>();

// Revalidate an already authenticated device against the same SQLite authority as the root.
function authorize(roots: RootsStore, deviceId: string, root: RootConfig, prior?: Grant): Grant {
  const active = roots.securityStore?.authorize({ deviceId });
  const rights = active?.device.rights[root.id];
  if (!active || active.device.tokenClass !== "apk" || !rights?.read || !rights.edit ||
      !active.roots.some(r => r.id === root.id && r.writable && r.identity === root.identity &&
        r.canonicalPath === root.canonicalPath)) throw forbidden();
  const { securityEpoch: security, rightsEpoch: epoch } = active.metadata;
  if (prior && (prior.roots !== roots || prior.security !== security || prior.epoch !== epoch ||
      performance.now() >= prior.expires)) throw forbidden();
  return prior ?? { roots, security, epoch, expires: performance.now() + 60_000 };
}

/** Internal update-only check. No write to a shared root; never accept a snapshot from the wire. */
export function preflightSave(roots: RootsStore, device: DevicePublic, body: unknown, editCapBytes = EDIT_CAP): Snapshot {
  return inspectUpdate(roots, device, body, editCapBytes);
}

/** Requires fresh token authentication and the process state lock. No replacement authority. */
export function backupReviewedUpdate(roots: RootsStore, device: DevicePublic, body: unknown, reviewed: Snapshot,
    context: BackupContext, editCapBytes = EDIT_CAP): void {
  const grant = reviews.get(reviewed);
  reviews.delete(reviewed);
  if (!grant || grant.roots !== roots || reviewed.deviceId !== device.deviceId) throw forbidden();
  inspectUpdate(roots, device, body, editCapBytes, { reviewed, context, grant });
}

function inspectUpdate(roots: RootsStore, device: DevicePublic, body: unknown, editCapBytes: number,
    backup?: { reviewed: Snapshot; context: BackupContext; grant: Grant }): Snapshot {
  if (!Number.isSafeInteger(editCapBytes) || editCapBytes < 1 || editCapBytes > EDIT_CAP) {
    throw new Error("Invalid edit cap");
  }
  if (device.tokenClass !== "apk") throw forbidden();
  const { rootId, path, content, bomPresent, baseHash } = updateBody(body);
  const rights = Object.hasOwn(device.rights, rootId) ? device.rights[rootId] : undefined;
  if (rights?.read !== true || rights.edit !== true) throw forbidden();
  const root = roots.getById(rootId);
  if (root?.writable !== true || protectedFolder.test(root.canonicalPath) || protectedFolder.test(path)) {
    throw forbidden();
  }
  const grant = roots.securityStore ? authorize(roots, device.deviceId, root, backup?.grant) : undefined;
  if (backup && !grant) throw forbidden();
  if (Buffer.byteLength(content, "utf8") + (bomPresent ? 3 : 0) > editCapBytes) {
    throw new PathGuardError("File too large", "TOO_LARGE", 413);
  }
  if (unpairedSurrogate.test(content)) throw unsupported();
  if (content.startsWith("\uFEFF")) throw invalid();
  const proposed = newline(content);
  if (proposed === "unsupported") throw invalid();

  const output = bomPresent ? `\uFEFF${content}` : content;
  const hash = digest(output);
  const deviceId = device.deviceId;
  const prior = backup?.reviewed;
  if (prior && (prior.rootId !== rootId || prior.path !== path ||
      prior.baseHash !== baseHash || prior.hash !== hash)) throw conflict();
  try {
    return roots.guard.withVerifiedUpdateSource(root, path, editCapBytes, (current) => {
      if (protectedFolder.test(current.canonicalPath)) throw forbidden();
      if (digest(current.content) !== baseHash || (backup && backup.reviewed.sourceId !== current.sourceId)) {
        throw conflict();
      }
      verifyFormat(current.content, bomPresent, proposed);
      if (grant) authorize(roots, deviceId, root, grant);
      if (backup) {
        const authority = roots.securityStore!;
        const { backups, lock, audit } = backup.context;
        const stateDir = authority.stateDir;
        const intent = randomUUID();
        try {
          lock.assertHeld(stateDir);
          if (backups.stateDir !== stateDir) throw forbidden();
          audit.assertBackupReady(stateDir);
          audit.appendIntent(intent, { type: "file.backup", deviceId, rootId });
          audit.assertBackupReady(stateDir, intent);
          lock.assertHeld(stateDir);
          authorize(roots, deviceId, root, backup.grant);
          backups.save(current.canonicalPath, current.content);
          audit.assertBackupReady(stateDir, intent);
          lock.assertHeld(stateDir);
          audit.appendOutcome(intent, "backup_verified");
        } catch (error) {
          // A failed copy may already have published a pair. Never infer rollback.
          authority.block();
          throw error;
        }
        return backup.reviewed;
      }
      const snapshot = Object.freeze({
        deviceId, rootId, path, baseHash, hash, sourceId: current.sourceId,
        get bytes() { return Buffer.from(output, "utf8"); },
      });
      if (grant) reviews.set(snapshot, grant);
      return snapshot;
    });
  } catch (error) {
    if (error instanceof PathGuardError && error.code === "NOT_FOUND") throw conflict();
    throw error;
  }
}

function verifyFormat(content: Buffer, bomPresent: boolean, proposed: string) {
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(content);
  } catch {
    throw unsupported();
  }
  const existing = newline(text);
  if (existing === "unsupported" || text.startsWith("\uFEFF\uFEFF")) {
    throw new PathGuardError("Read only", "READ_ONLY", 403);
  }
  if (text.startsWith("\uFEFF") !== bomPresent ||
      (existing !== "none" && proposed !== "none" && existing !== proposed)) throw invalid();
}
