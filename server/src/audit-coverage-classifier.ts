/** Closed observation taxonomy; changing admission requires a new version. */
export const AUDIT_COVERAGE_TAXONOMY_VERSION = 1 as const;

const COMMON_FIELDS = ["seq", "ts", "prevMac", "mac", "type", "outcome"];
const MAC = /^[a-f0-9]{64}$/;
const TIMESTAMP = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
// Deliberately stricter than the writer's sanitizer: preserved controls remain uncovered.
const CONTROLS = /[\u0000-\u001f\u007f-\u009f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069\ufeff]/;

/**
 * Accept plain, bounded data records only; copy descriptors, never invoke getters.
 * The future caller must provide bounded, parsed JSON, not executable JS objects.
 */
function envelope(value: unknown): Record<string, unknown> | undefined {
  try {
    if (typeof value !== "object" || value === null || Array.isArray(value)) return;
    const prototype = Object.getPrototypeOf(value);
    if (prototype !== Object.prototype && prototype !== null) return;
    if ("intentId" in value) return;
    const keys = Reflect.ownKeys(value);
    if (keys.length < COMMON_FIELDS.length || keys.length > 9) return;
    for (const key in value) if (!Object.hasOwn(value, key)) return;
    const record: Record<string, unknown> = Object.create(null);
    for (const key of keys) {
      if (typeof key !== "string") return;
      const field = Object.getOwnPropertyDescriptor(value, key);
      if (!field || !field.enumerable || !Object.hasOwn(field, "value")) return;
      record[key] = field.value;
    }
    if (typeof record.seq !== "number" || !Number.isSafeInteger(record.seq) || record.seq < 1 ||
        typeof record.ts !== "string" || record.ts.length !== 24 || !TIMESTAMP.test(record.ts) ||
        new Date(record.ts).toISOString() !== record.ts ||
        typeof record.mac !== "string" || record.mac.length !== 64 || !MAC.test(record.mac) ||
        typeof record.prevMac !== "string" ||
        (record.seq === 1 ? record.prevMac !== "GENESIS" :
          record.prevMac.length !== 64 || !MAC.test(record.prevMac))) return;
    return record;
  } catch {
    return;
  }
}

function exactFields(record: Record<string, unknown>, fields: readonly string[]): boolean {
  const expected = [...COMMON_FIELDS, ...fields];
  if (Object.keys(record).length !== expected.length) return false;
  return expected.every((key) => {
    if (!Object.hasOwn(record, key)) return false;
    if (COMMON_FIELDS.includes(key) && key !== "type" && key !== "outcome") return true;
    if (key === "rotationVersion" || key === "rotationPruned") return true;
    const value = record[key];
    return typeof value === "string" && value.length <= 256 &&
      (key === "relPath" || value.length > 0) && !CONTROLS.test(value);
  });
}

/**
 * Shape classification ONLY, based on SQLite-mode JSONL calls in app.ts
 * (auditRead), admin-app.ts and pairing.ts. No MAC/chain verification, format
 * detection, commit proof or recovery permission. A future caller must verify
 * authentication/chain and fresh-genesis covered-format admission separately;
 * this cannot adopt legacy/v1-pruned history or authorize pruning/startup.
 * No intents, generic outcomes, mutations or unlisted pairing events are covered.
 */
export function classifyCoveredRecord(value: unknown): boolean {
  const record = envelope(value);
  if (!record) return false;
  switch (record.type) {
    case "auth.login":
    case "auth.stepup":
      return exactFields(record, []) &&
        (record.outcome === "ok" || record.outcome === "locked" || record.outcome === "denied");
    case "auth.logout":
    case "auth.session":
    case "devices.list":
    case "roots.list":
    case "roots.preview":
      return exactFields(record, []) && record.outcome === "ok";
    case "admin.rejected":
      // Observational service error codes, never free-form operation/intent data.
      return exactFields(record, ["reason"]) && record.outcome === "denied" &&
        /^[A-Z][A-Z0-9_]{0,63}$/.test(record.reason as string);
    case "server.info":
    case "roots.read":
      return exactFields(record, ["deviceId"]) && record.outcome === "ok";
    case "directory.read":
    case "file.read":
      return exactFields(record, ["deviceId", "rootId", "relPath"]) && record.outcome === "ok";
    case "directory.search":
      return exactFields(record, ["deviceId", "rootId"]) && record.outcome === "ok";
    case "pairing.approve":
    case "pairing.ack":
      return exactFields(record, ["deviceId"]) && record.outcome === "denied";
    default:
      return false;
  }
}

/**
 * Future authenticated INTERNAL writer use only, not an ordinary-event bypass.
 * This validates marker shape, not writer provenance, MAC, stream identity,
 * retained layout, coverage, or permission to recover/prune. Ordinary callers
 * must use classifyCoveredRecord, which rejects every overflow marker.
 */
export function classifyCoveredRotationRecord(value: unknown): boolean {
  const record = envelope(value);
  return !!record && record.type === "audit.overflow" && record.outcome === "rotated" &&
    record.rotationVersion === 1 && typeof record.rotationPruned === "boolean" &&
    exactFields(record, ["rotationVersion", "rotationPruned"]);
}
