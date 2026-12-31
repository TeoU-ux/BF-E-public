import { createHmac, randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import { readFileSync, renameSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import type { SecurityStore } from "./security-store.js";

export type TokenClass = "apk" | "browser";
export type RootRights = Record<string, { read: boolean; edit: boolean }>;

export interface DeviceRecord {
  deviceId: string;
  name: string;
  tokenClass: TokenClass;
  createdAt: string;
  expiresAt: string;
  approvedAt: string | null;
  tokenHmac: string | null;
  issuedSecurityEpoch: number | null;
  issuedRightsEpoch: number | null;
  rights: RootRights;
  revokedAt: string | null;
  lastUsedAt: string | null;
  lastUsedIp?: string;
}

export type DevicePublic = Omit<DeviceRecord, "tokenHmac">;

interface TokensFile {
  securityEpoch: number;
  rightsEpoch: number;
  devices: DeviceRecord[];
}

export class DeviceTokenError extends Error {
  constructor(
    message: string,
    public readonly code: string,
    public readonly statusCode: number = 500,
  ) {
    super(message);
    this.name = "DeviceTokenError";
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

const BROWSER_MAX_TTL_MS = 12 * 60 * 60 * 1000;
const APK_MAX_TTL_MS = 365 * 24 * 60 * 60 * 1000;
const DEVICE_FIELDS = new Set<keyof DeviceRecord>([
  "deviceId", "name", "tokenClass", "createdAt", "expiresAt", "approvedAt", "tokenHmac",
  "issuedSecurityEpoch", "issuedRightsEpoch", "rights", "revokedAt", "lastUsedAt", "lastUsedIp",
]);

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isEpoch(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value > 0;
}

function isTimestamp(value: unknown): value is string {
  if (typeof value !== "string") return false;
  const ms = Date.parse(value);
  return Number.isFinite(ms) && new Date(ms).toISOString() === value;
}

function copyRights(rights: unknown, tokenClass: TokenClass): RootRights {
  const invalid = () => new DeviceTokenError("invalid rights", "VALIDATION", 400);
  if (!isObject(rights)) throw invalid();
  const copy: RootRights = {};
  for (const [id, grant] of Object.entries(rights)) {
    if (!id.trim() || id in Object.prototype || !isObject(grant) || Object.keys(grant).length !== 2 ||
        typeof grant.read !== "boolean" || typeof grant.edit !== "boolean") {
      throw invalid();
    }
    copy[id] = { read: grant.read, edit: tokenClass === "apk" && grant.edit };
  }
  return copy;
}

function maxTtl(tokenClass: TokenClass): number {
  return tokenClass === "browser" ? BROWSER_MAX_TTL_MS : APK_MAX_TTL_MS;
}

function corruptState(): DeviceTokenError {
  return new DeviceTokenError("invalid device token state", "INTERNAL");
}

function parseState(value: unknown): TokensFile {
  if (!isObject(value)) throw corruptState();
  // Inventory creates {}; restoring that placeholder adds only the two epochs.
  if (Object.keys(value).length === 0) return { securityEpoch: 1, rightsEpoch: 1, devices: [] };
  const { securityEpoch, rightsEpoch, devices = [] } = value;
  if (!isEpoch(securityEpoch) || !isEpoch(rightsEpoch) || !Array.isArray(devices) ||
      Object.keys(value).some((key) => !["securityEpoch", "rightsEpoch", "devices"].includes(key))) {
    throw corruptState();
  }
  const ids = new Set<string>();
  const hashes = new Set<string>();
  for (const d of devices as DeviceRecord[]) {
    if (!isObject(d) || Object.keys(d).some((key) => !DEVICE_FIELDS.has(key as keyof DeviceRecord)) ||
        typeof d.deviceId !== "string" || !d.deviceId.trim() || ids.has(d.deviceId) ||
        typeof d.name !== "string" || !d.name.trim() ||
        (d.tokenClass !== "apk" && d.tokenClass !== "browser") ||
        !isTimestamp(d.createdAt) || !isTimestamp(d.expiresAt) ||
        (d.revokedAt !== null && !isTimestamp(d.revokedAt)) ||
        (d.lastUsedAt !== null && !isTimestamp(d.lastUsedAt)) ||
        (d.lastUsedIp !== undefined && typeof d.lastUsedIp !== "string")) {
      throw corruptState();
    }
    ids.add(d.deviceId);
    d.rights = copyRights(d.rights, d.tokenClass);
    if (d.approvedAt === null) {
      if (d.tokenHmac !== null || d.issuedSecurityEpoch !== null || d.issuedRightsEpoch !== null ||
          d.lastUsedAt !== null || d.lastUsedIp !== undefined) throw corruptState();
      continue;
    }
    if (!isTimestamp(d.approvedAt) || Date.parse(d.expiresAt) > Date.parse(d.approvedAt) + maxTtl(d.tokenClass) ||
        !isEpoch(d.issuedSecurityEpoch) || d.issuedSecurityEpoch > securityEpoch ||
        !isEpoch(d.issuedRightsEpoch) || d.issuedRightsEpoch > rightsEpoch) {
      throw corruptState();
    }
    if (d.tokenHmac !== null) {
      if (typeof d.tokenHmac !== "string" || !/^[0-9a-f]{64}$/.test(d.tokenHmac) || hashes.has(d.tokenHmac)) {
        throw corruptState();
      }
      hashes.add(d.tokenHmac);
    }
    if (d.revokedAt !== null) d.tokenHmac = null; // Legacy revocations retained the hash.
    else if (d.tokenHmac === null) throw corruptState();
  }
  return { securityEpoch, rightsEpoch, devices };
}

/**
 * Device token store (state/tokens.json): only HMAC-SHA-256(token, pepper)
 * is persisted; raw tokens exist only in client custody after approval.
 * Browser tokens are clamped server-side to read-only + ≤12 h at approval.
 */
export class DeviceTokenStore {
  #stateDir: string;
  #pepper: Buffer;
  #state?: TokensFile;
  #onAuthorizationChange?: (deviceId: string | null) => void;
  #rootRightsEpoch: number;
  #securityStore?: SecurityStore;

  constructor(opts: {
    stateDir: string;
    pepper: Uint8Array;
    onAuthorizationChange?: (deviceId: string | null) => void;
    rootRightsEpoch?: number;
    securityStore?: SecurityStore;
  }) {
    this.#stateDir = opts.stateDir;
    this.#pepper = Buffer.from(opts.pepper);
    this.#onAuthorizationChange = opts.onAuthorizationChange;
    this.#rootRightsEpoch = opts.rootRightsEpoch ?? 1;
    this.#securityStore = opts.securityStore;
    if (!isEpoch(this.#rootRightsEpoch)) throw corruptState();
  }

  get securityStore(): SecurityStore | undefined {
    return this.#securityStore;
  }

  #path(): string {
    return join(this.#stateDir, "tokens.json");
  }

  load(): void {
    if (this.#securityStore) {
      this.#securityStore.snapshot();
      return;
    }
    this.#state = undefined;
    let raw: string;
    try {
      raw = readFileSync(this.#path(), "utf8");
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
      raw = "{}";
    }
    try {
      this.#state = parseState(JSON.parse(raw));
    } catch {
      throw corruptState();
    }
  }

  #current(): TokensFile {
    if (this.#securityStore) {
      const { metadata, devices } = this.#securityStore.snapshot();
      return { securityEpoch: metadata.securityEpoch, rightsEpoch: metadata.rightsEpoch, devices };
    }
    if (!this.#state) this.load();
    return this.#state!;
  }

  // Post-commit only: state above is already durable, so a throwing
  // notification must never be reported as a failed commit. Returns
  // false so callers on the registration path can fail closed directly.
  #notifyAuthorizationChange(changed: string | null): boolean {
    try {
      this.#onAuthorizationChange?.(changed);
      return true;
    } catch {
      this.#securityStore?.block();
      console.error("BF&E authorization-change notification failed after commit.");
      return false;
    }
  }

  /** Internal post-commit hook for compound pairing transitions owned by the authority. */
  notifyCommittedAuthorizationChange(deviceId: string): void {
    if (!this.#securityStore) throw corruptState();
    this.#securityStore.snapshot();
    this.#notifyAuthorizationChange(deviceId);
  }

  #save(next: TokensFile, changed?: string | null): void {
    if (this.#securityStore) throw corruptState();
    next = { ...next, rightsEpoch: Math.max(next.rightsEpoch, this.#rootRightsEpoch) };
    if (!isEpoch(next.rightsEpoch)) throw corruptState();
    const path = this.#path();
    const tmp = `${path}.tmp`;
    writeFileSync(tmp, JSON.stringify(next, null, 2), { flush: true, mode: 0o600 });
    renameSync(tmp, path);
    this.#state = next;
    if (changed !== undefined) this.#notifyAuthorizationChange(changed);
  }

  #device(deviceId: string): DeviceRecord {
    const record = this.#current().devices.find((d) => d.deviceId === deviceId);
    if (!record) throw new DeviceTokenError("device not found", "NOT_FOUND", 404);
    return record;
  }

  #withDevice(record: DeviceRecord): TokensFile {
    const state = this.#current();
    return { ...state, devices: state.devices.map((d) => d.deviceId === record.deviceId ? record : d) };
  }

  #hmac(token: string): string {
    return createHmac("sha256", this.#pepper).update(token).digest("hex");
  }

  #public(record: DeviceRecord): DevicePublic {
    const { tokenHmac: _ignored, ...rest } = record;
    return structuredClone(rest);
  }

  securityEpoch(): number {
    return this.#current().securityEpoch;
  }

  rightsEpoch(): number {
    if (this.#securityStore) return this.#securityStore.snapshot().metadata.rightsEpoch;
    return Math.max(this.#current().rightsEpoch, this.#rootRightsEpoch);
  }

  /**
   * Apply the epoch already persisted atomically with the root registry.
   * The epoch is committed before notification; returns false (never
   * throws for a notification failure) when the callback threw, so the
   * caller can close affected bridges directly and report truthfully.
   */
  applyRootRightsEpoch(epoch: number): boolean {
    if (this.#securityStore) {
      if (!isEpoch(epoch) || epoch !== this.rightsEpoch()) throw corruptState();
      return this.#notifyAuthorizationChange(null);
    }
    if (!isEpoch(epoch) || epoch <= this.rightsEpoch()) throw corruptState();
    this.#rootRightsEpoch = epoch;
    return this.#notifyAuthorizationChange(null);
  }

  bumpRightsEpoch(): number {
    if (this.#securityStore) {
      this.#securityStore.execute({ type: "rights.advance" });
      const epoch = this.rightsEpoch();
      this.#notifyAuthorizationChange(null);
      return epoch;
    }
    const state = this.#current();
    const rightsEpoch = this.rightsEpoch() + 1;
    this.#save({ ...state, rightsEpoch }, null);
    return rightsEpoch;
  }

  createPendingDevice(input: {
    name: string;
    tokenClass: TokenClass;
    rights: RootRights;
    expiresAt: string;
  }): { deviceId: string } {
    // New-format pending creation belongs to pairing.consume's compound transaction.
    if (this.#securityStore) throw new DeviceTokenError("pairing transaction required", "CONFLICT", 409);
    const state = this.#current();
    const record = this.preparePendingDevice(input);
    this.#save({ ...state, devices: [...state.devices, record] });
    return { deviceId: record.deviceId };
  }

  /** Pure preparation only; pairing.consume persists the device and marker together. */
  preparePendingDevice(input: {
    name: string;
    tokenClass: TokenClass;
    rights: RootRights;
    expiresAt: string;
  }, now = Date.now()): DeviceRecord {
    if (!isTimestamp(input.expiresAt) || typeof input.name !== "string" || !input.name.trim() ||
        (input.tokenClass !== "apk" && input.tokenClass !== "browser")) {
      throw new DeviceTokenError("invalid device", "VALIDATION", 400);
    }
    const record: DeviceRecord = {
      deviceId: randomUUID(),
      name: input.name,
      tokenClass: input.tokenClass,
      createdAt: new Date(now).toISOString(),
      expiresAt: input.expiresAt,
      approvedAt: null,
      tokenHmac: null,
      issuedSecurityEpoch: null,
      issuedRightsEpoch: null,
      rights: copyRights(input.rights, input.tokenClass),
      revokedAt: null,
      lastUsedAt: null,
    };
    return record;
  }

  /** Mint the raw token once. Browser tokens are clamped read-only + ≤12 h here. */
  approveDevice(deviceId: string, deliveryExpiresAt = Date.now() + 120_000): { token: string; device: DevicePublic } {
    if (this.#securityStore) {
      const pending = this.#securityStore.snapshot().pending;
      if (!pending || pending.deviceId !== deviceId) throw new DeviceTokenError("device not found", "NOT_FOUND", 404);
      const token = randomBytes(32).toString("base64url");
      this.#securityStore.execute({ type: "pairing.approve", pendingId: pending.pendingId,
        tokenHmac: this.#hmac(token), deliveryExpiresAt });
      const device = this.#securityStore.authorize({ deviceId })?.device;
      if (!device) throw corruptState();
      return { token, device };
    }
    const record = { ...this.#device(deviceId) };
    const now = Date.now();
    if (record.revokedAt || Date.parse(record.expiresAt) <= now) {
      throw new DeviceTokenError("device not found", "NOT_FOUND", 404);
    }
    if (record.approvedAt) {
      throw new DeviceTokenError("device already approved", "CONFLICT", 409);
    }
    const cap = now + maxTtl(record.tokenClass);
    if (Date.parse(record.expiresAt) > cap) record.expiresAt = new Date(cap).toISOString();
    const token = randomBytes(32).toString("base64url");
    record.tokenHmac = this.#hmac(token);
    record.issuedSecurityEpoch = this.securityEpoch();
    record.issuedRightsEpoch = this.rightsEpoch();
    record.approvedAt = new Date(now).toISOString();
    this.#save(this.#withDevice(record));
    return { token, device: this.#public(record) };
  }

  #active(record: DeviceRecord): boolean {
    return record.approvedAt !== null && record.tokenHmac !== null && record.revokedAt === null &&
      record.issuedSecurityEpoch === this.securityEpoch() && Date.parse(record.expiresAt) > Date.now();
  }

  /** Revalidate an already-authenticated bridge identity; never authenticate a caller-supplied ID. */
  getActiveDevice(deviceId: string): DevicePublic | null {
    if (this.#securityStore) return this.#securityStore.authorize({ deviceId })?.device ?? null;
    const record = this.#current().devices.find((d) => d.deviceId === deviceId);
    return record && this.#active(record) ? this.#public(record) : null;
  }

  findByToken(rawToken: string, sourceIp?: string): DevicePublic | null {
    if (this.#securityStore) {
      // Check readiness even for malformed credentials; never consult the legacy cache.
      this.#securityStore.snapshot();
      if (typeof rawToken !== "string" || !rawToken) return null;
      const authorized = this.#securityStore.authorize({ tokenHmac: this.#hmac(rawToken) });
      if (!authorized) return null;
      this.#securityStore.execute({ type: "device.activity", deviceId: authorized.device.deviceId,
        lastUsedAt: new Date().toISOString(), ...(sourceIp ? { lastUsedIp: sourceIp } : {}) });
      return this.#securityStore.authorize({ deviceId: authorized.device.deviceId })?.device ?? null;
    }
    const state = this.#current();
    if (typeof rawToken !== "string" || !rawToken) return null;
    const presented = Buffer.from(this.#hmac(rawToken), "hex");
    for (const record of state.devices) {
      if (!record.tokenHmac) continue;
      const stored = Buffer.from(record.tokenHmac, "hex");
      if (stored.length !== presented.length) continue;
      if (!timingSafeEqual(stored, presented)) continue;
      if (!this.#active(record)) return null;
      const used = { ...record, lastUsedAt: new Date().toISOString() };
      if (sourceIp) used.lastUsedIp = sourceIp;
      this.#save(this.#withDevice(used));
      return this.#public(used);
    }
    return null;
  }

  revokeDevice(deviceId: string): void {
    if (this.#securityStore) {
      this.#securityStore.execute({ type: "device.revoke", deviceId });
      this.#notifyAuthorizationChange(deviceId);
      return;
    }
    const record = { ...this.#device(deviceId), revokedAt: new Date().toISOString(), tokenHmac: null };
    this.#save(this.#withDevice(record), deviceId);
  }

  deleteDevice(deviceId: string): void {
    if (this.#securityStore) {
      this.#securityStore.execute({ type: "device.delete", deviceId });
      this.#notifyAuthorizationChange(deviceId);
      return;
    }
    const state = this.#current();
    const devices = state.devices.filter((d) => d.deviceId !== deviceId);
    if (devices.length !== state.devices.length) this.#save({ ...state, devices }, deviceId);
  }

  /** Atomic rights edit + epoch roll-forward (docs/SECURITY.md §3.5). */
  updateDeviceRights(deviceId: string, rights: RootRights): DevicePublic {
    if (this.#securityStore) {
      const record = this.#device(deviceId);
      this.#securityStore.execute({ type: "device.rights", deviceId, rights: copyRights(rights, record.tokenClass) });
      const updated = this.#public(this.#device(deviceId));
      this.#notifyAuthorizationChange(null);
      return updated;
    }
    const record = { ...this.#device(deviceId) };
    record.rights = copyRights(rights, record.tokenClass);
    const rightsEpoch = this.rightsEpoch() + 1;
    if (record.approvedAt) record.issuedRightsEpoch = rightsEpoch;
    this.#save({ ...this.#withDevice(record), rightsEpoch }, null);
    return this.#public(record);
  }

  listDevices(): DevicePublic[] {
    return this.#current().devices.map((d) => this.#public(d));
  }
}
