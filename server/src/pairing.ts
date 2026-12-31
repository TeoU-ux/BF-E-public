import { createHmac, randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import { existsSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { PROTOCOL_VERSION } from "@bfe/protocol";
import { AuditLog } from "./audit-log.js";
import { DeviceTokenStore, type RootRights, type TokenClass } from "./device-tokens.js";
import { deriveCorrelationCode, encapsulateForPublicKey } from "./pairing-crypto.js";
import type { SecurityStore } from "./security-store.js";

export class PairingError extends Error {
  constructor(
    message: string,
    public readonly code: string,
    public readonly statusCode: number = 401,
    public readonly retryAfterSeconds?: number,
  ) {
    super(message);
    this.name = "PairingError";
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

export interface PairingServerInfo {
  serverId: string;
  url: string;
  fp: string | null;
}

interface Outstanding {
  secretHmac: string;
  expiresAt: number;
  tokenClass: TokenClass;
  rights: RootRights;
  attempts: number;
  nextAttemptAt: number;
}

interface Pending {
  pendingId: string;
  deviceId: string;
  tokenClass: TokenClass;
  receiptHmac: string;
  sharedSecret: Buffer;
  code: string;
  expiresAt: number;
  deliveryExpiresAt: number | null;
  deliveryId: string | null;
  tokenRaw: string | null;
  ackAttempts: number;
  statusPolls: number[];
  deleting: boolean;
}

const PAIRING_TTL_MS = 120_000;
const PENDING_TTL_MS = 10 * 60 * 1000;
const DELIVERY_WINDOW_MS = 120_000;
const MAX_PAIRING_ATTEMPTS = 5;
const MAX_ACK_ATTEMPTS = 10;
const MAX_STATUS_POLLS = 30;
const STATUS_WINDOW_MS = 60_000;
const BROWSER_TTL_MS = 12 * 60 * 60 * 1000;
const APK_TTL_MS = 365 * 24 * 60 * 60 * 1000;

function invalidPairing(): PairingError {
  return new PairingError("Invalid pairing credentials", "PAIRING_INVALID", 401);
}

function rateLimited(delay: number): PairingError {
  return new PairingError("Too many attempts", "RATE_LIMITED", 429, Math.ceil(delay / 1000));
}

function sanitizeName(name: string): string {
  const cleaned = name
    .replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, "");
  const truncated = Array.from(cleaned).slice(0, 32).join("")
    .trim();
  return truncated || "Device";
}

/**
 * Pairing state machine (docs/SECURITY.md §3.1-3.2, docs/PROTOCOL.md):
 * mint (one outstanding, ≤120 s) → atomic exchange (ML-KEM encapsulation,
 * receipt minted, shared secret memory-only) → PC approve/deny → receipt
 * status delivery (store-then-ack) → burn. Restarts discard pending devices.
 */
export class PairingService {
  #stateDir: string;
  #pepper: Buffer;
  #tokenStore: DeviceTokenStore;
  #serverInfo: PairingServerInfo;
  #browserUrl?: string;
  #audit?: AuditLog;
  #now: () => number;
  #outstanding: Outstanding | null = null;
  #pending: Pending | null = null;
  #securityStore?: SecurityStore;

  constructor(opts: {
    stateDir: string;
    pepper: Uint8Array;
    tokenStore: DeviceTokenStore;
    serverInfo: PairingServerInfo;
    browserUrl?: string;
    audit?: AuditLog;
    now?: () => number;
    securityStore?: SecurityStore;
  }) {
    this.#stateDir = opts.stateDir;
    this.#pepper = Buffer.from(opts.pepper);
    this.#tokenStore = opts.tokenStore;
    this.#securityStore = opts.securityStore;
    if (this.#securityStore !== opts.tokenStore.securityStore) {
      throw new Error("Pairing and device token authority must match");
    }
    this.#serverInfo = opts.serverInfo;
    this.#browserUrl = opts.browserUrl;
    this.#audit = opts.audit;
    this.#now = opts.now ?? (() => Date.now());
    this.#loadPersistedState();
  }

  get securityStore(): SecurityStore | undefined {
    return this.#securityStore;
  }

  get tokenStore(): DeviceTokenStore {
    return this.#tokenStore;
  }

  #hmac(value: string): string {
    return createHmac("sha256", this.#pepper).update(value).digest("hex");
  }

  #hmacEqual(a: string, b: string): boolean {
    const ab = Buffer.from(a, "hex");
    const bb = Buffer.from(b, "hex");
    return ab.length === bb.length && timingSafeEqual(ab, bb);
  }

  #pairingPath(): string {
    return join(this.#stateDir, "pairing.json");
  }

  #persist(outstanding: Outstanding | null, pending: Pending | null): void {
    if (this.#securityStore) throw new Error("Pairing authority transaction required");
    const data = {
      outstanding,
      pendingId: pending?.pendingId ?? null,
      deviceId: pending?.deviceId ?? null,
      receiptHmac: pending?.receiptHmac ?? null,
      pendingExpiresAt: pending?.expiresAt ?? null,
    };
    const path = this.#pairingPath();
    const tmp = `${path}.tmp`;
    writeFileSync(tmp, JSON.stringify(data, null, 2), { flush: true, mode: 0o600 });
    renameSync(tmp, path);
    this.#outstanding = outstanding;
    this.#pending = pending;
  }

  #loadPersistedState(): void {
    if (this.#securityStore) {
      const state = this.#securityStore.snapshot();
      if (state.pending) {
        try {
          this.#securityStore.execute({ type: "pairing.cleanup", pendingId: state.pending.pendingId });
        } catch (error) {
          this.#securityStore.block();
          throw error;
        }
        this.#tokenStore.notifyCommittedAuthorizationChange(state.pending.deviceId);
      }
      this.#outstanding = this.#securityStore.snapshot().outstanding;
      return;
    }
    const path = this.#pairingPath();
    const parsed = (existsSync(path) ? JSON.parse(readFileSync(path, "utf8")) : {}) as {
      outstanding?: (Omit<Outstanding, "attempts" | "nextAttemptAt">
        & Partial<Pick<Outstanding, "attempts" | "nextAttemptAt">>) | null;
      deviceId?: string | null;
    };
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed) ||
        (parsed.deviceId != null && typeof parsed.deviceId !== "string")) {
      throw new Error("Invalid pairing state");
    }
    const outstanding = parsed.outstanding;
    if (outstanding && outstanding.expiresAt > this.#now()) {
      this.#outstanding = { attempts: 0, nextAttemptAt: 0, ...outstanding };
    }
    if (parsed.deviceId) {
      this.#tokenStore.deleteDevice(parsed.deviceId);
      this.#persist(this.#outstanding, null);
    }
    // Exchange can stop after creating the device, before saving its pairing marker.
    for (const device of this.#tokenStore.listDevices()) {
      if (device.approvedAt === null) this.#tokenStore.deleteDevice(device.deviceId);
    }
  }

  /** Trusted post-commit memory refresh only: no expiry decisions or notifications. */
  reconcileCommittedState(): void {
    if (!this.#securityStore) return;
    const state = this.#securityStore.snapshot();
    this.#outstanding = state.outstanding;
    if (this.#pending && (state.pending?.pendingId !== this.#pending.pendingId ||
        state.pending.deviceId !== this.#pending.deviceId || state.pending.receiptHmac !== this.#pending.receiptHmac)) {
      this.#forgetPending(this.#pending);
      this.#pending = null;
    }
  }

  sweep(): void {
    if (this.#securityStore) {
      const state = this.#securityStore.snapshot();
      this.#outstanding = state.outstanding;
      if (this.#pending && state.pending?.pendingId !== this.#pending.pendingId) {
        this.#forgetPending(this.#pending);
        this.#pending = null;
      }
      if (state.outstanding && state.outstanding.expiresAt <= this.#now()) {
        this.#securityStore.execute({ type: "pairing.expireOutstanding" });
        this.#outstanding = null;
      }
      const pending = this.#pending;
      if (pending && (pending.deleting ||
          Math.min(pending.expiresAt, pending.deliveryExpiresAt ?? Infinity) <= this.#now())) {
        this.#deletePending(pending, !pending.deleting);
      }
      return;
    }
    const t = this.#now();
    if (this.#outstanding && this.#outstanding.expiresAt <= t) {
      this.#persist(null, this.#pending);
    }
    const pending = this.#pending;
    if (pending && Math.min(pending.expiresAt, pending.deliveryExpiresAt ?? Infinity) <= t) {
      this.#deletePending(pending);
      this.#audit?.append({
        type: pending.deliveryExpiresAt === null ? "pairing.pending_expired" : "pairing.delivery_expired",
        deviceId: pending.deviceId,
        outcome: "denied",
      });
    } else if (pending?.deleting) {
      this.#deletePending(pending);
    }
  }

  #deletePending(pending: Pending, expired = false): void {
    this.#forgetPending(pending);
    if (this.#securityStore) {
      try {
        this.#securityStore.execute({ type: expired ? "pairing.expire" : "pairing.cleanup", pendingId: pending.pendingId });
      } catch (error) {
        this.#securityStore.block();
        throw error;
      }
      this.#pending = null;
      this.#tokenStore.notifyCommittedAuthorizationChange(pending.deviceId);
      return;
    }
    this.#tokenStore.deleteDevice(pending.deviceId);
    this.#persist(this.#outstanding, null);
  }

  #forgetPending(pending: Pending): void {
    pending.deleting = true;
    pending.tokenRaw = null;
    pending.deliveryId = null;
    pending.code = "";
    pending.sharedSecret.fill(0);
  }

  mint(input: { tokenClass: TokenClass; rights: RootRights }): {
    qr: {
      v: 1;
      serverId: string;
      url: string;
      fp: string | null;
      pair: string;
      proto: { major: number; minor: number };
      securityEpoch: number;
      ttlSeconds: number;
    };
    expiresAt: string;
  } {
    const url = input.tokenClass === "browser" ? this.#browserUrl : this.#serverInfo.url;
    if (!url) throw new PairingError("Pairing surface unavailable", "NOT_FOUND", 404);
    this.sweep();
    // Minting invalidates any previous outstanding secret and pending device.
    if (this.#pending && !this.#securityStore) {
      this.#deletePending(this.#pending);
    }
    const pair = randomBytes(32).toString("base64url");
    const expiresAt = this.#now() + PAIRING_TTL_MS;
    const outstanding: Outstanding = {
      secretHmac: this.#hmac(pair),
      expiresAt,
      tokenClass: input.tokenClass,
      rights: input.rights,
      attempts: 0,
      nextAttemptAt: 0,
    };
    if (this.#securityStore) {
      this.#securityStore.execute({ type: "pairing.replace", outstanding });
      const previous = this.#pending;
      if (previous) this.#forgetPending(previous);
      this.#pending = null;
      this.#outstanding = outstanding;
      if (previous) this.#tokenStore.notifyCommittedAuthorizationChange(previous.deviceId);
    } else {
      this.#persist(outstanding, null);
      this.#audit?.append({ type: "pairing.mint", outcome: "ok" });
    }
    return {
      qr: {
        v: 1,
        serverId: this.#serverInfo.serverId,
        url,
        fp: input.tokenClass === "browser" ? null : this.#serverInfo.fp,
        pair,
        proto: { major: PROTOCOL_VERSION.major, minor: PROTOCOL_VERSION.minor },
        securityEpoch: this.#tokenStore.securityEpoch(),
        ttlSeconds: 120,
      },
      expiresAt: new Date(expiresAt).toISOString(),
    };
  }

  exchange(input: {
    pairingToken: string;
    deviceName: string;
    ephemeralPublicKeyB64: string;
    expectedClass?: TokenClass;
  }): {
    status: "pending";
    pendingId: string;
    deviceId: string;
    receipt: string;
    ciphertextB64: string;
  } {
    this.sweep();
    const outstanding = this.#outstanding;
    const expectedClass = input.expectedClass ?? "apk";
    const srcClass = expectedClass === "browser" ? "serve" : "direct";
    const now = this.#now();
    if (!outstanding || outstanding.tokenClass !== expectedClass || outstanding.attempts >= MAX_PAIRING_ATTEMPTS) {
      this.#audit?.recordExchangeDenial(srcClass, "credentials", now);
      throw invalidPairing();
    }

    if (outstanding.nextAttemptAt > now) {
      this.#audit?.recordExchangeDenial(srcClass, "backoff", now);
      throw rateLimited(outstanding.nextAttemptAt - now);
    }

    if (!this.#hmacEqual(this.#hmac(input.pairingToken), outstanding.secretHmac)) {
      const attempts = outstanding.attempts + 1;
      const nextAttemptAt = now + Math.min(2 ** (attempts - 1), 32) * 1000;
      if (this.#securityStore) {
        this.#securityStore.execute({ type: "pairing.attempt", secretHmac: outstanding.secretHmac,
          attempts, nextAttemptAt: Math.min(nextAttemptAt, outstanding.expiresAt) });
      } else {
        this.#persist(attempts >= MAX_PAIRING_ATTEMPTS ? null : { ...outstanding, attempts, nextAttemptAt }, null);
      }
      this.#audit?.recordExchangeDenial(srcClass, "credentials", now);
      throw invalidPairing();
    }

    // Atomic consume: clear the outstanding secret before any await/yield point
    // (this method is fully synchronous, so no race can reuse it).
    if (!this.#securityStore) this.#persist(null, null);

    let encapsulated: ReturnType<typeof encapsulateForPublicKey>;
    try {
      encapsulated = encapsulateForPublicKey(input.ephemeralPublicKeyB64);
    } catch {
      if (this.#securityStore) {
        this.#securityStore.execute({ type: "pairing.cancelOutstanding", secretHmac: outstanding.secretHmac });
        this.#outstanding = null;
      }
      this.#audit?.recordExchangeDenial(srcClass, "key", now);
      throw invalidPairing();
    }

    const sharedSecret = Buffer.from(encapsulated.sharedSecretB64, "base64url");
    const tokenExpiresAt = new Date(
      this.#now() + (outstanding.tokenClass === "browser" ? BROWSER_TTL_MS : APK_TTL_MS),
    ).toISOString();
    const deviceInput = {
      name: sanitizeName(input.deviceName),
      tokenClass: outstanding.tokenClass,
      rights: outstanding.rights,
      expiresAt: tokenExpiresAt,
    };
    const prepared = this.#securityStore ? this.#tokenStore.preparePendingDevice(deviceInput, this.#now()) : null;
    const { deviceId } = prepared ?? this.#tokenStore.createPendingDevice(deviceInput);
    const receipt = randomBytes(32).toString("base64url");
    const pending: Pending = {
      pendingId: randomUUID(),
      deviceId,
      tokenClass: outstanding.tokenClass,
      receiptHmac: this.#hmac(receipt),
      sharedSecret,
      code: deriveCorrelationCode(sharedSecret),
      expiresAt: this.#now() + PENDING_TTL_MS,
      deliveryId: null,
      deliveryExpiresAt: null,
      tokenRaw: null,
      ackAttempts: 0,
      statusPolls: [],
      deleting: false,
    };
    try {
      if (this.#securityStore) {
        this.#securityStore.execute({ type: "pairing.consume", secretHmac: outstanding.secretHmac,
          device: prepared!, pending: { pendingId: pending.pendingId, deviceId,
            receiptHmac: pending.receiptHmac, expiresAt: pending.expiresAt, deliveryExpiresAt: null } });
        this.#outstanding = null;
        this.#pending = pending;
      } else {
        this.#persist(null, pending);
      }
    } catch (error) {
      sharedSecret.fill(0);
      if (!this.#securityStore) this.#tokenStore.deleteDevice(deviceId);
      throw error;
    }
    if (!this.#securityStore) this.#audit?.append({ type: "pairing.exchange", deviceId, outcome: "ok" });
    return {
      status: "pending",
      pendingId: pending.pendingId,
      deviceId,
      receipt,
      ciphertextB64: encapsulated.ciphertextB64,
    };
  }

  #findPendingByReceipt(receiptRaw: string, expectedClass: TokenClass): Pending {
    this.sweep();
    const pending = this.#pending;
    if (!pending || pending.deleting || pending.tokenClass !== expectedClass ||
        !this.#hmacEqual(this.#hmac(receiptRaw), pending.receiptHmac)) {
      throw invalidPairing();
    }
    return pending;
  }

  pendingCode(deviceId: string): string {
    this.sweep();
    if (!this.#pending || this.#pending.deviceId !== deviceId || this.#pending.deliveryExpiresAt !== null) {
      throw new PairingError("pending device not found", "NOT_FOUND", 404);
    }
    return this.#pending.code;
  }

  approvePending(deviceId: string, phoneCode: unknown): void {
    if (typeof phoneCode !== "string" || phoneCode.length !== 6 || !/^[0-9]{6}$/.test(phoneCode)) {
      throw new PairingError("Enter the six-digit code shown on the phone", "VALIDATION", 400);
    }
    this.sweep();
    const pending = this.#pending;
    if (!pending || pending.deviceId !== deviceId || pending.deliveryExpiresAt !== null) {
      throw new PairingError("pending device not found", "NOT_FOUND", 404);
    }
    if (!timingSafeEqual(Buffer.from(phoneCode), Buffer.from(pending.code))) {
      this.#audit?.append({ type: "pairing.approve", deviceId, outcome: "denied" });
      throw new PairingError("Phone code does not match", "FORBIDDEN", 403);
    }
    if (this.#securityStore) {
      const deadline = this.#now() + DELIVERY_WINDOW_MS;
      const { token } = this.#tokenStore.approveDevice(deviceId, deadline);
      pending.deliveryExpiresAt = deadline;
      pending.tokenRaw = token;
      return;
    }
    const intentId = randomUUID();
    this.#audit?.appendIntent(intentId, { type: "pairing.approve", deviceId });
    let token: string;
    pending.deliveryExpiresAt = this.#now() + DELIVERY_WINDOW_MS;
    try {
      ({ token } = this.#tokenStore.approveDevice(deviceId));
    } catch (error) {
      pending.deliveryExpiresAt = null;
      try {
        this.#audit?.appendOutcome(intentId, "aborted");
      } catch { /* Preserve the approval failure; pending stays approvable. */ }
      throw error;
    }
    try {
      this.#audit?.appendOutcome(intentId, "ok");
    } catch (error) {
      // Approval committed, but unaudited delivery must burn and require re-pairing.
      try {
        this.#deletePending(pending);
      } catch { /* Preserve the audit failure; sweep/restart retries deletion. */ }
      throw error;
    }
    pending.tokenRaw = token;
  }

  denyPending(deviceId: string): void {
    this.sweep();
    const pending = this.#pending;
    if (!pending || pending.deviceId !== deviceId) {
      throw new PairingError("pending device not found", "NOT_FOUND", 404);
    }
    if (this.#securityStore) {
      this.#securityStore.execute({ type: "pairing.deny", pendingId: pending.pendingId });
      this.#forgetPending(pending);
      this.#pending = null;
      this.#tokenStore.notifyCommittedAuthorizationChange(deviceId);
      return;
    }
    // Durable intent before deletion (SECURITY §8.2): if this append fails the
    // pending device is left untouched, so the deny fails closed.
    const intentId = randomUUID();
    this.#audit?.appendIntent(intentId, { type: "pairing.deny", deviceId });
    try {
      this.#deletePending(pending);
    } catch (error) {
      // A later delete step can fail after the token record is already gone;
      // the outcome must reflect that committed deletion, not assume abort.
      let outcome = "aborted";
      try {
        if (!this.#tokenStore.listDevices().some((device) => device.deviceId === deviceId)) {
          outcome = "denied";
        }
      } catch { /* Fall back to aborted below. */ }
      try {
        this.#audit?.appendOutcome(intentId, outcome);
      } catch { /* Preserve the deletion failure. */ }
      throw error;
    }
    this.#audit?.appendOutcome(intentId, "denied");
  }

  status(receiptRaw: string, expectedClass: TokenClass = "apk"):
    | { status: "pending" }
    | { status: "approved"; deliveryId: string; token: string } {
    const pending = this.#findPendingByReceipt(receiptRaw, expectedClass);
    const now = this.#now();
    pending.statusPolls = pending.statusPolls.filter((time) => time + STATUS_WINDOW_MS > now);
    if (pending.statusPolls.length >= MAX_STATUS_POLLS) {
      throw rateLimited(pending.statusPolls[0] + STATUS_WINDOW_MS - now);
    }
    pending.statusPolls.push(now);
    if (pending.tokenRaw === null) {
      return { status: "pending" };
    }
    if (this.#securityStore && !this.#securityStore.readDelivery(pending.pendingId, this.#hmac(receiptRaw))) {
      throw invalidPairing();
    }
    pending.deliveryId ??= randomUUID();
    return {
      status: "approved",
      deliveryId: pending.deliveryId,
      token: pending.tokenRaw,
    };
  }

  ack(receiptRaw: string, deliveryId: string, expectedClass: TokenClass = "apk"): { status: "acked" } {
    const pending = this.#findPendingByReceipt(receiptRaw, expectedClass);
    if (this.#securityStore && !this.#securityStore.readDelivery(pending.pendingId, this.#hmac(receiptRaw))) {
      throw invalidPairing();
    }
    if (pending.deliveryId === null || pending.deliveryId !== deliveryId) {
      pending.ackAttempts++;
      if (pending.ackAttempts >= MAX_ACK_ATTEMPTS) this.#deletePending(pending);
      this.#audit?.append({ type: "pairing.ack", deviceId: pending.deviceId, outcome: "denied" });
      throw invalidPairing();
    }
    const deviceId = pending.deviceId;
    if (this.#securityStore) {
      this.#securityStore.execute({ type: "pairing.ack", pendingId: pending.pendingId, receiptHmac: this.#hmac(receiptRaw) });
      this.#forgetPending(pending);
      this.#pending = null;
      return { status: "acked" };
    }
    this.#persist(this.#outstanding, null);
    pending.sharedSecret.fill(0);
    this.#audit?.append({ type: "pairing.ack", deviceId, outcome: "ok" });
    return { status: "acked" };
  }
}
