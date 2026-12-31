import { existsSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { hash, verify } from "@node-rs/argon2";

export class AdminError extends Error {
  constructor(
    message: string,
    public readonly code: string,
    public readonly statusCode: number = 500,
  ) {
    super(message);
    this.name = "AdminError";
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

interface AdminRecordFile {
  hash?: string | null;
  createdAt?: string | null;
  failedAttempts?: number;
  lockoutCount?: number;
  lockedUntil?: string;
  updatedAt?: string;
}

export interface VerifyResult {
  ok: boolean;
  locked?: boolean;
  retryAfterMs?: number;
  reason?: string;
}

// OWASP-grade Argon2id parameters (docs/SECURITY.md §5.1). The @node-rs/argon2
// default algorithm is Argon2id (verified: hashes start with $argon2id$).
const ARGON2_OPTS = { memoryCost: 65_536, timeCost: 3, parallelism: 4 } as const;
const MIN_PASSWORD_LENGTH = 12;
const MAX_FAILURES_BEFORE_LOCKOUT = 5;
const BASE_LOCKOUT_MS = 15 * 60 * 1000;
const MAX_LOCKOUT_MS = 4 * 60 * 60 * 1000;

/**
 * Admin credential store (state/admin.json): Argon2id enrollment, shared
 * login/step-up verification, and persisted lockout. One failure counter is
 * shared by login and step-up (docs/SECURITY.md §5.1).
 */
export class AdminAuth {
  #stateDir: string;
  #now: () => number;
  #verificationQueue = Promise.resolve();

  constructor(opts: { stateDir: string; now?: () => number }) {
    this.#stateDir = opts.stateDir;
    this.#now = opts.now ?? (() => Date.now());
  }

  #path(): string {
    return join(this.#stateDir, "admin.json");
  }

  #load(): AdminRecordFile {
    const path = this.#path();
    if (!existsSync(path)) return {};
    try {
      return JSON.parse(readFileSync(path, "utf8")) as AdminRecordFile;
    } catch {
      return {};
    }
  }

  #save(record: AdminRecordFile): void {
    const path = this.#path();
    const tmp = `${path}.tmp`;
    writeFileSync(tmp, JSON.stringify(record, null, 2));
    renameSync(tmp, path);
  }

  isEnrolled(): boolean {
    const hashValue = this.#load().hash;
    return typeof hashValue === "string" && hashValue.length > 0;
  }

  async enroll(password: string): Promise<void> {
    if (password.length < MIN_PASSWORD_LENGTH) {
      throw new AdminError(
        `password must be at least ${MIN_PASSWORD_LENGTH} characters`,
        "VALIDATION",
        400,
      );
    }
    if (this.isEnrolled()) {
      throw new AdminError("admin already enrolled", "ADMIN_EXISTS", 409);
    }
    const hashed = await hash(password, ARGON2_OPTS);
    this.#save({
      hash: hashed,
      createdAt: new Date(this.#now()).toISOString(),
      updatedAt: new Date(this.#now()).toISOString(),
      failedAttempts: 0,
      lockoutCount: 0,
    });
  }

  /** Offline reset (server stopped, state lock held — docs/SECURITY.md §5.1b). */
  async resetPassword(password: string): Promise<void> {
    if (password.length < MIN_PASSWORD_LENGTH) {
      throw new AdminError(
        `password must be at least ${MIN_PASSWORD_LENGTH} characters`,
        "VALIDATION",
        400,
      );
    }
    const hashed = await hash(password, ARGON2_OPTS);
    this.#save({
      hash: hashed,
      createdAt: this.#load().createdAt ?? new Date(this.#now()).toISOString(),
      updatedAt: new Date(this.#now()).toISOString(),
      failedAttempts: 0,
      lockoutCount: 0,
    });
  }

  isLocked(): boolean {
    const lockedUntil = this.#load().lockedUntil;
    return typeof lockedUntil === "string" && Date.parse(lockedUntil) > this.#now();
  }

  /** Shared by admin login and step-up. Failures count toward one lockout. */
  verifyPassword(password: string): Promise<VerifyResult> {
    // Keep the persisted read, Argon2 verification, and update in one ordered operation.
    const result = this.#verificationQueue.then(() => this.#verifyPassword(password));
    this.#verificationQueue = result.then(() => undefined, () => undefined);
    return result;
  }

  async #verifyPassword(password: string): Promise<VerifyResult> {
    const record = this.#load();
    if (typeof record.hash !== "string" || record.hash.length === 0) {
      return { ok: false, reason: "not_enrolled" };
    }
    if (record.lockedUntil && Date.parse(record.lockedUntil) > this.#now()) {
      return {
        ok: false,
        locked: true,
        retryAfterMs: Date.parse(record.lockedUntil) - this.#now(),
        reason: "locked",
      };
    }

    let ok = false;
    try {
      ok = await verify(record.hash, password);
    } catch {
      ok = false;
    }

    if (ok) {
      record.failedAttempts = 0;
      record.lockoutCount = 0;
      delete record.lockedUntil;
      record.updatedAt = new Date(this.#now()).toISOString();
      this.#save(record);
      return { ok: true };
    }

    const failures = (record.failedAttempts ?? 0) + 1;
    record.failedAttempts = failures;
    record.updatedAt = new Date(this.#now()).toISOString();
    if (failures >= MAX_FAILURES_BEFORE_LOCKOUT) {
      const count = (record.lockoutCount ?? 0) + 1;
      record.lockoutCount = count;
      const lockMs = Math.min(BASE_LOCKOUT_MS * 2 ** (count - 1), MAX_LOCKOUT_MS);
      record.lockedUntil = new Date(this.#now() + lockMs).toISOString();
      record.failedAttempts = 0;
      this.#save(record);
      return { ok: false, locked: true, retryAfterMs: lockMs, reason: "locked" };
    }
    this.#save(record);
    return { ok: false, reason: "invalid_credentials" };
  }
}
