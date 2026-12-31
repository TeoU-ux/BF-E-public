import { PROTOCOL_VERSION, SUPPORTED_MAJORS, type ErrorCode } from "@bfe/protocol";
import { splitRequestedPath } from "./pathguard.js";

/**
 * BridgeHub core (docs/PROTOCOL.md §Bridge WebSocket) — transport-agnostic.
 * The transport adapts the real socket to BridgeConnection and drives heartbeats.
 *
 * Decisions where PROTOCOL.md leaves room (smallest defensible):
 * - Ticket is consumed synchronously at attach() (failed hello burns it, per
 *   spec); identity comes only from the ticket record, never hello fields.
 * - `ping` is answered with `{type:"pong"}` (PROTOCOL names no pong frame).
 * - All inbound frames count toward the 60/min/socket control limit.
 * - Unknown types (incl. reserved `execute.*`) -> VALIDATION unless a handler
 *   is registered in options.handlers (mini dispatch; reply object is sent).
 * - Handler/sync exceptions collapse to generic INTERNAL (no detail leak).
 */
export const MAX_FRAME_BYTES = 64 * 1024;
export const MAX_CONTROL_FRAMES_PER_MINUTE = 60;
export const MAX_SOCKETS_PER_DEVICE = 2;
export const MAX_SOCKET_AGE_MS = 3_600_000;
export const REAP_AFTER_MS = 90_000;
const MAX_SYNC_FILES = 16;

export const CLOSE_AUTH = 4401;
export const CLOSE_RIGHTS_CHANGED = 4410;
export const CLOSE_TOO_LARGE = 4413;
export const CLOSE_VERSION_MISMATCH = 4426;
export const CLOSE_RATE_LIMITED = 4429;
export const CLOSE_REAP_TIMEOUT = 4408;

export interface BridgeConnection {
  sendText(text: string): void;
  close(code?: number, reason?: string): void;
  onMessage(handler: (data: string | Uint8Array) => void | Promise<void>): void;
  onClose(handler: () => void): void;
  onPong?(handler: () => void): void;
}

export interface BridgeTicketIdentity {
  deviceId: string;
  tokenClass: "apk" | "browser";
  rightsEpoch: number;
  securityEpoch: number;
  rootIds: readonly string[];
}

export interface BridgeContext {
  identity: BridgeTicketIdentity;
  welcomed: boolean;
}

export interface BridgeOpenFile {
  rootId: string;
  path: string;
  hash?: string;
}

export interface BridgeStaleFile {
  rootId: string;
  path: string;
  reason?: string;
}

export interface BridgeEvent {
  event: string;
  rootId: string;
  path: string;
  kind: string;
}

export type BridgeFrameHandler = (
  ctx: BridgeContext,
  frame: Record<string, unknown>,
) => Record<string, unknown> | null | undefined | Promise<Record<string, unknown> | null | undefined>;

export interface BridgeHubOptions {
  /** Synchronous (tickets are in-memory per PROTOCOL). null => reject. */
  consumeTicket: (ticket: string) => BridgeTicketIdentity | null;
  /** Recheck epochs/revocation; false closes the socket with 4401. */
  validateIdentity?: (identity: BridgeTicketIdentity) => boolean;
  onRootsChanged?: (ids: string[]) => void;
  onSync?: (ctx: BridgeContext, openFiles: BridgeOpenFile[]) => BridgeStaleFile[] | Promise<BridgeStaleFile[]>;
  handlers?: Record<string, BridgeFrameHandler>;
  bootId?: string;
  appVersion?: string;
  protocolVersion?: { major: number; minor: number };
  now?: () => number;
  maxFrameBytes?: number;
  maxControlFramesPerMinute?: number;
  maxSocketsPerDevice?: number;
  maxSocketAgeMs?: number;
  reapAfterMs?: number;
  /** If set, an unref'd interval calls reapExpired(); close() stops it. */
  reapIntervalMs?: number;
}

export class BridgeHubError extends Error {
  constructor(
    public readonly code: ErrorCode,
    message = "Bridge error",
  ) {
    super(message);
    this.name = "BridgeHubError";
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

interface SocketState {
  conn: BridgeConnection;
  identity: BridgeTicketIdentity;
  welcomed: boolean;
  seq: number;
  connectedAt: number;
  lastSeenAt: number;
  controlTimes: number[];
  closed: boolean;
}

const ERROR_MESSAGES: Partial<Record<ErrorCode, string>> = {
  AUTH_REQUIRED: "Authentication required",
  VALIDATION: "Invalid frame",
  TOO_LARGE: "Frame too large",
  VERSION_MISMATCH: "Unsupported protocol version",
  RATE_LIMITED: "Rate limited",
  INTERNAL: "Internal error",
};

export class BridgeHub {
  #opts: Required<
    Pick<
      BridgeHubOptions,
      | "bootId"
      | "appVersion"
      | "protocolVersion"
      | "now"
      | "maxFrameBytes"
      | "maxControlFramesPerMinute"
      | "maxSocketsPerDevice"
      | "maxSocketAgeMs"
      | "reapAfterMs"
    >
  > &
    BridgeHubOptions;
  #sockets = new Set<SocketState>();
  #timer: ReturnType<typeof setInterval> | undefined;

  constructor(opts: BridgeHubOptions) {
    this.#opts = {
      appVersion: "0.1.0",
      protocolVersion: PROTOCOL_VERSION,
      bootId: "unknown",
      now: () => Date.now(),
      maxFrameBytes: MAX_FRAME_BYTES,
      maxControlFramesPerMinute: MAX_CONTROL_FRAMES_PER_MINUTE,
      maxSocketsPerDevice: MAX_SOCKETS_PER_DEVICE,
      maxSocketAgeMs: MAX_SOCKET_AGE_MS,
      reapAfterMs: REAP_AFTER_MS,
      ...opts,
    };
    if (opts.reapIntervalMs) {
      this.#timer = setInterval(() => this.reapExpired(), opts.reapIntervalMs);
      this.#timer.unref?.();
    }
  }

  connectionCount(): number {
    return this.#sockets.size;
  }

  activeRootIds(): string[] {
    const ids = new Set<string>();
    for (const s of this.#sockets) {
      if (s.welcomed) for (const id of s.identity.rootIds) ids.add(id);
    }
    return [...ids];
  }

  /** Consume ticket atomically, enforce ≤N sockets/device, register handlers. */
  attach(conn: BridgeConnection, ticket: string, credentialClass?: BridgeTicketIdentity["tokenClass"]): boolean {
    const identity = ticket ? this.#opts.consumeTicket(ticket) : null;
    if (!identity || !identity.deviceId || (credentialClass !== undefined && identity.tokenClass !== credentialClass)) {
      conn.close(CLOSE_AUTH, "unauthorized");
      return false;
    }
    if (this.#opts.validateIdentity && !safeValidate(this.#opts.validateIdentity, identity)) {
      conn.close(CLOSE_AUTH, "unauthorized");
      return false;
    }
    const forDevice = [...this.#sockets].filter((s) => s.identity.deviceId === identity.deviceId);
    if (forDevice.length >= this.#opts.maxSocketsPerDevice) {
      this.#send(conn, { type: "error", code: "RATE_LIMITED", message: "Too many sockets" });
      conn.close(CLOSE_RATE_LIMITED, "too many sockets");
      return false;
    }
    const now = this.#opts.now();
    const state: SocketState = {
      conn,
      identity,
      welcomed: false,
      seq: 0,
      connectedAt: now,
      lastSeenAt: now,
      controlTimes: [],
      closed: false,
    };
    this.#sockets.add(state);
    conn.onMessage((data) => this.#onMessage(state, data));
    conn.onClose(() => this.#drop(state));
    conn.onPong?.(() => {
      if (this.#isLive(state) && state.welcomed) state.lastSeenAt = this.#opts.now();
    });
    return true;
  }

  /** Server-side watcher events, filtered to each device's authorized roots. */
  publishEvent(evt: BridgeEvent): number {
    let delivered = 0;
    for (const s of [...this.#sockets]) {
      if (!s.welcomed || !s.identity.rootIds.includes(evt.rootId)) continue;
      const frame = {
        type: "event",
        seq: ++s.seq,
        bootId: this.#opts.bootId,
        event: evt.event,
        rootId: evt.rootId,
        path: evt.path,
        kind: evt.kind,
      };
      if (this.#sendState(s, frame)) delivered += 1;
    }
    return delivered;
  }

  closeDevice(deviceId: string, code = CLOSE_AUTH, reason = ""): void {
    for (const s of [...this.#sockets]) {
      if (s.identity.deviceId === deviceId) this.#closeSocket(s, code, reason);
    }
  }

  closeAllForRightsChange(): void {
    for (const s of [...this.#sockets]) this.#closeSocket(s, CLOSE_RIGHTS_CHANGED);
  }

  revalidate(): void {
    for (const s of [...this.#sockets]) this.#isLive(s);
  }

  reapExpired(): void {
    this.revalidate();
  }

  close(): void {
    if (this.#timer) clearInterval(this.#timer);
    this.#timer = undefined;
    for (const s of [...this.#sockets]) this.#closeSocket(s, 1001, "server shutdown");
  }

  #isLive(state: SocketState): boolean {
    if (state.closed) return false;
    if (this.#opts.validateIdentity && !safeValidate(this.#opts.validateIdentity, state.identity)) {
      this.#closeSocket(state, CLOSE_AUTH);
      return false;
    }
    const now = this.#opts.now();
    if (now - state.connectedAt >= this.#opts.maxSocketAgeMs || now - state.lastSeenAt >= this.#opts.reapAfterMs) {
      this.#closeSocket(state, CLOSE_REAP_TIMEOUT, "timeout");
      return false;
    }
    return true;
  }

  async #onMessage(state: SocketState, data: string | Uint8Array): Promise<void> {
    if (!this.#isLive(state)) return;
    try {
      const bytes = typeof data === "string" ? Buffer.byteLength(data, "utf8") : data.byteLength;
      if (bytes > this.#opts.maxFrameBytes) {
        this.#fail(state, "TOO_LARGE", CLOSE_TOO_LARGE);
        return;
      }
      // Control-frame rate limit: sliding 60s window, counts every inbound frame.
      const now = this.#opts.now();
      state.lastSeenAt = now;
      state.controlTimes = state.controlTimes.filter((t) => now - t < 60_000);
      state.controlTimes.push(now);
      if (state.controlTimes.length > this.#opts.maxControlFramesPerMinute) {
        this.#fail(state, "RATE_LIMITED", CLOSE_RATE_LIMITED);
        return;
      }
      let frame: Record<string, unknown>;
      try {
        const parsed: unknown = JSON.parse(typeof data === "string" ? data : new TextDecoder("utf-8", { fatal: true }).decode(data));
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) throw new Error("shape");
        frame = parsed as Record<string, unknown>;
      } catch {
        if (!state.welcomed) this.#fail(state, "VALIDATION", CLOSE_AUTH);
        else this.#sendState(state, { type: "error", code: "VALIDATION", message: ERROR_MESSAGES.VALIDATION });
        return;
      }
      const type = typeof frame.type === "string" ? frame.type : "";
      if (!state.welcomed) {
        if (type !== "hello") {
          this.#fail(state, "AUTH_REQUIRED", CLOSE_AUTH);
          return;
        }
        this.#handleHello(state, frame);
        return;
      }
      switch (type) {
        case "hello":
          this.#sendState(state, { type: "error", code: "VALIDATION", message: "Already welcomed" });
          return;
        case "ping":
          this.#sendState(state, { type: "pong" });
          return;
        case "sync":
          await this.#handleSync(state, frame);
          return;
        default: {
          const handlers = this.#opts.handlers;
          if (!handlers || !Object.hasOwn(handlers, type)) {
            this.#sendState(state, { type: "error", code: "VALIDATION", message: ERROR_MESSAGES.VALIDATION });
            return;
          }
          const reply = await handlers[type](this.#ctx(state), frame);
          if (reply) this.#sendState(state, reply);
        }
      }
    } catch (err) {
      if (err instanceof BridgeHubError) {
        this.#sendState(state, { type: "error", code: err.code, message: ERROR_MESSAGES[err.code] ?? err.message });
      } else {
        this.#sendState(state, { type: "error", code: "INTERNAL", message: ERROR_MESSAGES.INTERNAL });
      }
    }
  }

  #handleHello(state: SocketState, frame: Record<string, unknown>): void {
    const pv = frame.protocolVersion as { major?: unknown; minor?: unknown } | undefined;
    const major = typeof pv?.major === "number" ? pv.major : NaN;
    const minor = typeof pv?.minor === "number" ? pv.minor : NaN;
    if (!Number.isSafeInteger(major) || !Number.isSafeInteger(minor) ||
        typeof frame.appVersion !== "string" || !frame.appVersion.trim()) {
      this.#fail(state, "VALIDATION", CLOSE_AUTH);
      return;
    }
    if (!(SUPPORTED_MAJORS as readonly number[]).includes(major) ||
        (major === PROTOCOL_VERSION.major && minor < PROTOCOL_VERSION.minor)) {
      this.#fail(state, "VERSION_MISMATCH", CLOSE_VERSION_MISMATCH);
      return;
    }
    const sent = this.#sendState(state, {
      type: "welcome",
      protocolVersion: { ...this.#opts.protocolVersion },
      appVersion: this.#opts.appVersion,
      bootId: this.#opts.bootId,
    });
    if (sent && !state.closed) {
      state.welcomed = true;
      this.#notifyRootsChanged();
    }
  }

  async #handleSync(state: SocketState, frame: Record<string, unknown>): Promise<void> {
    if (!Array.isArray(frame.openFiles) || frame.openFiles.length > MAX_SYNC_FILES) {
      throw new BridgeHubError("VALIDATION");
    }
    const authorized = state.identity.rootIds;
    const openFiles: BridgeOpenFile[] = [];
    for (const item of frame.openFiles as Array<Record<string, unknown>>) {
      if (!item || typeof item.rootId !== "string" || !item.rootId ||
          typeof item.path !== "string" || !item.path ||
          (item.hash !== undefined && typeof item.hash !== "string")) {
        throw new BridgeHubError("VALIDATION");
      }
      try {
        splitRequestedPath(item.path);
      } catch {
        throw new BridgeHubError("VALIDATION");
      }
      if (!authorized.includes(item.rootId)) continue;
      openFiles.push({
        rootId: item.rootId,
        path: item.path,
        ...(item.hash !== undefined ? { hash: item.hash } : {}),
      });
    }
    const stale = this.#opts.onSync ? await this.#opts.onSync(this.#ctx(state), openFiles) : [];
    const files = (Array.isArray(stale) ? stale : []).filter(
      (f) => f && typeof f.rootId === "string" && authorized.includes(f.rootId) && typeof f.path === "string",
    );
    this.#sendState(state, { type: "stale", files });
  }

  #ctx(state: SocketState): BridgeContext {
    return { identity: state.identity, welcomed: state.welcomed };
  }

  #fail(state: SocketState, code: ErrorCode, closeCode: number): void {
    this.#sendState(state, { type: "error", code, message: ERROR_MESSAGES[code] });
    this.#closeSocket(state, closeCode);
  }

  #sendState(state: SocketState, frame: unknown): boolean {
    if (!this.#isLive(state)) return false;
    try {
      state.conn.sendText(JSON.stringify(frame));
      return true;
    } catch {
      this.#closeSocket(state, 1011);
      return false;
    }
  }

  #send(conn: BridgeConnection, frame: unknown): void {
    try {
      conn.sendText(JSON.stringify(frame));
    } catch {
      /* closing anyway */
    }
  }

  #closeSocket(state: SocketState, code: number, reason = ""): void {
    if (state.closed) return;
    this.#drop(state);
    try {
      state.conn.close(code, reason);
    } catch {
      /* transport already gone */
    }
  }

  #drop(state: SocketState): void {
    if (state.closed) return;
    state.closed = true;
    this.#sockets.delete(state);
    if (state.welcomed) this.#notifyRootsChanged();
  }

  #notifyRootsChanged(): void {
    try {
      this.#opts.onRootsChanged?.(this.activeRootIds());
    } catch {
      // A watcher failure must never interrupt revocation or shutdown.
      process.emitWarning("Bridge watcher root update failed");
    }
  }
}

function safeValidate(fn: (i: BridgeTicketIdentity) => boolean, identity: BridgeTicketIdentity): boolean {
  try {
    return fn(identity) === true;
  } catch {
    return false;
  }
}
