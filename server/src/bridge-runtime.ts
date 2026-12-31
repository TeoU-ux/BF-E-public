import { createHash, randomBytes } from "node:crypto";
import type { FastifyInstance } from "fastify";
import { WebSocket, WebSocketServer, type VerifyClientCallbackSync } from "ws";
import { BridgeHub, MAX_FRAME_BYTES, type BridgeTicketIdentity } from "./bridge-hub.js";
import type { DeviceTokenStore } from "./device-tokens.js";
import { RootWatcher } from "./root-watcher.js";
import type { RootsStore } from "./roots-store.js";

export class RateLimitError extends Error {
  readonly code = "RATE_LIMITED";
  readonly statusCode = 429;
  constructor() { super("Rate limited"); }
}

export class MinuteLimits {
  #buckets = new Map<string, number[]>();
  constructor(private now: () => number = Date.now) {}

  take(key: string, limit: number): void {
    const now = this.now();
    const times = (this.#buckets.get(key) ?? []).filter((t) => t > now - 60_000);
    if (times.length >= limit) throw new RateLimitError();
    if (!times.length && this.#buckets.size >= 4096) {
      for (const [k, hits] of this.#buckets) {
        if (hits[hits.length - 1] <= now - 60_000) this.#buckets.delete(k);
      }
      if (this.#buckets.size >= 4096) throw new RateLimitError();
    }
    times.push(now);
    this.#buckets.set(key, times);
  }
}

export const digest = (data: string | Buffer) => createHash("sha256").update(data).digest("hex");

export class TicketStore {
  #tickets = new Map<string, { identity: BridgeTicketIdentity; expires: number }>();
  #limits: MinuteLimits;
  constructor(private now: () => number = Date.now) {
    this.#limits = new MinuteLimits(now);
  }
  mint(identity: BridgeTicketIdentity): string {
    this.#limits.take(identity.deviceId, 30);
    const now = this.now();
    for (const [key, record] of this.#tickets) {
      if (record.expires <= now) this.#tickets.delete(key);
    }
    const raw = randomBytes(32).toString("base64url");
    this.#tickets.set(digest(raw), { identity: structuredClone(identity), expires: now + 60_000 });
    return raw;
  }
  consumeTicket(raw: string): BridgeTicketIdentity | null {
    const key = digest(raw);
    const record = this.#tickets.get(key);
    this.#tickets.delete(key);
    return record && record.expires > this.now() ? record.identity : null;
  }
  invalidate(deviceId: string | null): void {
    for (const [key, record] of this.#tickets) {
      if (!deviceId || record.identity.deviceId === deviceId) this.#tickets.delete(key);
    }
  }
}

export function createBridge(tokens: DeviceTokenStore, roots: RootsStore, bootId: string, viewCap = 5_242_880) {
  if (tokens.securityStore !== roots.securityStore) throw new Error("BF&E bridge authority composition refused.");
  tokens.securityStore?.snapshot();
  const tickets = new TicketStore();
  const watcher: RootWatcher = new RootWatcher(roots.guard, (event) => hub.publishEvent(event));
  const reads = new MinuteLimits();
  const hub: BridgeHub = new BridgeHub({
    bootId,
    consumeTicket: (raw) => tickets.consumeTicket(raw),
    validateIdentity: (identity) => {
      const active = tokens.getActiveDevice(identity.deviceId);
      return active?.tokenClass === identity.tokenClass &&
        tokens.securityEpoch() === identity.securityEpoch && tokens.rightsEpoch() === identity.rightsEpoch &&
        identity.rootIds.every((id) => active.rights[id]?.read === true);
    },
    onRootsChanged: (ids) => watcher.setRoots(roots.list().filter((root) => ids.includes(root.id))),
    onSync: ({ identity }, files) => {
      // Re-read through the same bounded handle path as previews. Never send
      // disk paths, contents or the reason a previously open file disappeared.
      return files.filter(({ rootId, path, hash }) => {
        const root = roots.getById(rootId);
        if (!root || !hash) return true;
        try {
          reads.take(identity.deviceId, 120);
          return digest(roots.guard.openVerifiedRead(root, path, viewCap).content) !== hash;
        } catch {
          return true;
        }
      }).map(({ rootId, path }) => ({ rootId, path, reason: "changed" }));
    },
  });
  return {
    hub, tickets, bootId, reads, tokenStore: tokens, rootsStore: roots,
    invalidate(id: string | null) {
      tickets.invalidate(id);
      if (id === null) hub.closeAllForRightsChange();
      else hub.closeDevice(id, 4401);
    },
    close() {
      hub.close();
      watcher.close();
      tickets.invalidate(null);
    },
  };
}

export function attachBridge(
  app: FastifyInstance,
  bridge: ReturnType<typeof createBridge>,
  accepts: (host?: string, origin?: string) => boolean,
  credentialClass: BridgeTicketIdentity["tokenClass"] | undefined,
) {
  const wss = new WebSocketServer({
    server: app.server, path: "/bridge", perMessageDeflate: false, maxPayload: MAX_FRAME_BYTES,
    verifyClient: (({ req }) => accepts(req.headers.host, req.headers.origin) &&
      /^\/bridge\?ticket=[a-zA-Z0-9_-]{43}$/.test(req.url ?? "")) satisfies VerifyClientCallbackSync,
  });
  // ws re-emits the HTTP bind error before Fastify can reject listen() and unwind startup.
  wss.on("error", (error) => {
    if (app.server.listening) throw error;
  });
  wss.on("connection", (ws, req) => {
    ws.on("error", () => ws.terminate());
    const ticket = req.url!.slice("/bridge?ticket=".length);
    bridge.hub.attach({
      sendText: (text) => {
        if (ws.bufferedAmount > 4 * MAX_FRAME_BYTES || Buffer.byteLength(text) > MAX_FRAME_BYTES) {
          ws.terminate();
          throw new Error("Bridge queue full");
        }
        ws.send(text);
      },
      close: (code, reason) => ws.close(code, reason),
      onMessage: (handler) => ws.on("message", (data, binary) => {
        if (binary || !Buffer.isBuffer(data)) return ws.close(1003, "Text only");
        void handler(data);
      }),
      onPong: (handler) => ws.on("pong", handler),
      onClose: (handler) => ws.on("close", handler),
    }, ticket, credentialClass);
  });
  const ping = setInterval(() => {
    for (const ws of wss.clients) if (ws.readyState === WebSocket.OPEN) ws.ping();
  }, 20_000).unref();
  const reap = setInterval(() => {
    bridge.hub.revalidate();
    bridge.hub.reapExpired();
  }, 1000).unref();
  app.addHook("preClose", async () => {
    clearInterval(ping);
    clearInterval(reap);
    bridge.close();
    for (const ws of wss.clients) ws.terminate();
    wss.close();
  });
}
