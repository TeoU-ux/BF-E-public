import { readFileSync } from "node:fs";
import { randomUUID } from "node:crypto";
import Fastify, { type FastifyInstance, type FastifyReply, type FastifyRequest } from "fastify";
import { APK_RIGHTS_HEADER, PROTOCOL_VERSION, SUPPORTED_MAJORS, supportsPairingVersion, type PairingExchangeRequest } from "@bfe/protocol";
import { AuditLog } from "./audit-log.js";
import { attachBridge, digest, MinuteLimits, RateLimitError, type createBridge } from "./bridge-runtime.js";
import { DeviceTokenStore, DeviceTokenError, type DevicePublic, type TokenClass } from "./device-tokens.js";
import { PairingService, PairingError } from "./pairing.js";
import { PathGuard, PathGuardError, type RootConfig } from "./pathguard.js";
import { RootsStore } from "./roots-store.js";

export { TicketStore } from "./bridge-runtime.js";

/**
 * Post-quantum transport: TLS 1.3 only, key exchange restricted to hybrid
 * ML-KEM groups (X25519MLKEM768 / SecP256r1MLKEM768). Classical-only clients
 * are rejected at handshake (proven against OpenSSL s_client, alert 40).
 * Certificate authentication uses the ML-DSA-65 identity (TlsIdentity);
 * Android interop with ML-DSA certs is a Step 9A spike gate.
 */
export const PQ_TLS_GROUPS = "X25519MLKEM768:SecP256r1MLKEM768" as const;
export const PQ_TLS_MIN_VERSION = "TLSv1.3" as const;
export const VIEW_CAP_BYTES = 5_242_880;

export interface BuildAppOptions {
  tlsKeyPath?: string;
  tlsCertPath?: string;
  tokenStore?: DeviceTokenStore;
  bridge?: ReturnType<typeof createBridge>;
  pairingService?: PairingService;
  rootsStore?: RootsStore;
  guard?: PathGuard;
  audit?: AuditLog;
  serverInfo?: { serverId: string; url: string; fp: string | null };
  listenerOrigin?: string;
  credentialClass?: TokenClass;
  viewCapBytes?: number;
}

function sendError(reply: FastifyReply, err: unknown): FastifyReply {
  const status = (err as { statusCode?: unknown })?.statusCode;
  if (status === 403) {
    return reply.code(403).send({ error: { code: "FORBIDDEN", message: "Forbidden" } });
  }
  if (status === 429) reply.header("Retry-After", String(err instanceof PairingError ? err.retryAfterSeconds ?? 60 : 60));
  if (
    err instanceof PairingError ||
    err instanceof PathGuardError ||
    err instanceof DeviceTokenError ||
    err instanceof RateLimitError
  ) {
    if (err.statusCode < 500) {
      return reply.code(err.statusCode).send({ error: { code: err.code, message: err.message } });
    }
  }
  if (typeof status === "number" && status >= 400 && status < 500) {
    const code =
      status === 404 ? "NOT_FOUND" : status === 401 ? "AUTH_REQUIRED" : status === 429 ? "RATE_LIMITED" : status === 413 ? "TOO_LARGE" : "VALIDATION";
    return reply.code(status).send({ error: { code, message: "Request failed" } });
  }
  return reply.code(500).send({ error: { code: "INTERNAL", message: "Internal error" } });
}

function decodeCursor(cursor: string | undefined): number {
  if (!cursor) return 0;
  try {
    const parsed = JSON.parse(Buffer.from(cursor, "base64url").toString("utf8")) as { o?: unknown };
    return typeof parsed.o === "number" && parsed.o >= 0 ? Math.floor(parsed.o) : 0;
  } catch {
    return 0;
  }
}

function encodeCursor(offset: number): string {
  return Buffer.from(JSON.stringify({ o: offset }), "utf8").toString("base64url");
}

/**
 * BF&E API app (docs/PROTOCOL.md). With TLS key/cert paths supplied it serves
 * HTTPS (PQ groups above); without them it serves plain HTTP for tests only.
 * Authenticated routes are registered only when the corresponding services
 * are supplied (health-only mode keeps Phase 0 tests working).
 */
export function buildApp(opts: BuildAppOptions = {}): FastifyInstance {
  const authority = opts.tokenStore?.securityStore;
  if ((opts.rootsStore && opts.rootsStore.securityStore !== authority) ||
      (opts.pairingService && (opts.pairingService.securityStore !== authority ||
        opts.pairingService.tokenStore !== opts.tokenStore)) ||
      (opts.bridge && opts.bridge.tokenStore !== opts.tokenStore) ||
      (opts.bridge && opts.rootsStore && opts.bridge.rootsStore !== opts.rootsStore)) {
    throw new Error("BF&E API authority composition refused.");
  }
  authority?.snapshot();
  const viewCap = opts.viewCapBytes ?? VIEW_CAP_BYTES;
  if (!Number.isSafeInteger(viewCap) || viewCap < 1 || viewCap > VIEW_CAP_BYTES) {
    throw new Error("View cap must be an integer from 1 through 5,242,880 bytes.");
  }
  const serverOptions = { logger: false, requestTimeout: 30_000, connectionTimeout: 30_000 };
  const app: FastifyInstance =
    opts.tlsKeyPath && opts.tlsCertPath
      ? (Fastify({
          ...serverOptions,
          https: {
            key: readFileSync(opts.tlsKeyPath),
            cert: readFileSync(opts.tlsCertPath),
            minVersion: PQ_TLS_MIN_VERSION,
            ecdhCurve: PQ_TLS_GROUPS,
            handshakeTimeout: 10_000,
            headersTimeout: 10_000,
            connectionsCheckingInterval: 1000,
          },
        }) as unknown as FastifyInstance)
      : Fastify(serverOptions);

  app.setErrorHandler((err, _req, reply) => sendError(reply, err));
  app.setNotFoundHandler((_req, reply) => sendError(reply, { statusCode: 404 }));

  const listenerOrigin = opts.listenerOrigin && new URL(opts.listenerOrigin);
  const accepts = (host?: string, origin?: string): boolean => {
    if (listenerOrigin) {
      return host === listenerOrigin.host && (origin === undefined || origin === listenerOrigin.origin);
    }
    const address = app.server.address();
    return !!address && typeof address !== "string" &&
      [`127.0.0.1:${address.port}`, `localhost:${address.port}`, `[::1]:${address.port}`].includes(host ?? "") &&
      (origin === undefined || origin === `http://${host}`);
  };
  if (listenerOrigin) {
    app.addHook("onRequest", async (req, reply) => {
      if (!accepts(req.headers.host, req.headers.origin)) throw new PathGuardError("Forbidden", "FORBIDDEN", 403);
      reply.header("Cache-Control", "no-store");
    });
  }

  const limits = new MinuteLimits();
  app.get("/api/v1/health", async () => {
    limits.take("health", 600);
    return { status: "ok", protocolVersion: PROTOCOL_VERSION };
  });

  const { tokenStore, bridge, pairingService, rootsStore, guard, audit, serverInfo, credentialClass } = opts;
  const bootId = bridge?.bootId ?? randomUUID();
  const reads = bridge?.reads ?? new MinuteLimits();
  let auditAlarmAt = -Infinity;
  const auditRead = (type: string, deviceId: string, rootId?: string, relPath?: string): void => {
    try {
      audit?.append({ type, deviceId, rootId, relPath, outcome: "ok" });
    } catch (error) {
      const now = performance.now();
      if (now - auditAlarmAt >= 60_000) {
        console.error("BF&E audit unavailable: read responses are being refused.");
        auditAlarmAt = now;
      }
      throw error;
    }
  };
  if (bridge) attachBridge(app, bridge, accepts, credentialClass);

  const authenticate = (req: FastifyRequest, reply: FastifyReply): DevicePublic | undefined => {
    if (!tokenStore) {
      reply.code(500).send({ error: { code: "INTERNAL", message: "Internal error" } });
      return undefined;
    }
    const header = req.headers.authorization ?? "";
    const token = header.startsWith("Bearer ") ? header.slice("Bearer ".length) : "";
    if (token) pairingService?.sweep();
    const device = token ? tokenStore.findByToken(token, req.ip) : null;
    if (!device || (credentialClass !== undefined && device.tokenClass !== credentialClass)) {
      limits.take(`auth:${req.ip}`, 60);
      reply.code(401).send({ error: { code: "AUTH_REQUIRED", message: "Authentication required" } });
      return undefined;
    }
    if (device.tokenClass === "apk") reply.header(APK_RIGHTS_HEADER, String(tokenStore.rightsEpoch()));
    return device;
  };

  const requireRoot = (
    device: DevicePublic,
    rootId: string,
    reply: FastifyReply,
  ): RootConfig | undefined => {
    const rights = Object.hasOwn(device.rights, rootId) ? device.rights[rootId] : undefined;
    const root = rights?.read ? rootsStore?.getById(rootId) : undefined;
    if (!root) {
      reply.code(403).send({ error: { code: "FORBIDDEN", message: "Forbidden" } });
      return undefined;
    }
    return root;
  };

  const queryParam = (req: FastifyRequest, name: string): string => {
    const value = (req.query as Record<string, unknown> | undefined)?.[name];
    return typeof value === "string" ? value : "";
  };

  if (tokenStore && rootsStore && guard) {
    app.get("/api/v1/info", async (req, reply) => {
      const device = authenticate(req, reply);
      if (!device) return;
      auditRead("server.info", device.deviceId);
      return reply.code(200).send({
        serverId: serverInfo?.serverId ?? "unknown",
        bootId,
        protocolVersion: PROTOCOL_VERSION,
        supportedMajors: [...SUPPORTED_MAJORS],
        securityEpoch: tokenStore.securityEpoch(),
        appVersion: "0.1.0",
      });
    });

    app.get("/api/v1/roots", async (req, reply) => {
      const device = authenticate(req, reply);
      if (!device) return;
      const roots = rootsStore
        .list()
        .filter((r) => device.rights[r.id]?.read === true)
        .map((r) => ({
          rootId: r.id,
          label: r.label,
          writable: false,
        }));
      auditRead("roots.read", device.deviceId);
      return reply.code(200).send({ roots });
    });

    app.get("/api/v1/list", async (req, reply) => {
      try {
        const device = authenticate(req, reply);
        if (!device) return;
        const root = requireRoot(device, queryParam(req, "rootId"), reply);
        if (!root) return;
        limits.take(`list:${device.deviceId}`, 120);
        const path = queryParam(req, "path");
        const all = guard.listVerified(root, path);
        const offset = decodeCursor(queryParam(req, "cursor") || undefined);
        const page = all.slice(offset, offset + 1000);
        auditRead("directory.read", device.deviceId, root.id, path);
        return reply.code(200).send({
          entries: page.map((e) => ({
            name: e.name,
            type: e.type,
            size: e.size,
            modifiedAt: e.modifiedAt.toISOString(),
          })),
          nextCursor: offset + 1000 < all.length ? encodeCursor(offset + 1000) : null,
        });
      } catch (err) {
        return sendError(reply, err);
      }
    });

    app.get("/api/v1/file", async (req, reply) => {
      try {
        const device = authenticate(req, reply);
        if (!device) return;
        const rootId = queryParam(req, "rootId");
        const root = requireRoot(device, rootId, reply);
        if (!root) return;
        const path = queryParam(req, "path");
        reads.take(device.deviceId, 120);
        const read = guard.openVerifiedRead(root, path, viewCap);
        const { size } = read;
        const bytes = read.content;
        const isUtf16Bom =
          (bytes[0] === 0xff && bytes[1] === 0xfe) || (bytes[0] === 0xfe && bytes[1] === 0xff);
        if (isUtf16Bom) {
          return reply.code(415).send({ error: { code: "UNSUPPORTED_ENCODING", message: "unsupported encoding" } });
        }
        if (bytes.subarray(0, 8192).includes(0)) {
          return reply.code(415).send({ error: { code: "BINARY", message: "binary content" } });
        }
        let text: string;
        try {
          text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
        } catch {
          return reply.code(415).send({ error: { code: "UNSUPPORTED_ENCODING", message: "unsupported encoding" } });
        }
        const bomPresent = text.startsWith("\uFEFF");
        if (bomPresent) text = text.slice(1);
        const hasCrlf = text.includes("\r\n");
        const withoutCrlf = text.replaceAll("\r\n", "");
        const newline = hasCrlf
          ? /[\r\n]/.test(withoutCrlf)
            ? "mixed"
            : "crlf"
          : withoutCrlf.includes("\n")
            ? withoutCrlf.includes("\r") ? "mixed" : "lf"
            : withoutCrlf.includes("\r")
              ? "cr"
              : "none";
        const hash = digest(bytes);
        auditRead("file.read", device.deviceId, rootId, path);
        return reply.code(200).send({
          content: text,
          bomPresent,
          newline,
          encoding: "utf-8",
          size,
          modifiedAt: read.modifiedAt.toISOString(),
          hash,
          editable: false,
        });
      } catch (err) {
        return sendError(reply, err);
      }
    });

    app.get("/api/v1/search", async (req, reply) => {
      try {
        const device = authenticate(req, reply);
        if (!device) return;
        const rootId = queryParam(req, "rootId");
        const root = requireRoot(device, rootId, reply);
        if (!root) return;
        limits.take(`search:${device.deviceId}`, 20);
        const name = queryParam(req, "name");
        if (name.length < 2) {
          return reply.code(400).send({ error: { code: "VALIDATION", message: "name must be at least 2 characters" } });
        }
        const found = guard.searchVerified(root, name);
        const offset = decodeCursor(queryParam(req, "cursor") || undefined);
        const page = found.results.slice(offset, offset + 100);
        auditRead("directory.search", device.deviceId, root.id);
        return reply.code(200).send({
          results: page.map((r) => ({ path: r.path, size: r.size, modifiedAt: r.modifiedAt.toISOString() })),
          nextCursor: offset + page.length < found.results.length ? encodeCursor(offset + page.length) : null,
          partial: found.partial,
          visited: found.visited,
        });
      } catch (err) {
        return sendError(reply, err);
      }
    });

    // Refuse before reading a body until Step 12 proves native confirmation and safe replacement.
    const refuseWrite = async (req: FastifyRequest, reply: FastifyReply) => {
      if (authenticate(req, reply)) throw new PathGuardError("Forbidden", "FORBIDDEN", 403);
      return reply;
    };
    app.put("/api/v1/file", { onRequest: refuseWrite }, refuseWrite);

    if (bridge) {
      app.post("/api/v1/bridge-ticket", async (req, reply) => {
        const device = authenticate(req, reply);
        if (!device) return;
        const rootIds = rootsStore.list().filter((root) => device.rights[root.id]?.read === true).map((root) => root.id);
        if (!rootIds.length) throw new PathGuardError("Forbidden", "FORBIDDEN", 403);
        const ticket = bridge.tickets.mint({
          deviceId: device.deviceId,
          tokenClass: device.tokenClass,
          rightsEpoch: tokenStore.rightsEpoch(),
          securityEpoch: tokenStore.securityEpoch(),
          rootIds,
        });
        return reply.code(200).send({ ticket, expiresInSeconds: 60 });
      });
    }
  }

  if (pairingService) {
    const expectedClass = credentialClass ?? "apk";
    const srcClass = expectedClass === "browser" ? "serve" : "direct";
    app.post("/api/v1/pairing/exchange", {
      bodyLimit: 8192,
      onError: async (_req, _reply, error) => {
        if (error.statusCode === 400 || error.statusCode === 413 || error.statusCode === 415) {
          audit?.recordExchangeDenial(srcClass, "validation");
        }
      },
    }, async (req, reply) => {
      try {
        const body = req.body as Partial<Record<keyof PairingExchangeRequest, unknown>> | undefined;
        if (
          typeof body?.pairingToken !== "string" ||
          typeof body.deviceName !== "string" ||
          typeof body.ephemeralPublicKeyB64 !== "string"
        ) {
          audit?.recordExchangeDenial(srcClass, "validation");
          return reply.code(400).send({ error: { code: "VALIDATION", message: "invalid pairing request" } });
        }
        if (!supportsPairingVersion(body.protocolVersion)) {
          audit?.recordExchangeDenial(srcClass, "version");
          return reply.code(426).send({ error: { code: "VERSION_MISMATCH", message: "Unsupported pairing protocol" } });
        }
        // Only APK clients may omit the class. The listener determines authority.
        const requestedClass = body.tokenClass === undefined ? "apk" : body.tokenClass;
        if (requestedClass !== expectedClass) {
          audit?.recordExchangeDenial(srcClass, "credentials");
          return reply.code(401).send({ error: { code: "PAIRING_INVALID", message: "Invalid pairing credentials" } });
        }
        const result = pairingService.exchange({
          pairingToken: body.pairingToken,
          deviceName: body.deviceName,
          ephemeralPublicKeyB64: body.ephemeralPublicKeyB64,
          expectedClass,
        });
        return reply.code(200).send(result);
      } catch (err) {
        return sendError(reply, err);
      }
    });

    app.get("/api/v1/pairing/status", async (req, reply) => {
      try {
        const receipt = req.headers["x-bfe-receipt"];
        if (typeof receipt !== "string" || receipt.length === 0) {
          return reply.code(401).send({ error: { code: "PAIRING_INVALID", message: "Invalid pairing credentials" } });
        }
        limits.take("pairing-status", 60);
        return reply.code(200).send(pairingService.status(receipt, expectedClass));
      } catch (err) {
        return sendError(reply, err);
      }
    });

    app.post("/api/v1/pairing/ack", { bodyLimit: 1024 }, async (req, reply) => {
      try {
        const receipt = req.headers["x-bfe-receipt"];
        const body = req.body as { deliveryId?: unknown };
        if (typeof receipt !== "string" || typeof body?.deliveryId !== "string") {
          return reply.code(400).send({ error: { code: "VALIDATION", message: "invalid ack request" } });
        }
        return reply.code(200).send(pairingService.ack(receipt, body.deliveryId, expectedClass));
      } catch (err) {
        return sendError(reply, err);
      }
    });
  }

  return app;
}
