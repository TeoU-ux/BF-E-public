import { randomBytes, randomUUID } from "node:crypto";
import Fastify, { type FastifyInstance, type FastifyReply, type FastifyRequest } from "fastify";
import { AdminAuth, AdminError } from "./admin-auth.js";
import { AuditLog } from "./audit-log.js";
import { BridgeHub } from "./bridge-hub.js";
import { DeviceTokenStore, DeviceTokenError, type RootRights } from "./device-tokens.js";
import { PairingService, PairingError } from "./pairing.js";
import { PathGuardError, type RootConfig } from "./pathguard.js";
import { RootsStore } from "./roots-store.js";

interface AdminSession {
  id: string;
  csrf: string;
  createdAt: number;
  lastSeen: number;
  stepUpUntil: number;
}

const IDLE_MS = 15 * 60 * 1000;
const ABSOLUTE_MS = 8 * 60 * 60 * 1000;
const STEP_UP_MS = 5 * 60 * 1000;
const ATTEMPT_WINDOW_MS = 60_000;
const MAX_ATTEMPTS = 10;
const COOKIE_NAME = "bfe_admin";

function adminRoot({ id, canonicalPath, label, writable }: RootConfig) {
  return { id, canonicalPath, label, writable };
}

/**
 * Loopback-only admin listener (docs/SECURITY.md §5.1): exact Host allowlist,
 * Origin rejection, Argon2id login with shared lockout, per-session CSRF token,
 * step-up re-authentication with session rotation, audit-before-response.
 * This app must only ever bind 127.0.0.1 (enforced by the caller in index.ts).
 */
export function buildAdminApp(opts: {
  adminAuth: AdminAuth;
  audit: AuditLog;
  port: number;
  now?: () => number;
  pairingService?: PairingService;
  tokenStore?: DeviceTokenStore;
  rootsStore?: RootsStore;
  hub?: BridgeHub;
}): FastifyInstance {
  const authorities = [
    ...(opts.rootsStore ? [opts.rootsStore.securityStore] : []),
    ...(opts.tokenStore ? [opts.tokenStore.securityStore] : []),
    ...(opts.pairingService ? [opts.pairingService.securityStore] : []),
  ];
  const newFormat = authorities.some((authority) => authority !== undefined);
  if (authorities.some((authority) => authority !== authorities[0]) ||
      (opts.pairingService instanceof PairingService && opts.tokenStore &&
        opts.pairingService.tokenStore !== opts.tokenStore) ||
      (newFormat && (
        (opts.rootsStore && !(opts.rootsStore instanceof RootsStore)) ||
        (opts.tokenStore && !(opts.tokenStore instanceof DeviceTokenStore)) ||
        (opts.pairingService && !(opts.pairingService instanceof PairingService))))) {
    throw new Error("BF&E admin service authorities must match.");
  }
  const now = opts.now ?? (() => Date.now());
  const allowedHosts = new Set([
    `127.0.0.1:${opts.port}`,
    `localhost:${opts.port}`,
    `[::1]:${opts.port}`,
  ]);
  const allowedOrigins = new Set([
    `http://127.0.0.1:${opts.port}`,
    `http://localhost:${opts.port}`,
    `http://[::1]:${opts.port}`,
  ]);
  const sessions = new Map<string, AdminSession>();
  const passwordAttempts: number[] = [];

  const app = Fastify({ logger: false });

  app.setErrorHandler((err, _req, reply) => {
    if (err instanceof AdminError) {
      return reply
        .code(err.statusCode)
        .send({ error: { code: err.code, message: err.message } });
    }
    // Framework 4xx (malformed JSON, validation, 404/405): preserve the status
    // with a generic code/message — never echo parser details, never become 500.
    const status = (err as { statusCode?: unknown }).statusCode;
    if (typeof status === "number" && status >= 400 && status < 500) {
      const code =
        status === 404 ? "NOT_FOUND" : status === 403 ? "FORBIDDEN" : status === 401 ? "AUTH_REQUIRED" : "VALIDATION";
      return reply.code(status).send({ error: { code, message: "Request failed" } });
    }
    return reply
      .code(500)
      .send({ error: { code: "INTERNAL", message: "Internal error" } });
  });

  app.addHook("onRequest", async (req, reply) => {
    const host = (req.headers.host ?? "").toLowerCase();
    if (!allowedHosts.has(host)) {
      return reply.code(403).send({ error: { code: "FORBIDDEN", message: "Forbidden" } });
    }
    const origin = req.headers.origin;
    if (origin !== undefined && !allowedOrigins.has(origin)) {
      return reply.code(403).send({ error: { code: "FORBIDDEN", message: "Forbidden" } });
    }
  });

  const parseCookie = (req: FastifyRequest): string | undefined => {
    const raw = req.headers.cookie;
    if (!raw) return undefined;
    for (const part of raw.split(";")) {
      const [name, ...rest] = part.trim().split("=");
      if (name === COOKIE_NAME) return rest.join("=");
    }
    return undefined;
  };

  const sessionExpired = (session: AdminSession, t: number): boolean =>
    t - session.lastSeen >= IDLE_MS || t - session.createdAt >= ABSOLUTE_MS;

  const getSession = (req: FastifyRequest): AdminSession | undefined => {
    const id = parseCookie(req);
    if (!id) return undefined;
    const session = sessions.get(id);
    if (!session) return undefined;
    const t = now();
    if (sessionExpired(session, t)) {
      sessions.delete(id);
      return undefined;
    }
    session.lastSeen = t;
    return session;
  };

  const issueSession = (reply: FastifyReply, createdAt = now()): AdminSession => {
    const t = now();
    for (const [id, session] of sessions) {
      if (sessionExpired(session, t)) sessions.delete(id);
    }
    const session: AdminSession = {
      id: randomBytes(32).toString("base64url"),
      csrf: randomBytes(32).toString("base64url"),
      createdAt,
      lastSeen: t,
      stepUpUntil: 0,
    };
    sessions.set(session.id, session);
    reply.header(
      "set-cookie",
      `${COOKIE_NAME}=${session.id}; HttpOnly; SameSite=Strict; Path=/admin`,
    );
    return session;
  };

  const requireSession = (req: FastifyRequest, reply: FastifyReply): AdminSession | undefined => {
    const session = getSession(req);
    if (!session) {
      reply.code(401).send({ error: { code: "AUTH_REQUIRED", message: "Authentication required" } });
      return undefined;
    }
    return session;
  };

  const requireCsrf = (req: FastifyRequest, reply: FastifyReply, session: AdminSession): boolean => {
    if (req.headers["x-bfe-csrf"] !== session.csrf) {
      reply.code(403).send({ error: { code: "FORBIDDEN", message: "Forbidden" } });
      return false;
    }
    return true;
  };

  const requireStepUp = (reply: FastifyReply, session: AdminSession): boolean => {
    if (now() >= session.stepUpUntil) {
      reply.code(403).send({ error: { code: "STEPUP_REQUIRED", message: "Step-up required" } });
      return false;
    }
    return true;
  };

  const sendServiceError = (reply: FastifyReply, err: unknown): FastifyReply => {
    if ((err instanceof PairingError || err instanceof PathGuardError || err instanceof DeviceTokenError) &&
      err.statusCode < 500) {
      if (opts.tokenStore?.securityStore || opts.rootsStore?.securityStore) {
        opts.audit.append({ type: "admin.rejected", outcome: "denied", reason: err.code });
      }
      return reply.code(err.statusCode).send({ error: { code: err.code, message: err.message } });
    }
    return reply.code(500).send({ error: { code: "INTERNAL", message: "Internal error" } });
  };

  const passwordOf = (req: FastifyRequest): string | undefined => {
    const body = req.body as { password?: unknown } | undefined;
    return typeof body?.password === "string" ? body.password : undefined;
  };

  const rateLimited = (reply: FastifyReply, retryAfterMs: number): void => {
    reply.code(429)
      .header("retry-after", String(Math.ceil(retryAfterMs / 1000)))
      .send({ error: { code: "RATE_LIMITED", message: "Too many attempts" } });
  };

  const verifyPassword = async (
    req: FastifyRequest,
    reply: FastifyReply,
    type: "auth.login" | "auth.stepup",
  ): Promise<boolean> => {
    const password = passwordOf(req);
    if (password === undefined) {
      reply.code(400).send({ error: { code: "VALIDATION", message: "password is required" } });
      return false;
    }
    const t = now();
    while (passwordAttempts.length > 0 && t - passwordAttempts[0] >= ATTEMPT_WINDOW_MS) {
      passwordAttempts.shift();
    }
    if (passwordAttempts.length >= MAX_ATTEMPTS) {
      rateLimited(reply, ATTEMPT_WINDOW_MS - (t - passwordAttempts[0]));
      return false;
    }
    passwordAttempts.push(t);
    const result = await opts.adminAuth.verifyPassword(password);
    opts.audit.append({
      type,
      outcome: result.ok ? "ok" : result.locked ? "locked" : "denied",
    });
    if (result.ok) return true;
    if (result.locked) {
      rateLimited(reply, result.retryAfterMs ?? 0);
    } else {
      reply.code(401).send({ error: { code: "AUTH_REQUIRED", message: "Invalid credentials" } });
    }
    return false;
  };

  app.post("/admin/login", async (req, reply) => {
    if (!await verifyPassword(req, reply, "auth.login")) return;
    const previousId = parseCookie(req);
    if (previousId) sessions.delete(previousId);
    const session = issueSession(reply);
    return reply.code(200).send({ ok: true, csrfToken: session.csrf });
  });

  app.post("/admin/logout", async (req, reply) => {
    const session = requireSession(req, reply);
    if (!session || !requireCsrf(req, reply, session)) return;
    opts.audit.append({ type: "auth.logout", outcome: "ok" });
    sessions.delete(session.id);
    reply.header(
      "set-cookie",
      `${COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/admin; Max-Age=0`,
    );
    return reply.code(200).send({ ok: true });
  });

  app.post("/admin/step-up", async (req, reply) => {
    const session = requireSession(req, reply);
    if (!session || !requireCsrf(req, reply, session)) return;
    if (!await verifyPassword(req, reply, "auth.stepup")) return;
    // The session could have expired or been invalidated while Argon2 was running.
    if (!requireSession(req, reply)) return;
    sessions.delete(session.id);
    const rotated = issueSession(reply, session.createdAt);
    rotated.stepUpUntil = now() + STEP_UP_MS;
    return reply.code(200).send({ ok: true, csrfToken: rotated.csrf, stepUp: true });
  });

  app.get("/admin/session", async (req, reply) => {
    const session = requireSession(req, reply);
    if (!session) return;
    opts.audit.append({ type: "auth.session", outcome: "ok" });
    return reply.code(200).send({
      ok: true,
      stepUp: now() < session.stepUpUntil,
      stepUpExpiresAt: session.stepUpUntil > 0 ? new Date(session.stepUpUntil).toISOString() : null,
    });
  });

  if (opts.pairingService && opts.tokenStore) {
    const pairing = opts.pairingService;
    const tokenStore = opts.tokenStore;

    app.post("/admin/pairing", async (req, reply) => {
      try {
        const session = requireSession(req, reply);
        if (!session) return;
        if (!requireCsrf(req, reply, session)) return;
        if (!requireStepUp(reply, session)) return;
        const body = req.body as { tokenClass?: unknown; rights?: unknown };
        if (body?.tokenClass !== "apk" && body?.tokenClass !== "browser") {
          return reply.code(400).send({ error: { code: "VALIDATION", message: "tokenClass must be apk or browser" } });
        }
        if (typeof body.rights !== "object" || body.rights === null || Array.isArray(body.rights)) {
          return reply.code(400).send({ error: { code: "VALIDATION", message: "rights must be an object" } });
        }
        const rights: RootRights = {};
        for (const [rootId, value] of Object.entries(body.rights as Record<string, unknown>)) {
          if (!opts.rootsStore?.getById(rootId)) {
            return reply.code(400).send({ error: { code: "VALIDATION", message: "unknown rootId in rights" } });
          }
          const v = value as { read?: unknown; edit?: unknown };
          rights[rootId] = { read: v?.read === true, edit: v?.edit === true };
        }
        const result = pairing.mint({ tokenClass: body.tokenClass, rights });
        return reply.code(200).send(result);
      } catch (err) {
        return sendServiceError(reply, err);
      }
    });

    app.get("/admin/devices", async (req, reply) => {
      const session = requireSession(req, reply);
      if (!session) return;
      pairing.sweep();
      const devices = tokenStore.listDevices().map((d) => {
        let correlationCode: string | null = null;
        try {
          correlationCode = pairing.pendingCode(d.deviceId);
        } catch (err) {
          if (!(err instanceof PairingError) || err.code !== "NOT_FOUND") throw err;
        }
        return { ...d, correlationCode };
      });
      opts.audit.append({ type: "devices.list", outcome: "ok" });
      return reply.header("cache-control", "no-store").code(200).send({ devices });
    });

    app.post("/admin/devices/:id/approve", async (req, reply) => {
      try {
        const session = requireSession(req, reply);
        if (!session) return;
        if (!requireCsrf(req, reply, session)) return;
        if (!requireStepUp(reply, session)) return;
        const body = req.body as { phoneCode?: unknown } | undefined;
        pairing.approvePending((req.params as { id: string }).id, body?.phoneCode);
        return reply.code(200).send({ ok: true });
      } catch (err) {
        return sendServiceError(reply, err);
      }
    });

    app.post("/admin/devices/:id/deny", async (req, reply) => {
      try {
        const session = requireSession(req, reply);
        if (!session) return;
        if (!requireCsrf(req, reply, session)) return;
        if (!requireStepUp(reply, session)) return;
        pairing.denyPending((req.params as { id: string }).id);
        return reply.code(200).send({ ok: true });
      } catch (err) {
        return sendServiceError(reply, err);
      }
    });

    app.delete("/admin/devices/:id", async (req, reply) => {
      try {
        const session = requireSession(req, reply);
        if (!session) return;
        if (!requireCsrf(req, reply, session)) return;
        if (!requireStepUp(reply, session)) return;
        const deviceId = (req.params as { id: string }).id;
        if (tokenStore.securityStore) {
          let committed = false;
          try {
            const device = tokenStore.securityStore.snapshot().devices.find((entry) => entry.deviceId === deviceId);
            if (device?.approvedAt === null) tokenStore.deleteDevice(deviceId);
            else tokenStore.revokeDevice(deviceId);
            committed = true;
            // Reconcile memory with the pending cleanup in the same revoke decision.
            pairing.reconcileCommittedState();
            opts.hub?.closeDevice(deviceId, 4401);
          } catch (error) {
            if (committed) tokenStore.securityStore.block();
            try { opts.hub?.closeDevice(deviceId, 4401); } catch { /* Authority stays blocked. */ }
            if (committed) throw new Error("BF&E committed security change could not be published.");
            throw error;
          }
          return reply.code(200).send({ ok: true });
        }
        const intentId = randomUUID();
        opts.audit.appendIntent(intentId, { type: "device.revoke", deviceId });
        try {
          pairing.denyPending(deviceId);
        } catch (err) {
          if (!(err instanceof PairingError) || err.code !== "NOT_FOUND") throw err;
          tokenStore.revokeDevice(deviceId);
        }
        // Close any live bridge sockets for this device (4401 revoked).
        opts.hub?.closeDevice(deviceId, 4401);
        opts.audit.appendOutcome(intentId, "ok");
        return reply.code(200).send({ ok: true });
      } catch (err) {
        return sendServiceError(reply, err);
      }
    });
  }

  if (opts.rootsStore) {
    const rootsStore = opts.rootsStore;

    app.get("/admin/roots", async (req, reply) => {
      if (!requireSession(req, reply)) return;
      const roots = rootsStore.list().map(adminRoot);
      opts.audit.append({ type: "roots.list", outcome: "ok" });
      return reply.code(200).send({ roots });
    });

    app.post("/admin/roots/preview", async (req, reply) => {
      try {
        const session = requireSession(req, reply);
        if (!session) return;
        if (!requireCsrf(req, reply, session)) return;
        const body = req.body as { path?: unknown; label?: unknown; writable?: unknown };
        if (typeof body?.path !== "string" || typeof body.label !== "string") {
          throw new PathGuardError("path and label are required", "VALIDATION", 400);
        }
        const result = rootsStore.preview({
          path: body.path,
          label: body.label,
          writable: body.writable === true,
        });
        if (rootsStore.securityStore) opts.audit.append({ type: "roots.preview", outcome: "ok" });
        return reply.code(200).send(result);
      } catch (err) {
        return sendServiceError(reply, err);
      }
    });

    app.post("/admin/roots", async (req, reply) => {
      try {
        const session = requireSession(req, reply);
        if (!session) return;
        if (!requireCsrf(req, reply, session)) return;
        if (!requireStepUp(reply, session)) return;
        const body = req.body as { previewToken?: unknown };
        if (typeof body?.previewToken !== "string") {
          throw new PathGuardError("previewToken is required", "VALIDATION", 400);
        }
        if (rootsStore.securityStore) {
          const authority = rootsStore.securityStore;
          const root = rootsStore.register(body.previewToken);
          try {
            const epoch = authority.snapshot().metadata.rightsEpoch;
            if (opts.tokenStore?.applyRootRightsEpoch(epoch) === false) {
              throw new Error("Committed root invalidation failed");
            }
            opts.hub?.closeAllForRightsChange();
          } catch {
            // The decision committed; block service, never fabricate an abort or rollback.
            authority.block();
            try { opts.hub?.closeAllForRightsChange(); } catch { /* Authority stays blocked. */ }
            throw new Error("BF&E committed security change could not be published.");
          }
          return reply.code(200).send({ root: adminRoot(root) });
        }
        const intentId = randomUUID();
        opts.audit.appendIntent(intentId, { type: "roots.register" });
        const nextEpoch = opts.tokenStore ? opts.tokenStore.rightsEpoch() + 1 : undefined;
        let root;
        try {
          root = rootsStore.register(body.previewToken, (candidate) => {
            opts.audit.append({
              type: "roots.register.ready", intentId, rootId: candidate.id,
            });
          }, nextEpoch);
        } catch (error) {
          if (error instanceof PathGuardError && error.statusCode < 500) {
            opts.audit.appendOutcome(intentId, "denied");
          }
          throw error;
        }
        // Post-commit: the root and its rights-epoch floor are durable in
        // the registry, so a notification/apply failure here must not be
        // reported as a failed registration or imply a rollback. Fail
        // closed by closing bridges directly, then record the truth.
        let notificationFailed = false;
        if (nextEpoch !== undefined && opts.tokenStore) {
          try {
            notificationFailed = opts.tokenStore.applyRootRightsEpoch(nextEpoch) === false;
          } catch {
            notificationFailed = true;
          }
          if (notificationFailed) {
            try {
              opts.hub?.closeAllForRightsChange();
            } catch {
              console.error("BF&E bridge closeAllForRightsChange failed after a committed root registration.");
            }
          }
        }
        try {
          opts.audit.append({
            type: "outcome", intentId, rootId: root.id, outcome: "ok",
            ...(notificationFailed ? { reason: "authorization-notification-failed" } : {}),
          });
        } catch {
          // Registration and its durable audit intent already committed.
          console.error("BF&E audit unavailable: a committed root is missing its completion record.");
        }
        return reply.code(200).send({ root: adminRoot(root) });
      } catch (err) {
        return sendServiceError(reply, err);
      }
    });
  }

  return app;
}
