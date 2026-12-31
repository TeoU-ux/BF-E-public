import { lstatSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { buildApp, VIEW_CAP_BYTES } from "./app.js";
import { buildAdminApp } from "./admin-app.js";
import { AdminAuth } from "./admin-auth.js";
import { AuditLog } from "./audit-log.js";
import { SingleInstanceLock } from "./single-instance.js";
import { StateInventory } from "./state-inventory.js";
import { TlsIdentity } from "./tls-identity.js";
import { PathGuard } from "./pathguard.js";
import { RootsStore } from "./roots-store.js";
import { DeviceTokenStore } from "./device-tokens.js";
import { PairingService } from "./pairing.js";
import { createBridge } from "./bridge-runtime.js";
import type { SecurityStore } from "./security-store.js";
import type { FastifyInstance } from "fastify";

const host = process.env.BFE_BIND ?? "127.0.0.1";
const port = Number(process.env.BFE_API_PORT ?? 4700);
const adminPort = Number(process.env.BFE_ADMIN_PORT ?? 4701);
if (host !== "127.0.0.1") {
  throw new Error("BF&E startup is loopback-only until the remote listener passes its rollout gate.");
}
if (![port, adminPort].every((value) => Number.isInteger(value) && value >= 1 && value <= 65535) ||
    port === adminPort) {
  throw new Error("BFE_API_PORT and BFE_ADMIN_PORT must be distinct ports from 1 to 65535.");
}

const inventory = new StateInventory();
let securityStore: SecurityStore | undefined;

let lock: SingleInstanceLock;
try {
  inventory.ensurePrivateState();
  lock = new SingleInstanceLock({ stateDir: inventory.stateDir, bootId: inventory.bootId });
  lock.acquire();
} catch {
  console.error("BF&E server not started: state lock unavailable.");
  process.exit(1);
}
process.once("exit", () => {
  try { securityStore?.close(); }
  catch { console.error("BF&E security state close failed."); }
  finally { lock.release(); }
});

const applications: FastifyInstance[] = [];
let bridge: ReturnType<typeof createBridge> | undefined;
let pairingCleanup: ReturnType<typeof setInterval> | undefined;
async function closeResources(): Promise<void> {
  clearInterval(pairingCleanup);
  await Promise.allSettled(applications.map((app) => app.close()));
  bridge?.close();
}
try {
  const selectedFormat = process.env.BFE_STATE_FORMAT;
  if (selectedFormat !== undefined && selectedFormat !== "sqlite-security-v1") {
    throw new Error("BF&E security state format refused.");
  }
  const newFormat = selectedFormat === "sqlite-security-v1" ||
    lstatSync(join(inventory.stateDir, "state-format.json"), { throwIfNoEntry: false }) !== undefined;
  if (newFormat) securityStore = inventory.initializeSecurityState({ allowCreate: selectedFormat === "sqlite-security-v1" });
  else inventory.initialize();
  const config = JSON.parse(readFileSync(join(inventory.stateDir, "config.json"), "utf8")) as {
    viewCapBytes?: number;
    rootRightsEpoch?: number;
  };
  const viewCapBytes = config.viewCapBytes === undefined ? VIEW_CAP_BYTES : config.viewCapBytes;
  if (!Number.isSafeInteger(viewCapBytes) || viewCapBytes < 1 || viewCapBytes > VIEW_CAP_BYTES) {
    throw new Error("View cap must be an integer from 1 through 5,242,880 bytes.");
  }
  const pepper = readFileSync(join(inventory.stateDir, "pepper.bin"));
  if (pepper.length !== 32) throw new Error("BF&E state pepper has an invalid length.");
  const audit = new AuditLog({ stateDir: inventory.stateDir, pepper });
  if (audit.inspectRecovery().status !== "clear") {
    throw new Error("BF&E startup recovery required.");
  }
  const tokenStore = new DeviceTokenStore({
    stateDir: inventory.stateDir,
    pepper,
    rootRightsEpoch: securityStore ? undefined : config.rootRightsEpoch,
    securityStore,
    onAuthorizationChange: (deviceId) => bridge?.invalidate(deviceId),
  });
  tokenStore.load();
  const guard = new PathGuard({ protectedDirs: [inventory.stateDir] });
  const rootsStore = new RootsStore({ stateDir: inventory.stateDir, guard, securityStore });
  const inactiveRoots = rootsStore.load();
  if (inactiveRoots > 0) {
    console.warn(`BF&E left ${inactiveRoots} file root(s) inactive. Review and reapprove them on the PC.`);
  }
  bridge = createBridge(tokenStore, rootsStore, inventory.bootId, viewCapBytes);
  // Pairing keeps this reference; populate identity only after its startup cleanup succeeds.
  const serverInfo: { serverId: string; url: string; fp: string | null } = {
    serverId: "", url: `https://${host}:${port}`, fp: null,
  };
  const pairingService = new PairingService({
    stateDir: inventory.stateDir, pepper, tokenStore, serverInfo, audit, securityStore,
  });

  // Recovery, pending cleanup and root validation precede TLS and all listeners.
  const tls = new TlsIdentity({ stateDir: inventory.stateDir, bindHosts: [host] });
  await tls.initialize();
  const fingerprint = await tls.getFingerprint();
  const identity = JSON.parse(readFileSync(join(inventory.stateDir, "identity.json"), "utf8")) as { serverId: string };
  serverInfo.serverId = identity.serverId;
  serverInfo.fp = fingerprint;
  const adminAuth = new AdminAuth({ stateDir: inventory.stateDir });
  if (!adminAuth.isEnrolled()) {
    console.log("BF&E admin not enrolled yet — with the server stopped, run `node server/dist/cli.js admin set-password`.");
  }
  const app = buildApp({
    tlsKeyPath: join(inventory.stateDir, "identity.key"),
    tlsCertPath: join(inventory.stateDir, "identity.crt"),
    tokenStore, bridge, pairingService, rootsStore, guard, audit, serverInfo,
    listenerOrigin: serverInfo.url, credentialClass: "apk", viewCapBytes,
  });
  applications.push(app);
  const adminApp = buildAdminApp({
    adminAuth, audit, port: adminPort, pairingService, tokenStore, rootsStore, hub: bridge.hub,
  });
  applications.push(adminApp);
  await app.listen({ host, port });
  await adminApp.listen({ host: "127.0.0.1", port: adminPort });
  inventory.publishService(identity.serverId, serverInfo.url);
  console.log(`BF&E server listening on ${serverInfo.url} (TLS 1.3, PQ hybrid groups, SPKI ${fingerprint})`);
  console.log(`BF&E bridge listening on wss://${host}:${port}/bridge`);
  console.log(`BF&E admin listening on http://127.0.0.1:${adminPort} (loopback only)`);

  let sweepFailed = false;
  pairingCleanup = setInterval(() => {
    try {
      pairingService.sweep();
      sweepFailed = false;
    } catch {
      if (!sweepFailed) console.error("BF&E could not expire pending pairing state; authentication may be refused.");
      sweepFailed = true;
    }
  }, 1000).unref();
  let closing = false;
  async function shutdown(): Promise<void> {
    if (closing) return;
    closing = true;
    await closeResources();
    process.exit(0);
  }
  process.on("SIGINT", () => void shutdown());
  process.on("SIGTERM", () => void shutdown());
} catch (error) {
  await closeResources();
  try { securityStore?.close(); }
  catch { console.error("BF&E security state close failed."); }
  finally { lock.release(); }
  const message = (error as Error)?.message;
  throw new Error(message === "BF&E startup recovery required." ? message : "BF&E server startup refused.");
}
