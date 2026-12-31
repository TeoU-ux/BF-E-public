// Disposable live-pairing fixture for the API 37 emulator. Builds a real
// BF&E server (in-process admin, pinned-TLS direct listener bound to
// loopback) with synthetic sample files, hands one APK invite to the
// instrumentation test through private run-as stdin, approves only after
// the phone-side test signals its correlation code is displayed, then
// revokes the credential on signal. No live state, roots or secrets are
// read here, and only fixed stage messages are printed.
import { randomBytes } from "node:crypto";
import { execFile, execFileSync } from "node:child_process";
import { promisify } from "node:util";
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { once } from "node:events";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildAdminApp } from "../server/dist/admin-app.js";
import { AdminAuth } from "../server/dist/admin-auth.js";
import { buildApp } from "../server/dist/app.js";
import { AuditLog } from "../server/dist/audit-log.js";
import { createBridge } from "../server/dist/bridge-runtime.js";
import { DeviceTokenStore } from "../server/dist/device-tokens.js";
import { PairingService } from "../server/dist/pairing.js";
import { PathGuard } from "../server/dist/pathguard.js";
import { RootsStore } from "../server/dist/roots-store.js";
import { SingleInstanceLock } from "../server/dist/single-instance.js";
import { StateInventory } from "../server/dist/state-inventory.js";
import { ensurePrivateDirectory } from "../server/dist/windows-state-acl.js";
import { TlsIdentity } from "../server/dist/tls-identity.js";

const serial = process.argv[2];
if (!/^emulator-\d+$/.test(serial ?? "") || process.argv.length !== 3) {
  console.error("Usage: node scripts/test-android-pairing.mjs emulator-5572");
  process.exit(2);
}
const adbPath = join(process.env.ANDROID_HOME ?? join(process.env.LOCALAPPDATA, "Android", "Sdk"), "platform-tools", "adb.exe");
const pkg = "app.bfe.client.debug";
const permission = "android.permission.ACCESS_LOCAL_NETWORK";
const TEST_FILES = ["bfe-test-invite.json", "bfe-test-code", "bfe-test-ready", "bfe-test-approve",
  "bfe-test-search", "bfe-test-change", "bfe-test-drop", "bfe-test-offline", "bfe-test-resume", "bfe-test-conflict",
  "bfe-test-review-drop", "bfe-test-review-resume",
  "bfe-test-gap", "bfe-test-resync", "bfe-test-verify", "bfe-test-verified",
  "bfe-test-rename", "bfe-test-rights-outage", "bfe-test-remove-rights", "bfe-test-regrant",
  "bfe-test-regranted", "bfe-test-revoke", "bfe-test-revoked"];
let stage = "checking tools";
let grantedLocalNetwork = false;

function adb(...args) {
  return execFileSync(adbPath, ["-H", "127.0.0.1", "-P", "5037", "-s", serial, ...args], {
    encoding: "utf8", timeout: 30_000, stdio: "pipe",
  }).trim();
}

function shell(...args) {
  return adb("shell", ...args);
}

function runAsWrite(cacheName, contents) {
  execFileSync(adbPath, ["-H", "127.0.0.1", "-P", "5037", "-s", serial, "shell", "-T",
    "run-as", pkg, "sh", "-c", `'umask 077; cat > cache/${cacheName}'`], {
      input: contents, timeout: 30_000, stdio: "pipe",
    });
}

function runAsTouch(cacheName) {
  shell("run-as", pkg, "sh", "-c", `'umask 077; : > cache/${cacheName}'`);
}

function runAsExists(cacheName) {
  try {
    return shell("run-as", pkg, "sh", "-c", `'test -f cache/${cacheName} && echo yes'`) === "yes";
  } catch {
    return false;
  }
}

async function waitForSignal(cacheName, timeoutMs, signal) {
  const deadline = Date.now() + timeoutMs;
  while (!signal.aborted && Date.now() < deadline) {
    if (runAsExists(cacheName)) return true;
    await new Promise(resolve => setTimeout(resolve, 250));
  }
  return false;
}

async function availablePort() {
  await using probe = createServer(socket => socket.destroy());
  probe.listen(0, "127.0.0.1");
  await once(probe, "listening");
  return probe.address().port;
}

async function main() {
  if (!existsSync(adbPath)) throw new Error("Android SDK not found. Check ANDROID_HOME.");
  stage = "verifying the emulator";
  if (shell("getprop", "ro.kernel.qemu") !== "1") throw new Error("Requires an Android emulator.");
  if (shell("getprop", "ro.boot.qemu.avd_name") !== "Medium_Phone_API_37.0") {
    throw new Error("Unexpected emulator. Pairing test refused.");
  }
  const packageInfo = shell("dumpsys", "package", pkg);
  if (!/pkgFlags=\[[^\]]*DEBUGGABLE/.test(packageInfo)) throw new Error("Install the debug APK first.");

  stage = "creating disposable samples and state";
  const parent = join(tmpdir(), "opencode");
  mkdirSync(parent, { recursive: true });
  const base = mkdtempSync(join(parent, "bfe-pairing-"));
  const owned = lstatSync(base, { bigint: true });
  const stateDir = join(base, "state");
  const project = join(base, "samples", "Projects");
  ensurePrivateDirectory(join(base, "samples"));
  ensurePrivateDirectory(project);
  mkdirSync(join(project, "src"));
  writeFileSync(join(project, "Cargo.toml"), "[package]\nname = \"demo\"\n", { flag: "wx" });
  writeFileSync(join(project, "src", "main.rs"), "fn main() { println!(\"demo\"); }\n", { flag: "wx" });

  await using cleanup = new AsyncDisposableStack();
  cleanup.defer(() => {
    const current = lstatSync(base, { bigint: true });
    if (!current.isDirectory() || current.ino !== owned.ino || current.dev !== owned.dev) {
      throw new Error("Fixture directory identity changed; cleanup refused.");
    }
    rmSync(base, { recursive: true, maxRetries: 3 });
  });
  const clearSignals = () => shell("run-as", pkg, "rm", "-f", ...TEST_FILES.map(name => `cache/${name}`));
  clearSignals();
  cleanup.defer(clearSignals);

  const previous = process.env.BFE_STATE_DIR;
  let inventory;
  try {
    process.env.BFE_STATE_DIR = stateDir;
    inventory = new StateInventory();
  } finally {
    if (previous === undefined) delete process.env.BFE_STATE_DIR;
    else process.env.BFE_STATE_DIR = previous;
  }
  const boot = inventory.ensurePrivateState();
  void boot;
  const lock = new SingleInstanceLock({ stateDir, bootId: inventory.bootId });
  lock.acquire();
  cleanup.defer(() => lock.release());
  const securityStore = inventory.initializeSecurityState({ allowCreate: true });
  cleanup.defer(() => securityStore.close());
  const pepper = readFileSync(join(stateDir, "pepper.bin"));
  const audit = new AuditLog({ stateDir, pepper });
  if (audit.inspectRecovery().status !== "clear") throw new Error("Fixture audit unavailable.");
  const guard = new PathGuard({ protectedDirs: [stateDir] });
  const rootsStore = new RootsStore({ stateDir, guard, securityStore });
  rootsStore.load();
  const tokenStore = new DeviceTokenStore({ stateDir, pepper, securityStore, onAuthorizationChange: id => bridge.invalidate(id) });
  tokenStore.load();
  const bridge = createBridge(tokenStore, rootsStore, inventory.bootId);
  cleanup.defer(() => bridge.close());
  // Lose one unrelated event and hold the sync reply until the phone has dismissed Review.
  let dropEvent = false, holdSync = false;
  const heldSync = Promise.withResolvers();
  const attach = bridge.hub.attach.bind(bridge.hub);
  bridge.hub.attach = (connection, ...args) => attach({
    ...connection,
    sendText(text) {
      const { type } = JSON.parse(text);
      if (type === "event" && dropEvent) { dropEvent = false; return; }
      if (type === "stale" && holdSync) {
        heldSync.resolve(() => connection.sendText(text));
        return;
      }
      connection.sendText(text);
    },
  }, ...args);

  stage = "enrolling the disposable admin account";
  const adminAuth = new AdminAuth({ stateDir });
  const password = randomBytes(32).toString("base64url");
  await adminAuth.enroll(password);

  stage = "preparing the pinned TLS identity";
  const tls = new TlsIdentity({ stateDir, bindHosts: ["10.0.2.2"], algorithm: "EC-P256" });
  await tls.initialize();
  const fingerprint = await tls.getFingerprint();
  const identity = JSON.parse(readFileSync(join(stateDir, "identity.json"), "utf8"));
  const port = await availablePort();
  const origin = `https://10.0.2.2:${port}`;
  const serverInfo = { serverId: identity.serverId, url: origin, fp: fingerprint };
  const pairingService = new PairingService({ stateDir, pepper, tokenStore, audit, serverInfo, securityStore });
  const admin = buildAdminApp({ adminAuth, audit, port: 4701, pairingService, tokenStore, rootsStore, hub: bridge.hub });
  cleanup.defer(() => admin.close());
  const app = buildApp({
    tlsKeyPath: join(stateDir, "identity.key"), tlsCertPath: join(stateDir, "identity.crt"),
    tokenStore, bridge, pairingService, rootsStore, guard, audit, serverInfo,
    listenerOrigin: origin, credentialClass: "apk",
  });
  cleanup.defer(() => app.close());
  let offline = false;
  const verificationReads = new WeakSet();
  app.addHook("onRequest", async (request, reply) => {
    if (offline) return reply.code(503).send();
    if (request.method === "GET" && request.routeOptions.url === "/api/v1/file" &&
        request.query.path === "Cargo.toml" && runAsExists("bfe-test-verify")) {
      verificationReads.add(request);
    }
  });
  app.addHook("onResponse", async (request, reply) => {
    if (reply.statusCode === 200 && verificationReads.has(request)) runAsTouch("bfe-test-verified");
  });
  await app.listen({ host: "127.0.0.1", port });
  const sweep = setInterval(() => { try { pairingService.sweep(); } catch { /* surfaced by test timeout */ } }, 1000);
  sweep.unref();
  cleanup.defer(() => clearInterval(sweep));

  const headers = { host: "127.0.0.1:4701" };
  async function adminRequest(url, payload, method = "POST") {
    const response = await admin.inject({ method, url: `/admin/${url}`, headers, payload });
    if (response.statusCode !== 200) throw new Error(`Disposable admin refused ${url.split("/")[0]}.`);
    const data = response.json();
    if (data.csrfToken) {
      headers.cookie = response.headers["set-cookie"].split(";")[0];
      headers["x-bfe-csrf"] = data.csrfToken;
    }
    return data;
  }
  await adminRequest("login", { password });
  await adminRequest("step-up", { password });

  stage = "registering the synthetic root and minting one invite";
  const { previewToken } = await adminRequest("roots/preview", { path: project, label: "Projects", writable: false });
  const { root } = await adminRequest("roots", { previewToken });
  const readOnly = { [root.id]: { read: true, edit: false } };
  const enrollment = await adminRequest("pairing", { tokenClass: "apk", rights: readOnly });
  if (!enrollment?.qr || typeof enrollment.qr !== "object") throw new Error("Pairing mint returned no invite.");

  const api = Number(shell("getprop", "ro.build.version.sdk"));
  if (api >= 37 && !/android\.permission\.ACCESS_LOCAL_NETWORK: granted=true/.test(packageInfo)) {
    stage = "granting temporary local-network access";
    shell("pm", "grant", pkg, permission);
    grantedLocalNetwork = true;
  } else if (api >= 37) {
    grantedLocalNetwork = false;
  }

  stage = "handing the invite to the emulator";
  runAsWrite("bfe-test-invite.json", JSON.stringify(enrollment.qr));

  const controller = new AbortController();
  cleanup.defer(() => controller.abort());
  const test = promisify(execFile)(adbPath, ["-H", "127.0.0.1", "-P", "5037", "-s", serial,
    "shell", "am", "instrument", "-w", "-e", "class", "app.bfe.client.LivePairingTest",
    `${pkg}.test/androidx.test.runner.AndroidJUnitRunner`], { timeout: 150_000, signal: controller.signal })
    .then(({ stdout }) => {
      if (/^OK \(1 test\)\s*$/m.test(stdout)) return true;
      console.error(stdout.match(/at app\.bfe\.client\.[\w.$]+\(\w+\.java:\d+\)/g)?.slice(0, 5) ?? "Instrumentation failed");
      return false;
    }, () => false);
  async function expectSignal(name) {
    stage = `waiting for ${name}`;
    if (!await Promise.race([waitForSignal(name, 60_000, controller.signal), test.then(() => false)])) throw new Error();
  }
  await expectSignal("bfe-test-ready");

  const { devices } = await adminRequest("devices", undefined, "GET");
  const pending = devices.find(device => device.tokenClass === "apk" && typeof device.correlationCode === "string");
  if (!pending) throw new Error("No pending APK device reached the disposable server.");
  runAsWrite("bfe-test-code", `${pending.correlationCode}\n`);
  await expectSignal("bfe-test-approve");
  await adminRequest(`devices/${pending.deviceId}/approve`, { phoneCode: pending.correlationCode });

  await expectSignal("bfe-test-search");
  writeFileSync(join(project, "src", "main_extra.rs"), "fn extra() {}\n", { flag: "wx" });
  await expectSignal("bfe-test-change");
  if (!bridge.hub.activeRootIds().includes(root.id)) throw new Error();
  const file = join(project, "Cargo.toml");
  writeFileSync(file, "[package]\nname = \"changed-on-desktop\"\n");
  await expectSignal("bfe-test-drop");
  bridge.hub.closeDevice(pending.deviceId, 1001, "test disconnect");
  writeFileSync(file, "[package]\nname = \"missed-during-disconnect\"\n");
  await expectSignal("bfe-test-offline");
  offline = true;
  bridge.hub.closeDevice(pending.deviceId, 1001, "test offline");
  await expectSignal("bfe-test-resume");
  if (bridge.hub.activeRootIds().includes(root.id)) throw new Error();
  offline = false;
  await expectSignal("bfe-test-review-drop");
  offline = true;
  bridge.hub.closeDevice(pending.deviceId, 1001, "review interrupted");
  await expectSignal("bfe-test-review-resume");
  offline = false;
  await expectSignal("bfe-test-gap");
  dropEvent = holdSync = true;
  for (const path of ["src/main.rs", "src/main_extra.rs"]) {
    if (bridge.hub.publishEvent({ rootId: root.id, event: "file.changed", path, kind: "modified" }) !== 1) throw new Error();
  }
  await expectSignal("bfe-test-resync");
  const releaseSync = await Promise.race([heldSync.promise, test.then(() => null)]);
  if (!releaseSync) throw new Error("Missing sync reply.");
  holdSync = false;
  releaseSync();
  await expectSignal("bfe-test-conflict");
  if (!bridge.hub.activeRootIds().includes(root.id)) throw new Error();
  const newer = "[package]\nname = \"conflicting-desktop-version\"\n";
  writeFileSync(file, newer);
  await expectSignal("bfe-test-rename");
  const renamed = join(project, "renamed.toml");
  renameSync(file, renamed);
  await expectSignal("bfe-test-rights-outage");
  if (!bridge.hub.activeRootIds().includes(root.id)) throw new Error();
  offline = true;
  bridge.hub.closeDevice(pending.deviceId, 1001, "test offline");
  await expectSignal("bfe-test-remove-rights");
  if (bridge.hub.connectionCount() !== 0) throw new Error();
  tokenStore.updateDeviceRights(pending.deviceId, {});
  offline = false;
  await expectSignal("bfe-test-regrant");
  tokenStore.updateDeviceRights(pending.deviceId, readOnly);
  runAsTouch("bfe-test-regranted");
  await expectSignal("bfe-test-revoke");
  if (!bridge.hub.activeRootIds().includes(root.id)) throw new Error();
  if (existsSync(file) || readFileSync(renamed, "utf8") !== newer) throw new Error();
  await adminRequest(`devices/${pending.deviceId}`, undefined, "DELETE");
  runAsTouch("bfe-test-revoked");
  stage = "confirming revocation";
  if (!await test) throw new Error();
}

main()
  .then(() => console.log("OK (1 test): pairing, live changes, reconnect, draft recovery, conflict, offline rights removal, purge, read-only regrant and revocation."))
  .catch(() => {
    console.error(`Android pairing test stopped while ${stage}.`);
    process.exitCode = 1;
  })
  .finally(async () => {
    if (grantedLocalNetwork) {
      try {
        shell("pm", "revoke", pkg, permission);
      } catch {
        console.error(`Cleanup needed: adb -s ${serial} shell pm revoke ${pkg} ${permission}`);
        process.exitCode = 1;
      }
    }
  });
