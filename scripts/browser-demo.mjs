// Standalone dev-loopback fixture. No user-supplied state, roots, credentials or bind addresses.
import { randomBytes, randomUUID } from "node:crypto";
import { once } from "node:events";
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join, relative } from "node:path";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";
import { buildAdminApp } from "../server/dist/admin-app.js";
import { AdminAuth } from "../server/dist/admin-auth.js";
import { buildApp } from "../server/dist/app.js";
import { AuditLog } from "../server/dist/audit-log.js";
import { createBridge } from "../server/dist/bridge-runtime.js";
import { registerBrowserAssets } from "../server/dist/browser-assets.js";
import { DeviceTokenStore } from "../server/dist/device-tokens.js";
import { PairingService } from "../server/dist/pairing.js";
import { PathGuard } from "../server/dist/pathguard.js";
import { RootsStore } from "../server/dist/roots-store.js";
import { SingleInstanceLock } from "../server/dist/single-instance.js";
import { StateInventory } from "../server/dist/state-inventory.js";
import { ensurePrivateDirectory } from "../server/dist/windows-state-acl.js";

// Only messages constructed here may be printed. Browser errors can contain the form payload.
class DemoError extends Error {}

// Pairing and Host checks need the exact origin before app construction. Let Windows skip reserved ports.
async function availablePort() {
  await using probe = createServer(socket => socket.destroy());
  probe.listen(0, "127.0.0.1");
  await once(probe, "listening");
  return probe.address().port;
}

function sampleFiles(base) {
  const project = join(base, "Projects");
  const reference = join(base, "Reference");
  ensurePrivateDirectory(project);
  ensurePrivateDirectory(reference);
  const samples = {
    "Projects/Fieldwork/Packing list.txt": "Fieldwork · Packing list\n\nCompass\nWaterproof notebook\nSpare batteries\nFirst aid kit\n",
    "Projects/Fieldwork/Survey sites.csv": "Site,Habitat,Visit\nPine Ridge,Forest,Tuesday\nNorth Bank,Wetland,Thursday\n",
    "Projects/Meeting notes/Planning.md": "# Planning meeting\n\nBring the route map and review the weather before setting out.",
    "Projects/Read me.txt": "Welcome to the BF&E demo.\n\nOpen Fieldwork or search for “packing”. Switch to Reference to see the other shared folder.\n\nAll files are temporary samples.",
    "Projects/Itinerary.md": "# Pine Ridge\n\n09:30  Meet at the trailhead\n10:00  Walk to the observation point\n12:30  Lunch at the shelter\n",
    "Projects/Budget.csv": "Item,Quantity,Cost\nNotebook,4,20\nBatteries,2,12\n",
    "Reference/Map legend.txt": "Blue: water\nGreen: woodland\nDashed line: footpath\n",
    "Reference/Map.bin": Buffer.from([0, 1, 2]),
    "Reference/Blank.txt": "",
  };
  mkdirSync(join(project, "Fieldwork"));
  mkdirSync(join(project, "Meeting notes"));
  for (const [file, bytes] of Object.entries(samples)) writeFileSync(join(base, file), bytes, { flag: "wx" });
  return { project, reference };
}

// Use the authenticated admin routes in-process. No admin port, app shortcut or test-only HTTP route.
async function prepareAdmin(admin, password, project, reference) {
  const headers = { host: "127.0.0.1:4701" };
  async function request(url, payload, method = "POST") {
    const response = await admin.inject({ method, url: `/admin/${url}`, headers, payload });
    if (response.statusCode !== 200) throw new DemoError(`Demo admin refused ${url.split("/")[0]} (HTTP ${response.statusCode}).`);
    const data = response.json();
    if (data.csrfToken) {
      headers.cookie = response.headers["set-cookie"].split(";")[0];
      headers["x-bfe-csrf"] = data.csrfToken;
    }
    return data;
  }
  await request("login", { password });
  await request("step-up", { password });
  const rights = {};
  for (const [path, label] of [[project, "Projects"], [reference, "Reference"]]) {
    const { previewToken } = await request("roots/preview", { path, label, writable: false });
    const { root } = await request("roots", { previewToken });
    rights[root.id] = { read: true, edit: false };
  }
  const enrollment = await request("pairing", { tokenClass: "browser", rights });
  let deviceId;
  return {
    enrollment,
    async approve(phoneCode) {
      const { devices } = await request("devices", undefined, "GET");
      if (devices.length !== 1 || devices[0].tokenClass !== "browser" ||
          !/^\d{6}$/.test(phoneCode) || devices[0].correlationCode !== phoneCode) {
        throw new DemoError("The six digits did not match the pending browser. Start a new demo.");
      }
      deviceId = devices[0].deviceId;
      await request(`devices/${deviceId}/approve`, { phoneCode });
    },
    revoke: () => request(`devices/${deviceId}`, undefined, "DELETE"),
  };
}

export async function withBrowserDemo(headless, run, stage = () => {}) {
  const diagnostics = ["DEBUG", "DEBUG_FILE", "NODE_DEBUG", "PWDEBUG", "npm_config_pwdebug", "npm_package_config_pwdebug"];
  if (process.platform !== "win32") throw new DemoError("The demo requires Windows.");
  const enabled = diagnostics.filter(key => process.env[key]);
  if (enabled.length) throw new DemoError(`Unset ${enabled.join(", ")} and retry with diagnostic logging disabled.`);
  stage("loading Playwright");
  const { chromium } = await import("playwright-core");
  const executablePath = [
    "C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe",
    "C:/Program Files/Microsoft/Edge/Application/msedge.exe",
    "C:/Program Files/Google/Chrome/Application/chrome.exe",
    "C:/Program Files (x86)/Google/Chrome/Application/chrome.exe",
    chromium.executablePath(),
  ].find((candidate) => existsSync(candidate));
  if (!executablePath) throw new DemoError("Install Edge or Chrome for the local demo.");
  stage("creating the temporary sample folders");
  const parent = join(tmpdir(), "opencode");
  mkdirSync(parent, { recursive: true });
  const base = mkdtempSync(join(parent, "bfe-demo-"));
  const owned = lstatSync(base, { bigint: true });
  let browser, interrupted = false;
  const stop = () => {
    interrupted = true;
    void browser?.close().catch(() => {});
  };
  const signals = ["SIGINT", "SIGTERM", "SIGHUP"];
  for (const signal of signals) process.on(signal, stop);
  try {
    await using cleanup = new AsyncDisposableStack();
    cleanup.defer(() => {
      const current = lstatSync(base, { bigint: true });
      if (!current.isDirectory() || current.ino !== owned.ino || current.dev !== owned.dev) {
        throw new Error("Demo directory identity changed; cleanup refused.");
      }
      rmSync(base, { recursive: true, maxRetries: 3 });
    });
    const { project, reference } = sampleFiles(base);
    const stateDir = join(base, "state");
    const previous = process.env.BFE_STATE_DIR;
    let inventory;
    try {
      process.env.BFE_STATE_DIR = stateDir;
      inventory = new StateInventory();
    } finally {
      if (previous === undefined) delete process.env.BFE_STATE_DIR;
      else process.env.BFE_STATE_DIR = previous;
    }
    stage("initializing private Windows storage");
    inventory.ensurePrivateState();
    const lock = new SingleInstanceLock({ stateDir, bootId: inventory.bootId });
    lock.acquire();
    cleanup.defer(() => lock.release());
    const securityStore = inventory.initializeSecurityState({ allowCreate: true });
    cleanup.defer(() => securityStore.close());
    const pepper = readFileSync(join(stateDir, "pepper.bin"));
    const audit = new AuditLog({ stateDir, pepper });
    if (audit.inspectRecovery().status !== "clear") throw new Error("Demo audit unavailable.");
    const guard = new PathGuard({ protectedDirs: [stateDir] });
    const rootsStore = new RootsStore({ stateDir, guard, securityStore });
    let bridge;
    const tokenStore = new DeviceTokenStore({ stateDir, pepper, securityStore,
      onAuthorizationChange: id => bridge?.invalidate(id) });
    tokenStore.load();
    rootsStore.load();
    bridge = createBridge(tokenStore, rootsStore, inventory.bootId);
    cleanup.defer(() => bridge.close());
    stage("creating the temporary admin account");
    const adminAuth = new AdminAuth({ stateDir });
    const password = randomBytes(32).toString("base64url");
    await adminAuth.enroll(password);
    if (interrupted) throw new Error("Demo interrupted.");
    stage("selecting a loopback port");
    const port = await availablePort();
    const origin = `http://127.0.0.1:${port}`;
    const serverInfo = { serverId: randomUUID(), url: "", fp: null };
    const pairingService = new PairingService({ stateDir, pepper, tokenStore, audit,
      serverInfo, securityStore, browserUrl: origin });
    const admin = buildAdminApp({ adminAuth, audit, port: 4701, pairingService, tokenStore, rootsStore, hub: bridge.hub });
    cleanup.defer(() => admin.close());
    const app = buildApp({ guard, rootsStore, tokenStore, bridge, pairingService, audit, serverInfo,
      listenerOrigin: origin, credentialClass: "browser" });
    cleanup.defer(() => app.close());
    stage("loading the browser build");
    registerBrowserAssets(app, fileURLToPath(new URL("../client/dist/", import.meta.url)));
    stage("starting the local listener");
    await app.listen({ host: "127.0.0.1", port });
    const env = {};
    for (const key of ["SystemRoot", "WINDIR", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "TEMP", "TMP", "ProgramData"]) {
      if (process.env[key]) env[key] = process.env[key];
    }
    if (interrupted) throw new Error("Demo interrupted.");
    stage("starting the sandboxed browser");
    browser = await chromium.launch({ executablePath, headless, chromiumSandbox: true, env,
      handleSIGINT: false, handleSIGTERM: false, handleSIGHUP: false });
    cleanup.defer(() => browser.close());
    if (interrupted) throw new Error("Demo interrupted.");
    const context = await browser.newContext({
      serviceWorkers: "block", viewport: headless ? { width: 390, height: 844 } : null,
    });
    await context.route("**/*", route => new URL(route.request().url()).origin === origin
      ? route.continue() : route.abort("blockedbyclient"));
    const page = await context.newPage();
    page.setDefaultTimeout(12_000);
    stage("loading the local Connect page");
    const response = await page.goto(origin);
    if (response?.status() !== 200 || page.url() !== `${origin}/`) {
      throw new DemoError("The local Connect page did not load at the expected address. Rebuild with npm run demo.");
    }
    await page.locator("#device-name").fill("Demo browser");
    stage("registering the sample folders and requesting browser pairing");
    const { enrollment, approve, revoke } = await prepareAdmin(admin, password, project, reference);
    const sweep = setInterval(() => {
      try { pairingService.sweep(); }
      catch { stop(); }
    }, 1000).unref();
    cleanup.defer(() => clearInterval(sweep));
    // Keep the synthetic secret out of logs, URLs and command arguments.
    stage("preparing the Connect form");
    await page.locator("#payload").fill(JSON.stringify(enrollment)).catch(() => {
      throw new DemoError("Could not fill the demo pairing form. Keep the new window open.");
    });
    await page.getByRole("button", { name: "Connect", exact: true }).focus();
    await run({ page, project, approve, revoke, stage, dropConnections: () => bridge.hub.closeAllForRightsChange() });
    stage("closing the demo and removing the temporary samples");
    if (interrupted) throw new Error("Demo interrupted.");
  } finally {
    for (const signal of signals) process.off(signal, stop);
  }
}

export async function interactive({ page, approve, project, stage }, stdin = process.stdin) {
  stage("waiting for Connect in the browser");
  console.log("Click Connect in the demo window within two minutes. Only temporary sample files are shared.");
  await page.getByText("Waiting for approval").waitFor({ timeout: 125_000 });
  stage("confirming the six-digit code in the terminal");
  const input = createInterface({ input: stdin, terminal: true, historySize: 0 });
  const cancel = () => input.close();
  page.once("close", cancel);
  const timeout = setTimeout(cancel, 120_000);
  try {
    process.stderr.write("Approve this demo by typing the six digits shown in the browser (input hidden): ");
    const code = await new Promise((resolve, reject) => {
      input.once("line", resolve);
      input.once("close", () => reject(new Error("Cancelled.")));
    });
    await approve(code);
  } finally {
    clearTimeout(timeout);
    page.off("close", cancel);
    input.close();
    process.stderr.write("\n");
  }
  stage("connecting to live file updates");
  await page.locator('.live[data-state="online"]').waitFor();
  console.log("Connected. Search for packing and open Packing list.txt.");
  console.log(`To try a live update, edit this sample in Notepad: %TEMP%\\${relative(tmpdir(), project)}\\Fieldwork\\Packing list.txt`);
  console.log("Close the demo tab to stop. All samples and edits will be removed.");
  if (!page.isClosed()) await once(page, "close");
}

if (import.meta.main) {
  if (!process.stdin.isTTY || !process.stderr.isTTY) {
    console.error("Open a local terminal for pairing approval and run npm run demo.");
    process.exitCode = 1;
  } else {
    let stage = "checking prerequisites";
    await withBrowserDemo(false, interactive, step => { stage = step; }).catch(error => {
      const code = ["EADDRINUSE", "EACCES", "EPERM", "ENOENT", "EBUSY", "ENOSPC"].includes(error?.code)
        ? ` (${error.code})` : error?.name === "TimeoutError" ? " (timeout)" : "";
      const reason = error instanceof DemoError ? error.message
        : error?.message === "BF&E state requires a verified current-user-only Windows ACL."
          ? "Windows could not verify private storage. Use a non-elevated terminal and a local user TEMP folder."
          : `Failed while ${stage}${code}.`;
      console.error(`Demo stopped. ${reason}`);
      process.exitCode = 1;
    });
  }
}
