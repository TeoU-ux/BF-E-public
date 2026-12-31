import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
import { existsSync, readFileSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { AdminAuth } from "../dist/admin-auth.js";
import { buildAdminApp } from "../dist/admin-app.js";
import { AuditLog } from "../dist/audit-log.js";
import { DeviceTokenStore } from "../dist/device-tokens.js";
import { PairingService } from "../dist/pairing.js";
import { ensurePrivateDirectory, assertPrivateFiles } from "../dist/windows-state-acl.js";

const enabled = process.env.BFE_TEST_BROWSER === "1";

test("actual browser: synthetic loopback admin HTTP authentication (not an HTML UI proof)", {
  skip: !enabled && "Opt in with BFE_TEST_BROWSER=1; ordinary suites do not prove browser login.",
  timeout: 60_000,
}, async (t) => {
  if (process.platform !== "win32") {
    t.skip("This gate requires Windows private-ACL fixtures and an installed browser; no browser proof.");
    return;
  }
  const { chromium } = await import("playwright-core");
  const executablePath = [
    "C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe",
    "C:/Program Files/Microsoft/Edge/Application/msedge.exe",
    "C:/Program Files/Google/Chrome/Application/chrome.exe",
    "C:/Program Files (x86)/Google/Chrome/Application/chrome.exe",
    chromium.executablePath(),
  ].find((candidate) => existsSync(candidate));
  if (!executablePath) {
    t.skip("No installed Edge/Chrome/Playwright Chromium binary; no download and no browser proof.");
    return;
  }

  const stateDir = join(tmpdir(), "opencode", `bfe-admin-browser-${randomUUID()}`);
  const password = randomBytes(32).toString("base64url");
  const wrongPassword = randomBytes(32).toString("base64url");
  const consoleText = [];
  let pageErrors = 0;
  let browser;
  let admin;
  let fixtureCreated = false;
  // Fastify freezes its exact Host allowlist at construction. Bind port 0 first,
  // then attach its public routing handler: no port reservation race or Host rewrite.
  const listener = createServer((req, res) => admin.routing(req, res));
  try {
    ensurePrivateDirectory(stateDir);
    fixtureCreated = true;
    const auth = new AdminAuth({ stateDir });
    await auth.enroll(password);
    assertPrivateFiles([join(stateDir, "admin.json")]);
    const pepper = randomBytes(32);
    const audit = new AuditLog({ stateDir, pepper });
    const tokenStore = new DeviceTokenStore({ stateDir, pepper });
    const pairing = new PairingService({
      stateDir, pepper, tokenStore, audit,
      serverInfo: { serverId: randomUUID(), url: "http://127.0.0.1", fp: null },
    });
    await new Promise((resolve, reject) => {
      listener.once("error", reject);
      listener.listen({ host: "127.0.0.1", port: 0 }, resolve);
    });
    const address = listener.address();
    assert.equal(address.address, "127.0.0.1");
    assert.ok(address.port > 0 && address.port !== 4700 && address.port !== 4701);
    const origin = `http://127.0.0.1:${address.port}`;
    admin = buildAdminApp({
      adminAuth: auth, audit, tokenStore, pairingService: pairing, port: address.port,
    });
    await admin.ready();
    browser = await chromium.launch({
      executablePath, headless: true,
      // Playwright otherwise adds --no-sandbox by default. Keep browser sandboxing.
      chromiumSandbox: true,
    });
    t.diagnostic(`Browser binary: ${executablePath}; version: ${browser.version()}; fresh nonpersistent context.`);
    const newContext = async () => {
      const context = await browser.newContext({ serviceWorkers: "block" });
      await context.route("**/*", (route) => {
        const url = new URL(route.request().url());
        return url.origin === origin || url.protocol === "data:"
          ? route.continue()
          : route.abort("blockedbyclient");
      });
      return context;
    };
    const context = await newContext();
    const page = await context.newPage();
    page.on("console", (message) => consoleText.push(message.text()));
    page.on("pageerror", (error) => { pageErrors++; consoleText.push(error.message); });
    assert.equal((await page.goto(`${origin}/admin/session`)).status(), 401);

    // Keep CSRF values in the disposable page; evaluations return only static
    // codes, statuses and booleans, never credentials/cookies or response bodies.
    const request = (path, { method = "GET", body, csrf = "none", saveCsrf = false } = {}) =>
      page.evaluate(async ({ path, method, body, csrf, saveCsrf }) => {
        const headers = {};
        if (body !== undefined) headers["content-type"] = "application/json";
        if (csrf !== "none") headers["x-bfe-csrf"] =
          csrf === "current" ? window.__bfeCsrf : csrf === "previous" ? window.__bfePreviousCsrf : "invalid";
        const response = await fetch(path, {
          method, headers, credentials: "same-origin",
          ...(body === undefined ? {} : { body: JSON.stringify(body) }),
        });
        const json = await response.json();
        const hasCsrf = typeof json.csrfToken === "string" && json.csrfToken.length >= 32;
        const csrfRotated = hasCsrf && !!window.__bfeCsrf && json.csrfToken !== window.__bfeCsrf;
        if (saveCsrf && hasCsrf) {
          window.__bfePreviousCsrf = window.__bfeCsrf;
          window.__bfeCsrf = json.csrfToken;
        }
        return {
          status: response.status, error: json.error?.code ?? null,
          ok: json.ok === true, stepUp: json.stepUp === true,
          devices: Array.isArray(json.devices), hasCsrf, csrfRotated,
        };
      }, { path, method, body, csrf, saveCsrf });
    const expect = async (path, options, status, code) => {
      const result = await request(path, options);
      assert.equal(result.status, status);
      if (code) assert.equal(result.error, code);
      return result;
    };
    const deny = "/admin/devices/synthetic-nonexistent/deny";
    await expect("/admin/devices", {}, 401, "AUTH_REQUIRED");
    await expect("/admin/step-up", { method: "POST", body: { password } }, 401, "AUTH_REQUIRED");
    await expect(deny, { method: "POST", body: {} }, 401, "AUTH_REQUIRED");
    await expect("/admin/login", { method: "POST", body: { password: wrongPassword } }, 401, "AUTH_REQUIRED");
    const login = await expect("/admin/login", {
      method: "POST", body: { password }, saveCsrf: true,
    }, 200);
    assert.ok(login.ok && login.hasCsrf);
    const firstCookie = (await context.cookies()).find((cookie) => cookie.name === "bfe_admin");
    assert.ok(!!firstCookie, "Browser must accept the initial session cookie");
    const relogin = await expect("/admin/login", {
      method: "POST", body: { password }, saveCsrf: true,
    }, 200);
    assert.ok(relogin.ok && relogin.csrfRotated);
    const sessionCookie = (await context.cookies()).find((cookie) => cookie.name === "bfe_admin");
    assert.ok(!!sessionCookie, "Browser must accept the session cookie");
    assert.ok(sessionCookie.value !== firstCookie.value, "Login must rotate the cookie");
    assert.ok(sessionCookie.httpOnly);
    assert.equal(sessionCookie.sameSite, "Strict");
    assert.equal(sessionCookie.domain, "127.0.0.1");
    assert.equal(sessionCookie.path, "/admin");
    assert.ok(!(await page.evaluate(() => document.cookie.includes("bfe_admin="))));
    assert.ok(!(await context.cookies(`${origin}/outside-admin`)).some((cookie) => cookie.name === "bfe_admin"));
    assert.ok((await expect("/admin/devices", {}, 200)).devices);
    const replay = await newContext();
    await replay.addCookies([firstCookie]);
    const replayPage = await replay.newPage();
    assert.equal((await replayPage.goto(`${origin}/admin/session`)).status(), 401);
    assert.equal((await expect("/admin/session", {}, 200)).stepUp, false);
    await expect("/admin/step-up", { method: "POST", body: { password } }, 403, "FORBIDDEN");
    await expect("/admin/step-up", { method: "POST", body: { password }, csrf: "invalid" }, 403, "FORBIDDEN");
    await expect(deny, { method: "POST", body: {}, csrf: "current" }, 403, "STEPUP_REQUIRED");
    const stepped = await expect("/admin/step-up", {
      method: "POST", body: { password }, csrf: "current", saveCsrf: true,
    }, 200);
    assert.ok(stepped.ok && stepped.stepUp && stepped.csrfRotated);
    const steppedCookie = (await context.cookies()).find((cookie) => cookie.name === "bfe_admin");
    assert.ok(!!steppedCookie && steppedCookie.value !== sessionCookie.value, "Step-up must rotate the cookie");
    assert.equal((await expect("/admin/session", {}, 200)).stepUp, true);
    await expect(deny, { method: "POST", body: {}, csrf: "previous" }, 403, "FORBIDDEN");
    // NOT_FOUND proves step-up reached the actual service without minting any
    // pairing secret, enrolling a device, or modifying operator state.
    await expect(deny, { method: "POST", body: {}, csrf: "current" }, 404, "NOT_FOUND");
    await replay.addCookies([sessionCookie]);
    assert.equal((await replayPage.goto(`${origin}/admin/session`)).status(), 401);
    await expect("/admin/logout", { method: "POST" }, 403, "FORBIDDEN");
    await expect("/admin/logout", { method: "POST", csrf: "previous" }, 403, "FORBIDDEN");
    assert.ok((await expect("/admin/devices", {}, 200)).devices);
    assert.ok((await expect("/admin/logout", { method: "POST", csrf: "current" }, 200)).ok);
    assert.ok(!(await context.cookies()).some((cookie) => cookie.name === "bfe_admin"));
    await expect("/admin/devices", {}, 401, "AUTH_REQUIRED");
    await expect("/admin/session", {}, 401, "AUTH_REQUIRED");
    await replay.addCookies([steppedCookie]);
    assert.equal((await replayPage.goto(`${origin}/admin/devices`)).status(), 401);
    await replay.close();

    // The production app currently has no HTML admin entry/login routes.
    // shortcut: HTTP/browser auth only; add form interaction when a real UI ships.
    await expect("/admin", {}, 404);
    await expect("/admin/login", {}, 404);
    t.diagnostic("HTML admin login UI absent (GET /admin and GET /admin/login: 404); no form/UI gate acceptance claimed.");
    const auditText = readFileSync(join(stateDir, "audit.jsonl"), "utf8");
    for (const canary of [password, wrongPassword, firstCookie.value, sessionCookie.value, steppedCookie.value]) {
      assert.ok(!auditText.includes(canary) && !consoleText.some((text) => text.includes(canary)),
        "Synthetic credential must not appear in audit or captured browser diagnostics");
    }
    assert.ok(await page.evaluate(({ auditText, consoleText }) =>
      [window.__bfeCsrf, window.__bfePreviousCsrf].every((token) =>
        typeof token === "string" && !auditText.includes(token) && !consoleText.some((text) => text.includes(token))),
    { auditText, consoleText }), "CSRF must not appear in audit or browser diagnostics");
    assert.equal(pageErrors, 0, "No uncaught browser page errors");
    const records = auditText.trim().split(/\r?\n/).map((line) => JSON.parse(line));
    for (const type of ["auth.login", "auth.stepup", "auth.logout", "devices.list"]) {
      assert.ok(records.some((record) => record.type === type && record.outcome === "ok"));
    }
    t.diagnostic("Real HTTP: unauthenticated refusal; login; authenticated devices GET; HttpOnly/host/path cookie; CSRF; step-up rotation and old-session refusal; logout and revoked-cookie replay refusal; audit/console canaries.");
  } finally {
    try {
      await browser?.close();
    } finally {
      try {
        listener.closeAllConnections();
        if (listener.listening) await new Promise((resolve, reject) =>
          listener.close((error) => error ? reject(error) : resolve()));
      } finally {
        try {
          await admin?.close();
        } finally {
          if (fixtureCreated) rmSync(stateDir, { recursive: true, force: true });
        }
      }
    }
  }
});
