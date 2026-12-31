import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { ensurePrivateDirectory } from "../dist/windows-state-acl.js";
import { join } from "node:path";
import { test, describe } from "node:test";
import { fileURLToPath } from "node:url";
import { AdminAuth } from "../dist/admin-auth.js";
import { runCli } from "../dist/cli.js";
import { SingleInstanceLock } from "../dist/single-instance.js";

const PASSWORD = "correct horse battery staple";
const HOST = "127.0.0.1:4701";

function res(status, body, headers = {}) {
  const text = body === undefined ? "" : JSON.stringify(body);
  const lower = Object.fromEntries(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), v]));
  return {
    status,
    headers: {
      get(name) {
        const v = lower[name.toLowerCase()];
        return v === undefined ? null : Array.isArray(v) ? v[0] : v;
      },
      getSetCookie() {
        const v = lower["set-cookie"];
        return v === undefined ? [] : Array.isArray(v) ? v : [v];
      },
    },
    text: async () => text,
    json: async () => JSON.parse(text),
  };
}

// Fake fetch: records every call; `handler(call)` returns a response.
// Default auth flow: login -> cookie1/csrf1, step-up -> cookie2/csrf2.
function harness(handler, env = {}, promptPassword, promptPairingCode) {
  const calls = [];
  const lines = [];
  const fetchFn = async (url, init) => {
    const call = {
      url,
      method: init.method,
      redirect: init.redirect,
      headers: init.headers,
      body: init.body ? JSON.parse(init.body) : undefined,
    };
    calls.push(call);
    const out = handler(call);
    assert.ok(out, `no fake response for ${call.method} ${call.url}`);
    return out;
  };
  const run = (argv, extraEnv = {}) =>
    runCli(argv, {
      fetchFn,
      env: { BFE_ADMIN_PASSWORD: PASSWORD, ...env, ...extraEnv },
      stdout: (line) => lines.push(line),
      promptPassword,
      promptPairingCode,
    });
  return { calls, lines, run, out: () => lines.join("\n") };
}

function authHandler(extra) {
  return (call) => {
    if (call.url.endsWith("/admin/login")) {
      assert.equal(call.body.password, PASSWORD);
      return res(200, { ok: true, csrfToken: "csrf-1" }, { "set-cookie": "bfe_admin=cookie-1; HttpOnly; Path=/admin" });
    }
    if (call.url.endsWith("/admin/step-up")) {
      return res(200, { ok: true, csrfToken: "csrf-2", stepUp: true }, { "set-cookie": "bfe_admin=cookie-2; HttpOnly; Path=/admin" });
    }
    return extra(call);
  };
}

describe("bfe admin CLI", () => {
  function scratch(t) {
    const parent = mkdtempSync(join(tmpdir(), "bfe-cli-"));
    const stateDir = join(parent, "state");
    ensurePrivateDirectory(stateDir);
    t.after(() => rmSync(parent, { recursive: true, force: true }));
    return stateDir;
  }

  test("offline enrollment works before first startup, never replaces a password or sends HTTP", async (t) => {
    const stateDir = scratch(t);
    const h = harness(() => res(500, {}), { BFE_STATE_DIR: stateDir });
    const cmd = ["admin", "set-password"];
    assert.equal(await h.run(cmd), 0);
    assert.ok(!existsSync(join(stateDir, "server.lock")));
    const path = join(stateDir, "admin.json");
    const enrolled = readFileSync(path, "utf8");
    assert.match(JSON.parse(enrolled).hash, /^\$argon2id\$/);
    assert.equal(await h.run(cmd, { BFE_ADMIN_PASSWORD: "a different password" }), 1);
    assert.equal(readFileSync(path, "utf8"), enrolled);
    assert.ok((await new AdminAuth({ stateDir }).verifyPassword(PASSWORD)).ok);
    assert.equal(h.calls.length, 0);
    assert.ok(!h.out().includes(PASSWORD));
  });

  test("enrollment refuses an active server, then holds the lock during the prompt and releases on failure", async (t) => {
    const stateDir = scratch(t);
    const path = join(stateDir, "admin.json");
    const placeholder = JSON.stringify({ hash: null, createdAt: null });
    writeFileSync(path, placeholder);
    const lock = new SingleInstanceLock({ stateDir });
    const cmd = ["admin", "set-password"];
    const h = harness(() => res(500, {}), { BFE_STATE_DIR: stateDir });
    lock.acquire();
    assert.equal(await h.run(cmd), 1);
    assert.match(h.out(), /running|stop/i);
    assert.ok(existsSync(lock.path));
    lock.release();
    let protectedPrompt = false;
    const code = await runCli(cmd, {
      env: { BFE_STATE_DIR: stateDir },
      fetchFn: async () => assert.fail(),
      stdout: () => {},
      promptPassword: async () => {
        assert.throws(() => lock.acquire(), /already running/);
        protectedPrompt = true;
        return "short";
      },
    });
    assert.ok(protectedPrompt);
    assert.notEqual(code, 0);
    assert.ok(!existsSync(lock.path));
    assert.equal(readFileSync(path, "utf8"), placeholder);
    assert.equal(await h.run(cmd), 0);
  });

  test("refuses password arguments and corrupt admin state without echoing credentials", async (t) => {
    const stateDir = scratch(t);
    const path = join(stateDir, "admin.json");
    const h = harness(() => res(500, {}), { BFE_STATE_DIR: stateDir });
    assert.equal(await h.run(["admin", "set-password", PASSWORD]), 2);
    assert.equal(await h.run(["login", `--password=${PASSWORD}`]), 2);
    assert.equal(h.calls.length, 0);
    assert.ok(!existsSync(path));
    writeFileSync(path, "{broken");
    assert.equal(await h.run(["admin", "set-password"]), 1);
    assert.equal(readFileSync(path, "utf8"), "{broken");
    assert.ok(!h.out().includes(PASSWORD));
  });

  test("compiled bin has a shebang and runs through a symlink", (t) => {
    const cli = fileURLToPath(new URL("../dist/cli.js", import.meta.url));
    assert.match(readFileSync(cli, "utf8"), /^#!\/usr\/bin\/env node\r?\n/);
    const link = join(scratch(t), "bfe");
    try {
      symlinkSync(cli, link, "file");
    } catch (err) {
      if (err.code === "EPERM") return t.skip("file symlinks require Windows Developer Mode or elevation");
      throw err;
    }
    const result = spawnSync(process.execPath, [link, "--help"], { encoding: "utf8" });
    assert.equal(result.status, 0);
    assert.match(result.stdout, /bfe admin set-password/);
  });

  test("status: GET /admin/session with BFE_ADMIN_COOKIE + host header", async () => {
    const h = harness(
      () => res(200, { ok: true, stepUp: false, stepUpExpiresAt: null }),
      { BFE_ADMIN_URL: undefined, BFE_ADMIN_PASSWORD: undefined, BFE_ADMIN_COOKIE: "bfe_admin=abc" },
    );
    const code = await h.run(["status"]);
    assert.equal(code, 0);
    assert.equal(h.calls.length, 1);
    assert.equal(h.calls[0].method, "GET");
    assert.equal(h.calls[0].url, "http://127.0.0.1:4701/admin/session");
    assert.equal(h.calls[0].headers.cookie, "bfe_admin=abc");
    assert.equal(h.calls[0].headers.host, HOST);
    assert.match(h.out(), /"ok": true/);
  });

  test("status without credentials or a prompt is a usage error and makes no call", async () => {
    const h = harness(() => res(200, {}), { BFE_ADMIN_PASSWORD: undefined });
    const code = await h.run(["status"]);
    assert.equal(code, 2);
    assert.equal(h.calls.length, 0);
    assert.match(h.out(), /use a terminal or set BFE_ADMIN_PASSWORD/);
  });

  test("status prompts for a password when no credentials are supplied", async () => {
    const prompts = [];
    const h = harness(authHandler(() => res(200, { ok: true })), { BFE_ADMIN_PASSWORD: undefined }, async (label) => {
      prompts.push(label);
      return PASSWORD;
    });
    assert.equal(await h.run(["status"]), 0);
    assert.deepEqual(prompts, ["Admin password: "]);
    assert.deepEqual(h.calls.map((c) => `${c.method} ${c.url}`), [
      "POST http://127.0.0.1:4701/admin/login",
      "GET http://127.0.0.1:4701/admin/session",
    ]);
    assert.equal(h.calls[1].headers.cookie, "bfe_admin=cookie-1");
    assert.doesNotMatch(h.out(), /cookie-1|csrf-1/);
    assert.ok(!h.out().includes(PASSWORD));
  });

  test("login keeps credentials in memory and requests no elevated privileges", async () => {
    const h = harness(authHandler(() => res(500, {})));
    const code = await h.run(["login"]);
    assert.equal(code, 0);
    assert.deepEqual(h.calls.map((c) => `${c.method} ${c.url}`), [
      "POST http://127.0.0.1:4701/admin/login",
    ]);
    assert.doesNotMatch(h.out(), /cookie-1|csrf-1|export/);
    assert.ok(!h.out().includes(PASSWORD), "password leaked to stdout");
  });

  test("pair --browser: step-up session, CSRF + host headers, QR JSON + correlation note, no password", async () => {
    const qr = { v: 1, serverId: "s1", url: "https://127.0.0.1:4700", fp: null, pair: "PAIRSECRET", proto: { major: 1, minor: 2 }, securityEpoch: 1, ttlSeconds: 120 };
    const h = harness(authHandler((call) => {
      if (call.url.endsWith("/admin/pairing")) return res(200, { qr, expiresAt: "2026-12-18T12:02:00.000Z" });
      return res(500, {});
    }));
    const code = await h.run(["pair", "--browser", "--root", "root-1:read,edit", "--root=root-2:read"]);
    assert.equal(code, 0);
    const mint = h.calls.at(-1);
    assert.equal(mint.method, "POST");
    assert.equal(mint.url, "http://127.0.0.1:4701/admin/pairing");
    assert.deepEqual(mint.body, {
      tokenClass: "browser",
      rights: { "root-1": { read: true, edit: true }, "root-2": { read: true, edit: false } },
    });
    // rotated (stepped-up) session is used for the privileged call
    assert.equal(mint.headers.cookie, "bfe_admin=cookie-2");
    assert.equal(mint.headers["x-bfe-csrf"], "csrf-2");
    assert.equal(mint.headers.host, HOST);
    assert.match(h.out(), /"pair": "PAIRSECRET"/);
    assert.match(h.out(), /[Cc]orrelation code/);
    assert.ok(!h.out().includes(PASSWORD), "password leaked to stdout");
  });

  test("pair without --root is a usage error and makes no call", async () => {
    const h = harness(() => res(200, {}));
    const code = await h.run(["pair"]);
    assert.equal(code, 2);
    assert.equal(h.calls.length, 0);
  });

  test("devices list/approve/deny/revoke hit the right methods, URLs and headers", async () => {
    const phoneCode = "012345";
    const cases = [
      { argv: ["devices", "list"], method: "GET", url: "http://127.0.0.1:4701/admin/devices" },
      { argv: ["devices", "approve", "dev-1"], method: "POST", url: "http://127.0.0.1:4701/admin/devices/dev-1/approve" },
      { argv: ["devices", "deny", "dev-1"], method: "POST", url: "http://127.0.0.1:4701/admin/devices/dev-1/deny" },
      { argv: ["devices", "revoke", "dev-1"], method: "DELETE", url: "http://127.0.0.1:4701/admin/devices/dev-1" },
    ];
    for (const c of cases) {
      const h = harness(authHandler(() => res(200, { ok: true, devices: [] })), {}, undefined, async () => phoneCode);
      const code = await h.run(c.argv);
      assert.equal(code, 0, c.argv.join(" "));
      const call = h.calls.at(-1);
      assert.equal(call.method, c.method);
      assert.equal(call.url, c.url);
      assert.equal(call.headers.host, HOST);
      if (c.method !== "GET") {
        assert.equal(call.headers["x-bfe-csrf"], "csrf-2", "mutations need stepped-up CSRF");
        assert.equal(call.headers.cookie, "bfe_admin=cookie-2");
      }
      if (c.argv[1] === "approve") assert.deepEqual(call.body, { phoneCode });
      assert.ok(!h.out().includes(phoneCode));
      assert.ok(!h.out().includes(PASSWORD));
    }
  });

  test("approve requires interactive code entry and does not accept a code in argv", async () => {
    const h = harness(() => res(200, {}));
    assert.equal(await h.run(["devices", "approve", "dev-1"]), 2);
    assert.equal(await h.run(["devices", "approve", "dev-1", "012345"]), 2);
    assert.equal(h.calls.length, 0);
    assert.ok(!h.out().includes("012345"));
  });

  test("roots add: preview then register with the preview token (--writable)", async () => {
    const h = harness(authHandler((call) => {
      if (call.url.endsWith("/admin/roots/preview")) {
        return res(200, { previewToken: "tok-1", canonicalPath: "E:\\data", label: "Data", expiresInSeconds: 300 });
      }
      if (call.url.endsWith("/admin/roots")) return res(200, { root: { id: "root-9", label: "Data", writable: true } });
      return res(500, {});
    }));
    const code = await h.run(["roots", "add", "E:\\data", "Data", "--writable"]);
    assert.equal(code, 0);
    const preview = h.calls.find((c) => c.url.endsWith("/admin/roots/preview"));
    assert.equal(preview.method, "POST");
    assert.deepEqual(preview.body, { path: "E:\\data", label: "Data", writable: true });
    assert.equal(preview.headers["x-bfe-csrf"], "csrf-2");
    const register = h.calls.at(-1);
    assert.equal(register.method, "POST");
    assert.equal(register.url, "http://127.0.0.1:4701/admin/roots");
    assert.deepEqual(register.body, { previewToken: "tok-1" });
    assert.ok(!h.out().includes(PASSWORD));
  });

  test("roots list: ordinary login and authenticated GET without step-up", async () => {
    const data = { roots: [{ id: "root-9", label: "Data", writable: true }] };
    const h = harness(authHandler(() => res(200, data)));
    assert.equal(await h.run(["roots", "list"]), 0);
    assert.equal(h.calls.length, 2);
    assert.equal(h.calls[1].method, "GET");
    assert.equal(h.calls[1].url, "http://127.0.0.1:4701/admin/roots");
    assert.equal(h.calls[1].headers.cookie, "bfe_admin=cookie-1");
    assert.deepEqual(JSON.parse(h.out()), data);
  });

  test("all requests forbid redirects, including requests carrying credentials", async () => {
    const h = harness(authHandler(() => res(307, {})));
    assert.equal(await h.run(["devices", "revoke", "dev-1"]), 1);
    assert.deepEqual(h.calls.map((c) => c.redirect), ["error", "error", "error"]);
    assert.ok(!h.out().includes(PASSWORD));
  });

  test("non-loopback BFE_ADMIN_URL is refused before any call", async () => {
    const h = harness(() => res(200, {}), { BFE_ADMIN_URL: "http://evil.example:4701" });
    const code = await h.run(["status"]);
    assert.equal(code, 2);
    assert.equal(h.calls.length, 0);
  });

  test("server errors surface code/message without leaking the password", async () => {
    const h = harness((call) => {
      if (call.url.endsWith("/admin/login")) return res(401, { error: { code: "AUTH_REQUIRED", message: PASSWORD } });
      return res(500, {});
    });
    const code = await h.run(["login"]);
    assert.equal(code, 1);
    assert.match(h.out(), /401 AUTH_REQUIRED/);
    assert.ok(!h.out().includes(PASSWORD));
  });
});
