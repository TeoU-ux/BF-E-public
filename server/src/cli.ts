#!/usr/bin/env node
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { createInterface } from "node:readline";
import { AdminAuth, AdminError } from "./admin-auth.js";
import { SingleInstanceLock } from "./single-instance.js";
import { StateInventory } from "./state-inventory.js";
import { assertPrivateFiles, ensurePrivateDirectory } from "./windows-state-acl.js";

/**
 * Loopback admin client. Only initial enrollment writes state offline,
 * under the server's own lock (SECURITY §5.1/§5.1b).
 */

export interface CliFetchResponse {
  status: number;
  headers?: {
    get?: (name: string) => string | null;
    getSetCookie?: () => string[];
  };
  text?: () => Promise<string>;
  json?: () => Promise<unknown>;
}

export type CliFetchFn = (
  url: string,
  init: { method: string; headers: Record<string, string>; body?: string; redirect: "error" },
) => Promise<CliFetchResponse>;

export interface CliDeps {
  fetchFn: CliFetchFn;
  env: Record<string, string | undefined>;
  stdout: (line: string) => void;
  promptPassword?: (label: string) => Promise<string>;
  promptPairingCode?: () => Promise<string>;
}

const DEFAULT_BASE = "http://127.0.0.1:4701";
const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "[::1]"]);

const USAGE = [
  "Usage: bfe <command> [options]",
  "  bfe admin set-password  (first enrollment only; stop the server first)",
  "  bfe status",
  "  bfe login",
  "  bfe roots list",
  "  bfe roots add <path> <label> [--writable]",
  "  bfe pair [--browser] --root <id>:read,edit [--root <id>:read ...]",
  "  bfe devices list | approve <id> (prompts for phone code) | deny <id> | revoke <id>",
  "Env: BFE_ADMIN_URL (default http://127.0.0.1:4701, loopback only),",
  "     BFE_STATE_DIR (same as server), BFE_ADMIN_COOKIE, BFE_ADMIN_CSRF",
  "Password: hidden terminal prompt or BFE_ADMIN_PASSWORD in the process environment.",
];

class UsageError extends Error {}

async function promptHidden(label: string, noTerminal: string): Promise<string> {
  if (!process.stdin.isTTY || !process.stderr.isTTY) {
    throw new UsageError(noTerminal);
  }
  // Terminal mode disables OS echo. No output stream means readline cannot echo edits.
  const input = createInterface({ input: process.stdin, terminal: true, historySize: 0 });
  try {
    process.stderr.write(label);
    return await new Promise<string>((resolve, reject) => {
      input.once("line", resolve);
      input.once("close", () => reject(new UsageError("input cancelled")));
    });
  } finally {
    input.close();
    process.stderr.write("\n");
  }
}

async function password(deps: CliDeps, enroll = false): Promise<string> {
  if (deps.env.BFE_ADMIN_PASSWORD) return deps.env.BFE_ADMIN_PASSWORD;
  if (!deps.promptPassword) throw new UsageError("use a terminal or set BFE_ADMIN_PASSWORD");
  const value = await deps.promptPassword(enroll ? "New admin password (12+ characters): " : "Admin password: ");
  if (!value) throw new UsageError("password is required");
  if (enroll && value !== await deps.promptPassword("Confirm admin password: ")) {
    throw new UsageError("passwords do not match");
  }
  return value;
}

async function enrollAdmin(deps: CliDeps): Promise<number> {
  const stateDir = deps.env.BFE_STATE_DIR ?? new StateInventory().stateDir;
  if (!stateDir) throw new UsageError("BFE_STATE_DIR cannot be empty");
  const lock = new SingleInstanceLock({ stateDir });
  try {
    ensurePrivateDirectory(stateDir);
    lock.acquire();
  } catch {
    deps.stdout("error: cannot lock state; stop the running BF&E server and check state directory access");
    return 1;
  }
  try {
    // AdminAuth treats unreadable state as absent. Only accept a missing file or inventory placeholder.
    try {
      const path = join(stateDir, "admin.json");
      assertPrivateFiles([path]);
      const record = JSON.parse(readFileSync(path, "utf8"));
      if (record?.hash !== null || record.createdAt != null) {
        deps.stdout("error: admin already enrolled or invalid admin state; refusing to overwrite");
        return 1;
      }
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
    }
    await new AdminAuth({ stateDir }).enroll(await password(deps, true));
    deps.stdout("Admin password enrolled. You can now start the BF&E server.");
    return 0;
  } catch (err) {
    if (err instanceof UsageError) throw err;
    deps.stdout(err instanceof AdminError ? `error: ${err.message}` : "error: unable to enroll admin; check admin state");
    return 1;
  } finally {
    lock.release();
  }
}

interface Session {
  cookie: string;
  csrf: string;
}

export async function runCli(argv: string[], deps: CliDeps): Promise<number> {
  const { env, stdout } = deps;
  const print = (line: string) => stdout(line);

  const [cmd, sub, ...rest] = argv;
  if (cmd === "admin") {
    if (sub !== "set-password" || rest.length) {
      print("error: usage: bfe admin set-password");
      return 2;
    }
    try {
      return await enrollAdmin(deps);
    } catch (err) {
      print(err instanceof UsageError ? `error: ${err.message}` : "error: unable to enroll admin");
      return err instanceof UsageError ? 2 : 1;
    }
  }

  let baseUrl: URL;
  try {
    baseUrl = new URL(env.BFE_ADMIN_URL ?? DEFAULT_BASE);
  } catch {
    print("error: BFE_ADMIN_URL is not a valid URL");
    return 2;
  }
  if (!LOOPBACK_HOSTS.has(baseUrl.hostname) || !["http:", "https:"].includes(baseUrl.protocol)
    || baseUrl.username || baseUrl.password || baseUrl.pathname !== "/" || baseUrl.search || baseUrl.hash) {
    print("error: BFE_ADMIN_URL must point at loopback (127.0.0.1/localhost/[::1])");
    return 2;
  }
  const host = baseUrl.host;

  const readBody = async (res: CliFetchResponse): Promise<unknown> => {
    try {
      if (typeof res.text === "function") {
        const text = await res.text();
        if (!text) return null;
        try {
          return JSON.parse(text) as unknown;
        } catch {
          return null;
        }
      }
      if (typeof res.json === "function") return await res.json();
    } catch {
      return null;
    }
    return null;
  };

  const setCookieOf = (res: CliFetchResponse): string | undefined => {
    const h = res.headers;
    if (!h) return undefined;
    let raw: string | string[] | undefined;
    if (typeof h.getSetCookie === "function") raw = h.getSetCookie()[0];
    else if (typeof h.get === "function") raw = h.get("set-cookie") ?? undefined;
    else raw = (h as Record<string, unknown>)["set-cookie"] as string | string[] | undefined;
    if (Array.isArray(raw)) raw = raw[0];
    return typeof raw === "string" ? raw.split(";")[0].trim() : undefined;
  };

  interface HttpResult {
    status: number;
    data: unknown;
    setCookie?: string;
  }

  const request = async (
    method: string,
    path: string,
    opts: { cookie?: string; csrf?: string; body?: unknown } = {},
  ): Promise<HttpResult> => {
    const headers: Record<string, string> = { host };
    if (opts.cookie) headers.cookie = opts.cookie;
    if (opts.csrf) headers["x-bfe-csrf"] = opts.csrf;
    const init: Parameters<CliFetchFn>[1] = { method, headers, redirect: "error" };
    if (opts.body !== undefined) {
      headers["content-type"] = "application/json";
      init.body = JSON.stringify(opts.body);
    }
    const res = await deps.fetchFn(`${baseUrl.origin}${path}`, init);
    return { status: res.status, data: await readBody(res), setCookie: setCookieOf(res) };
  };

  const failHttp = (result: HttpResult): number => {
    const code = (result.data as { error?: { code?: string } } | null)?.error?.code;
    print(`error: HTTP ${result.status}${code && /^[A-Z_]{1,48}$/.test(code) ? ` ${code}` : ""}`);
    return 1;
  };

  class HttpFailure extends Error {
    constructor(public readonly exitCode: number) {
      super("http failure");
    }
  }

  const envCookie = env.BFE_ADMIN_COOKIE;
  const envCsrf = env.BFE_ADMIN_CSRF ?? env.BFE_ADMIN_CSRF_TOKEN;

  const login = async (pw: string): Promise<Session> => {
    const res = await request("POST", "/admin/login", { body: { password: pw } });
    if (res.status !== 200) throw new HttpFailure(failHttp(res));
    const csrf = (res.data as { csrfToken?: string } | null)?.csrfToken;
    if (!res.setCookie?.startsWith("bfe_admin=") || typeof csrf !== "string" || !csrf) throw new UsageError("login response missing cookie/CSRF token");
    return { cookie: res.setCookie, csrf };
  };

  const loginStepUp = async (pw: string): Promise<Session> => {
    const first = await login(pw);
    const res = await request("POST", "/admin/step-up", {
      cookie: first.cookie,
      csrf: first.csrf,
      body: { password: pw },
    });
    if (res.status !== 200) throw new HttpFailure(failHttp(res));
    const csrf = (res.data as { csrfToken?: string } | null)?.csrfToken;
    if (!res.setCookie?.startsWith("bfe_admin=") || res.setCookie === first.cookie
      || typeof csrf !== "string" || !csrf || csrf === first.csrf) {
      throw new UsageError("step-up response missing rotated credentials");
    }
    return { cookie: res.setCookie, csrf };
  };

  const sessionFor = async (stepUp: boolean): Promise<Session> => {
    if (envCookie && (!stepUp || (envCsrf && !env.BFE_ADMIN_PASSWORD))) {
      return { cookie: envCookie, csrf: envCsrf ?? "" };
    }
    return stepUp ? loginStepUp(await password(deps)) : login(await password(deps));
  };

  try {
    if (!cmd || cmd === "--help" || cmd === "-h" || cmd === "help") {
      for (const line of USAGE) print(line);
      return cmd ? 0 : 2;
    }

    if (cmd === "status") {
      const session = await sessionFor(false);
      const res = await request("GET", "/admin/session", { cookie: session.cookie });
      if (res.status !== 200) return failHttp(res);
      print(JSON.stringify(res.data, null, 2));
      return 0;
    }

    if (cmd === "login") {
      if (argv.length !== 1) throw new UsageError("usage: bfe login");
      await login(await password(deps));
      print("Admin login successful. Credentials are kept in memory for this command only.");
      return 0;
    }

    if (cmd === "roots" && sub === "list") {
      const session = await sessionFor(false);
      const res = await request("GET", "/admin/roots", { cookie: session.cookie });
      if (res.status !== 200) return failHttp(res);
      print(JSON.stringify(res.data, null, 2));
      return 0;
    }

    if (cmd === "roots" && sub === "add") {
      {
        const writable = rest.includes("--writable");
        const positional = rest.filter((a) => a !== "--writable");
        const [path, label] = positional;
        if (!path || !label || positional.length !== 2) {
          throw new UsageError("usage: bfe roots add <path> <label> [--writable]");
        }
        const session = await sessionFor(true);
        const preview = await request("POST", "/admin/roots/preview", {
          cookie: session.cookie,
          csrf: session.csrf,
          body: { path, label, writable },
        });
        if (preview.status !== 200) return failHttp(preview);
        print(JSON.stringify(preview.data, null, 2));
        const previewToken = (preview.data as { previewToken?: string } | null)?.previewToken;
        if (!previewToken) throw new UsageError("preview response missing previewToken");
        const registered = await request("POST", "/admin/roots", {
          cookie: session.cookie,
          csrf: session.csrf,
          body: { previewToken },
        });
        if (registered.status !== 200) return failHttp(registered);
        print(JSON.stringify(registered.data, null, 2));
        return 0;
      }
      return 0;
    }

    if (cmd === "pair") {
      let tokenClass: "apk" | "browser" = "apk";
      const rights: Record<string, { read: boolean; edit: boolean }> = {};
      const pairArgs = [sub, ...rest].filter((a): a is string => a !== undefined);
      for (let i = 0; i < pairArgs.length; i++) {
        const arg = pairArgs[i];
        if (arg === "--browser") tokenClass = "browser";
        else if (arg === "--root" || arg.startsWith("--root=")) {
          const spec = arg === "--root" ? pairArgs[++i] : arg.slice("--root=".length);
          if (!spec) throw new UsageError("usage: bfe pair [--browser] --root <id>:read,edit");
          const sep = spec.lastIndexOf(":");
          if (sep <= 0) throw new UsageError(`invalid --root "${spec}" (expected <id>:read,edit)`);
          const rootId = spec.slice(0, sep);
          const perms = spec.slice(sep + 1).split(",").map((s) => s.trim()).filter(Boolean);
          if (perms.length === 0 || perms.some((p) => p !== "read" && p !== "edit")) {
            throw new UsageError(`invalid rights in --root "${spec}" (allowed: read,edit)`);
          }
          rights[rootId] = { read: perms.includes("read"), edit: perms.includes("edit") };
        } else {
          throw new UsageError(`unknown pair option: ${arg}`);
        }
      }
      if (Object.keys(rights).length === 0) throw new UsageError("usage: bfe pair [--browser] --root <id>:read,edit");
      const session = await sessionFor(true);
      const res = await request("POST", "/admin/pairing", {
        cookie: session.cookie,
        csrf: session.csrf,
        body: { tokenClass, rights },
      });
      if (res.status !== 200) return failHttp(res);
      print(JSON.stringify(res.data, null, 2));
      print("Correlation code: compare the six-digit code shown on the phone with `bfe devices list`. If they match, run `bfe devices approve <deviceId>` and enter the code from the phone.");
      return 0;
    }

    if (cmd === "devices") {
      if (sub === "list") {
        const session = await sessionFor(false);
        const res = await request("GET", "/admin/devices", { cookie: session.cookie });
        if (res.status !== 200) return failHttp(res);
        print(JSON.stringify(res.data, null, 2));
        return 0;
      }
      if (sub === "approve" || sub === "deny" || sub === "revoke") {
        const [id] = rest;
        if (!id || rest.length !== 1) throw new UsageError(`usage: bfe devices ${sub} <id>`);
        let body: { phoneCode?: string } = {};
        if (sub === "approve") {
          if (!deps.promptPairingCode) throw new UsageError("device approval requires an interactive terminal");
          const phoneCode = await deps.promptPairingCode();
          if (phoneCode.length !== 6 || !/^[0-9]{6}$/.test(phoneCode)) {
            throw new UsageError("enter the six-digit code shown on the phone");
          }
          body = { phoneCode };
        }
        const session = await sessionFor(true);
        const encoded = encodeURIComponent(id);
        const res =
          sub === "revoke"
            ? await request("DELETE", `/admin/devices/${encoded}`, { cookie: session.cookie, csrf: session.csrf })
            : await request("POST", `/admin/devices/${encoded}/${sub}`, { cookie: session.cookie, csrf: session.csrf, body });
        if (res.status !== 200) return failHttp(res);
        print(sub === "approve" ? "Device approved." : JSON.stringify(res.data, null, 2));
        return 0;
      }
      throw new UsageError(`unknown devices subcommand: ${sub ?? ""}`);
    }

    throw new UsageError(`unknown command: ${cmd}`);
  } catch (err) {
    if (err instanceof HttpFailure) return err.exitCode;
    if (err instanceof UsageError) {
      print(`error: ${err.message}`);
      return 2;
    }
    print("error: admin request failed; check the loopback listener");
    return 1;
  }
}

if (import.meta.main) {
  runCli(process.argv.slice(2), {
    fetchFn: fetch,
    promptPassword: (label) => promptHidden(label, "use a terminal or set BFE_ADMIN_PASSWORD"),
    promptPairingCode: () => promptHidden("Enter the six-digit code shown on the phone: ", "device approval requires an interactive terminal"),
    env: process.env,
    stdout: (line) => process.stdout.write(`${line}\n`),
  }).then((code) => {
    process.exitCode = code;
  });
}
