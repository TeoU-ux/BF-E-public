import assert from "node:assert/strict";
import { linkSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import Fastify from "fastify";
import { registerBrowserAssets } from "../dist/browser-assets.js";

const js = "index-D7_pLyG_.js";
const css = "index-DtCzlkt3.css";
const html = `<!doctype html>
<script type="module" crossorigin src="/assets/${js}"></script>
<link rel="stylesheet" crossorigin href="/assets/${css}">`;

function fixture(t) {
  const tmp = mkdtempSync(join(tmpdir(), "bfe-browser-"));
  const dir = join(tmp, "dist");
  const assets = join(dir, "assets");
  const app = Fastify();
  t.after(async () => {
    await app.close();
    rmSync(tmp, { recursive: true, force: true });
  });
  mkdirSync(assets, { recursive: true });
  writeFileSync(join(dir, "index.html"), html);
  return { app, dir, assets, tmp };
}

test("serves the Vite entry and its bundles with SECURITY §2.6 headers", async (t) => {
  const { app, dir, assets } = fixture(t);
  writeFileSync(join(assets, js), "export {};");
  writeFileSync(join(assets, css), "body {}");
  registerBrowserAssets(app, dir);
  writeFileSync(join(assets, js), "replacement");

  for (const [url, type, body] of [
    ["/", "text/html", html],
    [`/assets/${js}?v=1`, "text/javascript", "export {};"],
    [`/assets/${css}`, "text/css", "body {}"],
  ]) {
    const res = await app.inject({ url, headers: { host: "localhost:4700" } });
    assert.equal(res.statusCode, 200);
    assert.equal(res.headers["content-type"].split(";")[0], type);
    assert.equal(res.body, body);
    if (url === "/") assert.equal(res.headers["cache-control"], "no-cache");
    assert.equal(res.headers["x-content-type-options"], "nosniff");
    assert.equal(res.headers["referrer-policy"], "no-referrer");
    const directives = res.headers["content-security-policy"].split("; ");
    for (const rule of [
      "default-src 'self'", "script-src 'self'", "style-src 'self' 'unsafe-inline'",
      "img-src 'self' data:", "object-src 'none'", "base-uri 'self'", "frame-ancestors 'none'",
    ]) assert.ok(directives.includes(rule), rule);
    assert.match(directives.find((d) => d.startsWith("connect-src ")), /^connect-src 'self'( ws:\/\/localhost:4700)?$/);
  }
});

test("serves only hashed JS and CSS reachable from the matching Vite entry", async (t) => {
  const { app, dir, assets } = fixture(t);
  const session = "session-H6kCoIPc.js";
  const bridge = "bridge-B2sgSjKw.js";
  const shared = "generated-_DzDR5u5.js";
  const style = "session-DtCzlkt3.css";
  const unused = "unused-12345678.js";
  const files = [js, css, session, bridge, shared, style];
  for (const name of [...files, unused, "plain.js", `${shared}.map`]) writeFileSync(join(assets, name), name);
  mkdirSync(join(dir, ".vite"));
  writeFileSync(join(dir, ".vite", "manifest.json"), JSON.stringify({
    "index.html": { file: `assets/${js}`, isEntry: true, dynamicImports: ["session", "bridge"], css: [`assets/${css}`] },
    session: { file: `assets/${session}`, imports: ["shared"], css: [`assets/${style}`] },
    bridge: {
      file: `assets/${bridge}`,
      imports: ["session", "shared", "plain", "missing", "map", "traversal"],
      assets: [`assets/${unused}`],
      css: [`assets/${unused}`],
    },
    shared: { file: `assets/${shared}`, imports: ["session"] },
    plain: { file: "assets/plain.js" },
    map: { file: `assets/${shared}.map` },
    traversal: { file: `assets/../assets/${unused}` },
    unused: { file: `assets/${unused}`, isEntry: true },
  }));
  registerBrowserAssets(app, dir);
  writeFileSync(join(assets, bridge), "replacement");
  for (const name of files) {
    const res = await app.inject(`/assets/${name}`);
    assert.equal(res.statusCode, 200, name);
    assert.equal(res.body, name);
    assert.equal(res.headers["content-type"].split(";")[0], name.endsWith(".js") ? "text/javascript" : "text/css");
    assert.equal(res.headers["x-content-type-options"], "nosniff");
  }
  for (const url of ["/.vite/manifest.json", `/assets/${unused}`, "/assets/plain.js", `/assets/${shared}.map`]) {
    assert.equal((await app.inject(url)).statusCode, 404, url);
  }
});

test("a stale, malformed or linked manifest cannot add routes", async (t) => {
  for (const kind of ["stale", "malformed", "junction", "hardlink"]) {
    const { app, dir, assets, tmp } = fixture(t);
    const vite = join(dir, ".vite");
    const extra = "extra-12345678.js";
    writeFileSync(join(assets, js), "entry");
    writeFileSync(join(assets, extra), "private");
    if (kind === "junction") {
      const outside = join(tmp, "outside");
      mkdirSync(outside);
      symlinkSync(outside, vite, "junction");
    } else mkdirSync(vite);
    writeFileSync(join(vite, "manifest.json"), kind === "malformed" ? "{" : JSON.stringify({
      "index.html": { file: kind === "stale" ? "assets/index-12345678.js" : `assets/${js}`, isEntry: true, imports: ["extra"] },
      extra: { file: `assets/${extra}` },
    }));
    if (kind === "hardlink") linkSync(join(vite, "manifest.json"), join(tmp, "outside"));
    registerBrowserAssets(app, dir);
    assert.equal((await app.inject(`/assets/${js}`)).body, "entry", kind);
    assert.equal((await app.inject(`/assets/${extra}`)).statusCode, 404, kind);
  }
});

test("no fallback, directory listing, maps, private files or unreferenced bundles", async (t) => {
  const { app, dir, assets } = fixture(t);
  const privateFiles = [".env", "private.key", "config.json", `${js}.map`, "secret-12345678.js"];
  for (const file of privateFiles) writeFileSync(join(assets, file), "private");
  writeFileSync(join(dir, ".env"), "private");
  app.get("/api/v1/health", () => ({ status: "ok" }));
  registerBrowserAssets(app, dir);
  assert.deepEqual((await app.inject("/api/v1/health")).json(), { status: "ok" });
  for (const url of [
    "/api/missing", "/admin", "/bridge", "/browse", "/.env", "/assets", "/assets/",
    "/assets/%2e%2e%2f.env", "/assets/..%5c.env", "/assets/nested/index.html",
    ...privateFiles.map((name) => `/assets/${name}`),
  ]) {
    assert.equal((await app.inject(url)).statusCode, 404, url);
  }
});

test("refuses junctions at the build root and assets directory", async (t) => {
  const { app, dir, tmp, assets } = fixture(t);
  const alias = join(tmp, "alias");
  const outside = join(tmp, "outside");
  mkdirSync(outside);
  writeFileSync(join(outside, js), "private");
  symlinkSync(dir, alias, "junction");
  registerBrowserAssets(app, alias);
  assert.equal((await app.inject("/")).statusCode, 404);

  const other = Fastify();
  t.after(() => other.close());
  rmSync(assets, { recursive: true });
  symlinkSync(outside, assets, "junction");
  registerBrowserAssets(other, dir);
  assert.equal((await other.inject(`/assets/${js}`)).statusCode, 404);
});

test("refuses hard-linked files", async (t) => {
  const { app, dir, tmp, assets } = fixture(t);
  writeFileSync(join(tmp, "outside"), "private");
  linkSync(join(tmp, "outside"), join(assets, js));
  registerBrowserAssets(app, dir);
  assert.equal((await app.inject(`/assets/${js}`)).statusCode, 404);
});

test("refuses symbolic links to files even within the build", async (t) => {
  const { app, dir, assets } = fixture(t);
  try {
    symlinkSync(join(dir, "index.html"), join(assets, js), "file");
  } catch (error) {
    if (process.platform === "win32" && error.code === "EPERM") return t.skip("requires symlink privilege");
    throw error;
  }
  registerBrowserAssets(app, dir);
  assert.equal((await app.inject(`/assets/${js}`)).statusCode, 404);
});
