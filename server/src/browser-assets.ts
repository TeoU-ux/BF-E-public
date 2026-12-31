import { closeSync, fstatSync, lstatSync, openSync, readFileSync, realpathSync } from "node:fs";
import { join, resolve } from "node:path";
import type { FastifyInstance } from "fastify";

const bundle = /^assets\/[A-Za-z0-9_-]+-[A-Za-z0-9_-]{8}\.(?:js|css)$/;

function snapshot(path: string): Buffer | undefined {
  const file = lstatSync(path, { bigint: true, throwIfNoEntry: false });
  if (!file?.isFile() || file.nlink !== 1n || realpathSync.native(path) !== path) return;
  const fd = openSync(path, "r");
  try {
    const opened = fstatSync(fd, { bigint: true });
    if (opened.dev !== file.dev || opened.ino !== file.ino || opened.nlink !== 1n) return;
    return readFileSync(fd);
  } finally {
    closeSync(fd);
  }
}

function referencedBundles(root: string, index: Buffer): Set<string> {
  const files = new Set<string>();
  for (const [, file] of index.toString().matchAll(/\s(?:src|href)=["']\/(assets\/[^"']+)["']/g)) {
    if (bundle.test(file)) files.add(file);
  }

  // Older builds have only the HTML references. A stale manifest must not extend them.
  const vite = join(root, ".vite");
  if (!lstatSync(vite, { throwIfNoEntry: false })?.isDirectory()) return files;
  const bytes = snapshot(join(vite, "manifest.json"));
  if (!bytes) return files;
  let manifest: Record<string, Record<string, unknown>>;
  try {
    manifest = JSON.parse(bytes.toString());
  } catch {
    return files;
  }
  const entry = manifest?.["index.html"];
  if (entry?.isEntry !== true || typeof entry.file !== "string" || !entry.file.endsWith(".js") || !files.has(entry.file)) return files;

  // Import keys are opaque manifest lookups, never filesystem paths. A Set handles cycles.
  const keys = new Set(["index.html"]);
  for (const key of keys) {
    const chunk = manifest[key];
    if (typeof chunk?.file !== "string" || !bundle.test(chunk.file)) continue;
    files.add(chunk.file);
    if (Array.isArray(chunk.css)) {
      for (const css of chunk.css) {
        if (typeof css === "string" && css.endsWith(".css") && bundle.test(css)) files.add(css);
      }
    }
    for (const imports of [chunk.imports, chunk.dynamicImports]) {
      if (!Array.isArray(imports)) continue;
      for (const ref of imports) if (typeof ref === "string") keys.add(ref);
    }
  }
  return files;
}

/** Register on the dev-loopback listener only. Re-register after rebuilding the client. */
export function registerBrowserAssets(app: FastifyInstance, dir: string): void {
  const build = resolve(dir);
  if (!lstatSync(build, { throwIfNoEntry: false })?.isDirectory()) return;
  const root = realpathSync.native(build);
  const index = snapshot(join(root, "index.html"));
  if (!index) return;

  // Exact routes over startup snapshots keep request data out of filesystem operations.
  function serve(url: string, type: string, bytes: Buffer): void {
    app.get(url, (req, reply) => {
      // Some browsers require an explicit WebSocket origin in addition to 'self'.
      const host = req.headers.host ?? "";
      const ws = /^(?:127\.0\.0\.1|localhost|\[::1\]):\d{1,5}$/i.test(host) ? ` ws://${host}` : "";
      return reply.headers({
        "Content-Security-Policy": `default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self'${ws}; img-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'none'; worker-src 'none'`,
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
        "Cross-Origin-Resource-Policy": "same-origin",
        "Cache-Control": url === "/" ? "no-cache" : "public, max-age=31536000, immutable",
      }).type(`${type}; charset=utf-8`).send(bytes);
    });
  }

  serve("/", "text/html", index);
  const assets = join(root, "assets");
  if (!lstatSync(assets, { throwIfNoEntry: false })?.isDirectory()) return;
  for (const file of referencedBundles(root, index)) {
    const bytes = snapshot(join(root, file));
    if (bytes) serve(`/${file}`, file.endsWith(".js") ? "text/javascript" : "text/css", bytes);
  }
}
