import assert from "node:assert/strict";
import { fileURLToPath } from "node:url";
import { test } from "node:test";
import { build } from "vite";

async function bundle(base) {
  const { output } = await build({
    root: fileURLToPath(new URL("../", import.meta.url)),
    configFile: false,
    logLevel: "silent",
    base,
    build: { write: false },
  });
  const chunks = output.filter((part) => part.type === "chunk");
  return {
    html: output.find((part) => part.fileName === "index.html").source,
    code: chunks.map((chunk) => chunk.code).join("\n"),
    modules: chunks.flatMap((chunk) => chunk.moduleIds).join("\n").replaceAll("\\", "/"),
  };
}

test("browser build includes the explorer and pairing transport", async () => {
  const { html, modules } = await bundle("/");
  assert.match(html, /BF&amp;E/);
  assert.match(html, /viewport-fit=cover/);
  assert.match(modules, /\/src\/session\.ts/);
  assert.match(modules, /\/src\/bridge\.ts/);
  assert.match(modules, /\/src\/api\/generated\/index\.ts/);
  assert.doesNotMatch(modules, /\/src\/(?:apk|samples)\.ts/);
});

test("APK build excludes browser transport, pairing controls and credentials", async () => {
  const { html, code, modules } = await bundle("./");
  assert.match(modules, /\/src\/apk\.ts/);
  assert.match(modules, /\/src\/samples\.ts/);
  assert.doesNotMatch(code, /checkConnection|registerPlugin|\/api\/v1\//);
  assert.match(code, /Sample files/);
  assert.doesNotMatch(modules, /\/src\/(?:session\.ts|bridge\.ts|api\/generated\/)/);
  assert.doesNotMatch(html + code, /sessionStorage|pairingToken|\/bridge-ticket|\/pairing\/|QR payload|spikeFetch/);
});
