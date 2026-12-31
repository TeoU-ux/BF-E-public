import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { once } from "node:events";
import { existsSync, lstatSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer } from "node:https";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";
import { PROTOCOL_VERSION } from "@bfe/protocol";
import { TlsIdentity } from "../server/dist/tls-identity.js";

// Only run against an explicitly chosen emulator with the debug + test APKs installed.
const serial = process.argv[2];
assert.match(serial ?? "", /^emulator-\d+$/, "Specify the emulator serial, e.g. emulator-5570.");
const adbPath = join(process.env.ANDROID_HOME ?? join(process.env.LOCALAPPDATA, "Android", "Sdk"), "platform-tools", "adb.exe");
const exec = promisify(execFile);
const interrupt = new AbortController();
async function adb(...args) {
  try {
    const signal = args[1] === "am" ? interrupt.signal : undefined;
    const { stdout } = await exec(adbPath, ["-s", serial, ...args], { timeout: 180_000, signal });
    return stdout.trim();
  } catch {
    throw new Error(`ADB ${args[0]} failed on ${serial}. Check emulator connectivity.`);
  }
}
assert.equal(await adb("shell", "getprop", "ro.kernel.qemu"), "1", "Requires an Android emulator.");
const permission = "android.permission.ACCESS_LOCAL_NETWORK";
const pkg = "app.bfe.client.debug";
const api = Number(await adb("shell", "getprop", "ro.build.version.sdk"));
const packageInfo = await adb("shell", "dumpsys", "package", pkg);
assert.match(packageInfo, /pkgFlags=\[[^\]]*DEBUGGABLE/, "Install the debug APK first.");
const needsLocalAccess = api >= 37 && !/android\.permission\.ACCESS_LOCAL_NETWORK: granted=true/.test(packageInfo);
let granted = false;
const local = join(tmpdir(), "opencode");
const dir = mkdtempSync(join(existsSync(local) ? local : tmpdir(), "bfe-android-check-"));
const owned = lstatSync(dir, { bigint: true });
const servers = [];
const args = [];
const stop = () => interrupt.abort();
process.on("SIGINT", stop);
process.on("SIGTERM", stop);
// Android Emulator's built-in alias for the host's loopback interface.
const host = "10.0.2.2";

async function fixture(name, san = host, group = "X25519MLKEM768") {
  interrupt.signal.throwIfAborted();
  const stateDir = join(dir, name);
  const identity = new TlsIdentity({ stateDir, bindHosts: [san], algorithm: "EC-P256" });
  await identity.initialize();
  const pin = await identity.getFingerprint();
  assert.ok((await TlsIdentity.verify({ certPath: join(stateDir, "identity.crt"), host: san, pin })).ok);
  const hits = [];
  const errors = [];
  const server = createServer({
    key: readFileSync(join(stateDir, "identity.key")),
    cert: readFileSync(join(stateDir, "identity.crt")),
    minVersion: "TLSv1.3", ecdhCurve: group,
  }, (req, res) => {
    hits.push(req.method === "GET" && !req.headers.authorization && !req.headers.cookie ? req.url : "unexpected");
    if (req.url === "/redirect-test?code=308") {
      res.writeHead(308, { location: "/must-not-follow" }).end();
    } else if (req.url === "/api/v1/health") {
      res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ status: "ok", protocolVersion: PROTOCOL_VERSION }));
    } else res.writeHead(404).end();
  });
  server.on("tlsClientError", error => errors.push(error.code));
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  servers.push(server);
  args.push("-e", `bfe${name}Url`, `https://${host}:${server.address().port}`, "-e", `bfe${name}Pin`, pin.slice(7));
  return { hits, errors };
}

try {
  const health = await fixture("Demo");
  const wrongSan = await fixture("WrongSan", "192.0.2.1");
  const classical = await fixture("Classical", host, "X25519");
  const redirect = await fixture("Redirect");
  const suites = [
    [["app.bfe.client.ShellSecurityTest", "app.bfe.client.ConnectionCheckTest", "app.bfe.client.SampleWorkspaceTest"], 9],
    [["app.bfe.client.NamesActivityTest", "app.bfe.client.CodeReaderTest", "com.getcapacitor.myapp.ExampleInstrumentedTest"], 6],
    [["app.bfe.client.BfeTransportTest"], 7],
    [["app.bfe.client.DraftStoreTest"], 9],
  ];
  if (needsLocalAccess) {
    console.log("Temporarily granting the emulator debug package local-network access for 10.0.2.2.");
    await adb("shell", "pm", "grant", pkg, permission);
    granted = true;
  }
  // Give the WebView, editor and TLS checks separate processes and deadlines.
  for (const [suite, count] of suites) {
    const output = await adb("shell", "am", "instrument", "-w", "-e", "class", suite.join(","),
      ...args, "app.bfe.client.debug.test/androidx.test.runner.AndroidJUnitRunner");
    if (!new RegExp(`^OK \\(${count} tests\\)$`, "m").test(output) || /INSTRUMENTATION_FAILED|Failure|assumption failed|:\s*\.*I/m.test(output)) {
      console.error(output.split(/\r?\n/).filter(line => /^(Error in |Tests run:|FAILURES|OK \(|[ \t]+at app\.bfe\.client\.)/.test(line)).join("\n"));
      throw new Error(`Android checks failed or skipped: ${suite.join(", ")}.`);
    }
  }
  for (const phase of ["write", "read"]) {
    const output = await adb("shell", "am", "instrument", "-w", "-e", "class", "app.bfe.client.DraftRestartTest",
      "-e", "bfeDraftPhase", phase, `${pkg}.test/androidx.test.runner.AndroidJUnitRunner`);
    assert.ok(/^OK \(1 test\)$/m.test(output), `Draft restart ${phase} failed.`);
  }
  assert.deepEqual(health.hits, Array(4).fill("/api/v1/health"));
  assert.deepEqual(redirect.hits, ["/redirect-test?code=308"]);
  assert.deepEqual(wrongSan.hits, []);
  assert.deepEqual(classical.hits, []);
  assert.ok(classical.errors.includes("ERR_SSL_NO_SUITABLE_KEY_SHARE"), "Missing server-side group refusal");
} finally {
  for (const server of servers) {
    server.close();
    server.closeAllConnections();
  }
  try {
    const current = lstatSync(dir, { bigint: true });
    assert.ok(current.isDirectory() && current.ino === owned.ino && current.dev === owned.dev, "Directory identity changed; cleanup refused.");
    rmSync(dir, { recursive: true, maxRetries: 3 });
  } finally {
    if (granted) {
      try { await adb("shell", "pm", "revoke", pkg, permission); }
      catch { throw new Error(`Cleanup needed: adb -s ${serial} shell pm revoke ${pkg} ${permission}`); }
    }
    process.off("SIGINT", stop);
    process.off("SIGTERM", stop);
  }
}
interrupt.signal.throwIfAborted();
console.log("31 Android emulator checks and a two-process draft restart passed. Verified browsing, code reader, session edits, encrypted drafts, health, pin/SAN rejection, redirect refusal, cancellation and hybrid-only TLS.");
