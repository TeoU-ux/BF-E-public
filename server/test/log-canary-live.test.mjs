import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { createHash, X509Certificate } from "node:crypto";
import { once } from "node:events";
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { setGlobalProxyFromEnv } from "node:http";
import { Agent, request } from "node:https";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { test } from "node:test";
import { checkServerIdentity } from "node:tls";
import { fileURLToPath } from "node:url";
import { debuglog } from "node:util";
import { PROTOCOL_VERSION } from "@bfe/protocol";
import { WebSocket } from "ws";
import { PQ_TLS_GROUPS, PQ_TLS_MIN_VERSION } from "../dist/app.js";
import { AUDIT_FILES, AuditLog } from "../dist/audit-log.js";
import { DeviceTokenStore } from "../dist/device-tokens.js";
import { PairingService } from "../dist/pairing.js";
import { generateMlkemKeyPair } from "../dist/pairing-crypto.js";
import { PathGuard } from "../dist/pathguard.js";
import { RootsStore } from "../dist/roots-store.js";
import { SingleInstanceLock } from "../dist/single-instance.js";
import { StateInventory } from "../dist/state-inventory.js";

const HOST = "127.0.0.1";
const SINK_LIMIT = 128 * 1024;
const CHILD_CLOSE_MS = 5_000;
const LIVE_TEST = "disposable direct TLS and WSS startup keep credentials out of captured output and retained JSONL";
const DEBUG_REFUSAL = "Live canary refuses Node network debugging before fixture setup.";
const ioDeadline = () => ({ signal: AbortSignal.timeout(5_000) });

function refuseNetworkDebug() {
  const options = [...process.execArgv, process.env.NODE_OPTIONS ?? ""].join(" ");
  assert.ok(!["http", "https", "net", "tls"].some((section) => debuglog(section).enabled) &&
    !/--(?:trace[-_]tls|tls[-_]keylog)\b/.test(options), DEBUG_REFUSAL);
}

async function waitForClose(closed, timeout = CHILD_CLOSE_MS) {
  let timer;
  try {
    return await Promise.race([closed, new Promise((resolve) => {
      timer = setTimeout(() => resolve(null), timeout);
    })]);
  } finally {
    clearTimeout(timer);
  }
}

async function stopChild(child, closed, timeout = CHILD_CLOSE_MS) {
  let termination = "process stopped but child close is pending";
  if (child.exitCode === null && child.signalCode === null) {
    try {
      termination = child.kill() ? "termination requested" : "termination refused";
    } catch {
      termination = "termination failed";
    }
  }
  return { confirmed: (await waitForClose(closed, timeout)) !== null, termination };
}

async function cleanupFixture(fixture, child, closed, timeout) {
  const location = `tmpdir()/opencode/${basename(fixture)}`;
  if (child) {
    const stopped = await stopChild(child, closed, timeout);
    if (!stopped.confirmed) {
      child.stdout?.destroy();
      child.stderr?.destroy();
      child.channel?.unref();
      child.unref();
      return `Server exit unconfirmed (${stopped.termination}); retained ${location}.`;
    }
  }
  try {
    rmSync(fixture, { recursive: true, force: true, maxRetries: 3 });
  } catch {
    return `Could not remove ${location} after cleanup.`;
  }
}

async function alternatePorts() {
  const sockets = [createServer(), createServer()];
  try {
    return await Promise.all(sockets.map(async (socket) => {
      socket.listen(0, HOST);
      await once(socket, "listening");
      const { port } = socket.address();
      assert.ok(port !== 4700 && port !== 4701);
      return port;
    }));
  } finally {
    await Promise.all(sockets.map((socket) => new Promise((resolve) => socket.close(resolve))));
  }
}

function provision(stateDir, rootDir, origin) {
  const original = process.env.BFE_STATE_DIR;
  process.env.BFE_STATE_DIR = stateDir;
  try {
    const inventory = new StateInventory();
    inventory.ensurePrivateState();
    const lock = new SingleInstanceLock({ stateDir, bootId: inventory.bootId });
    lock.acquire();
    try {
      const securityStore = inventory.initializeSecurityState({ allowCreate: true });
      try {
        const pepper = readFileSync(join(stateDir, "pepper.bin"));
        const tokenStore = new DeviceTokenStore({ stateDir, pepper, securityStore });
        const guard = new PathGuard({ protectedDirs: [stateDir] });
        const rootsStore = new RootsStore({ stateDir, guard, securityStore });
        tokenStore.load();
        rootsStore.load();
        const root = rootsStore.register(rootsStore.preview({ path: rootDir, label: "Live canary" }).previewToken);
        const pairing = new PairingService({ stateDir, pepper, tokenStore, securityStore,
          serverInfo: { serverId: "11111111-1111-4111-8111-111111111111", url: origin, fp: null } });
        const { qr } = pairing.mint({ tokenClass: "apk", rights: { [root.id]: { read: true, edit: false } } });
        const exchange = { pairingToken: qr.pair, protocolVersion: PROTOCOL_VERSION,
          deviceName: "Synthetic canary", ephemeralPublicKeyB64: generateMlkemKeyPair().publicKeySpkiB64 };
        const { deviceId, receipt } = pairing.exchange(exchange);
        pairing.approvePending(deviceId, pairing.pendingCode(deviceId));
        const { token, deliveryId } = pairing.status(receipt);
        pairing.ack(receipt, deliveryId);
        return { pepper, rootId: root.id, deviceId, exchange, receipt, token, deliveryId };
      } finally {
        securityStore.close();
      }
    } finally {
      lock.release();
    }
  } finally {
    if (original === undefined) delete process.env.BFE_STATE_DIR;
    else process.env.BFE_STATE_DIR = original;
  }
}

function capture(stream) {
  const chunks = [];
  let bytes = 0;
  stream.on("data", (chunk) => {
    bytes += chunk.length;
    if (bytes <= SINK_LIMIT) chunks.push(chunk);
  });
  return () => {
    assert.ok(bytes <= SINK_LIMIT, "captured output exceeded the fixture limit");
    return Buffer.concat(chunks).toString("utf8");
  };
}

const percentEncode = (value) => [...Buffer.from(value)].map((byte) =>
  `%${byte.toString(16).padStart(2, "0").toUpperCase()}`).join("");

function credentialForms(value) {
  assert.ok(typeof value === "string" && value.length >= 32, "synthetic credential shape");
  const encoded = percentEncode(value);
  return new Set([value, encodeURIComponent(value), encoded, encoded.toLowerCase()]);
}

test(LIVE_TEST,
  { timeout: 90_000 }, async (t) => {
    refuseNetworkDebug();
    const base = join(tmpdir(), "opencode");
    mkdirSync(base, { recursive: true });
    const fixture = mkdtempSync(join(base, "bfe-log-canary-live-"));
    const stateDir = join(fixture, "state");
    const rootDir = join(fixture, "data");
    const lockPath = join(stateDir, "server.lock");
    const sockets = new Set();
    const agent = new Agent({ proxyEnv: {}, maxCachedSessions: 0 });
    let child;
    let closed;
    let failure;
    let stage = "private fixture setup";
    try {
      mkdirSync(rootDir);
      let proxyHits = 0;
      const proxy = createServer((socket) => {
        proxyHits++;
        socket.destroy();
      });
      t.after(() => new Promise((resolve) => proxy.close(resolve)));
      proxy.listen(0, HOST);
      await once(proxy, "listening");
      const restoreProxy = setGlobalProxyFromEnv({ HTTPS_PROXY: `http://${HOST}:${proxy.address().port}`, NO_PROXY: "" });
      t.after(restoreProxy);
      const [port, adminPort] = await alternatePorts();
      const origin = `https://${HOST}:${port}`;
      const { pepper, rootId, deviceId, exchange, receipt, token, deliveryId } = provision(stateDir, rootDir, origin);

      stage = "direct server startup";
      const env = { ...process.env, BFE_STATE_DIR: stateDir, BFE_BIND: HOST,
        BFE_API_PORT: String(port), BFE_ADMIN_PORT: String(adminPort) };
      for (const key of ["BFE_STATE_FORMAT", "NODE_OPTIONS", "NODE_TEST_CONTEXT", "NODE_TLS_REJECT_UNAUTHORIZED"]) delete env[key];
      const entry = new URL("../dist/index.js", import.meta.url).href;
      child = spawn(process.execPath, ["--input-type=module", "-e", `
        process.on("message", (message) => { if (message === "shutdown") process.emit("SIGTERM"); });
        await import(${JSON.stringify(entry)});
        process.send("ready");
      `], { env, stdio: ["ignore", "pipe", "pipe", "ipc"], windowsHide: true });
      child.on("error", () => {});
      closed = new Promise((resolve) => child.once("close", (code, signal) => resolve({ code, signal })));
      const stdout = capture(child.stdout);
      const stderr = capture(child.stderr);
      const [ready] = await Promise.race([
        once(child, "message", { signal: AbortSignal.timeout(20_000) }),
        closed.then(() => []),
      ]);
      assert.equal(ready, "ready");
      assert.equal(existsSync(lockPath), true);

      stage = "fixture TLS verification options";
      const { fp } = JSON.parse(readFileSync(join(stateDir, "identity.json"), "utf8"));
      assert.ok(/^sha256-[a-f0-9]{64}$/.test(fp));
      const tls = {
        ca: readFileSync(join(stateDir, "identity.crt")), minVersion: PQ_TLS_MIN_VERSION, ecdhCurve: PQ_TLS_GROUPS,
        rejectUnauthorized: true,
        checkServerIdentity(host, cert) {
          const error = checkServerIdentity(host, cert);
          if (error) return error;
          const spki = new X509Certificate(cert.raw).publicKey.export({ type: "spki", format: "der" });
          if (`sha256-${createHash("sha256").update(spki).digest("hex")}` !== fp) {
            return new Error("Synthetic server SPKI mismatch");
          }
        },
      };
      stage = "credential-free proxy control";
      await assert.rejects(new Promise((resolve, reject) => {
        request(`${origin}/api/v1/health`, { ...tls, ...ioDeadline() }, (response) => {
          response.resume();
          resolve();
        }).once("error", reject).end();
      }));
      assert.equal(proxyHits, 1, "the loopback sentinel intercepted the global-agent control");
      proxyHits = 0;

      stage = "verified HTTPS and issued ticket";
      const call = (path, { method = "GET", headers = {}, body } = {}) => new Promise((resolve, reject) => {
        const payload = body === undefined ? undefined : JSON.stringify(body);
        const req = request(`${origin}/api/v1/${path}`, { ...tls, ...ioDeadline(), agent, method,
          headers: { ...headers, ...(payload === undefined ? {} : {
            "content-type": "application/json", "content-length": Buffer.byteLength(payload),
          }) } }, (res) => {
          let text = "";
          res.setEncoding("utf8");
          res.on("data", (chunk) => {
            text += chunk;
            if (text.length > SINK_LIMIT) req.destroy(new Error("Synthetic response exceeded the fixture limit"));
          });
          res.once("error", reject);
          res.once("end", () => resolve({ status: res.statusCode, json: () => JSON.parse(text) }));
        });
        req.once("error", reject);
        req.end(payload);
      });
      const headers = { authorization: `Bearer ${token}` };
      assert.equal((await call("health")).status, 200);
      assert.equal((await call("bridge-ticket", { method: "POST" })).status, 401);
      const roots = await call("roots", { headers });
      assert.equal(roots.status, 200);
      assert.ok(roots.json().roots.some((root) => root.rootId === rootId));
      const info = await call("info", { headers });
      assert.equal(info.status, 200);
      const issued = await call("bridge-ticket", { method: "POST", headers });
      assert.equal(issued.status, 200);
      const { ticket } = issued.json();
      assert.ok(/^[A-Za-z0-9_-]{43}$/.test(ticket));

      stage = "live WSS welcome, sync and replay controls";
      const connect = (query) => {
        const ws = new WebSocket(`wss://${HOST}:${port}/bridge?ticket=${query}`,
          { ...tls, agent, origin, handshakeTimeout: 5_000, maxPayload: SINK_LIMIT });
        sockets.add(ws);
        ws.on("error", () => {});
        ws.once("close", () => sockets.delete(ws));
        return ws;
      };
      const encodedUpgrade = connect(percentEncode(ticket));
      const [, response] = await once(encodedUpgrade, "unexpected-response", ioDeadline());
      response.resume();
      encodedUpgrade.terminate();
      assert.equal(response.statusCode, 401);

      const ws = connect(ticket);
      await once(ws, "open", ioDeadline());
      const send = async (frame) => {
        const reply = once(ws, "message", ioDeadline());
        ws.send(JSON.stringify(frame));
        return JSON.parse((await reply)[0].toString());
      };
      const welcome = await send({ type: "hello", protocolVersion: PROTOCOL_VERSION, appVersion: "0.1.0" });
      assert.equal(welcome.type, "welcome");
      assert.deepEqual(welcome.protocolVersion, PROTOCOL_VERSION);
      assert.ok(typeof welcome.bootId === "string" && welcome.bootId.length > 0);
      assert.equal(welcome.bootId, info.json().bootId);
      assert.deepEqual(await send({ type: "sync", openFiles: [] }), { type: "stale", files: [] });
      assert.equal((await once(connect(ticket), "close", ioDeadline()))[0], 4401);

      stage = "credential-bearing live denials";
      assert.equal((await call(`roots?token=${percentEncode(token)}`)).status, 401);
      assert.equal((await call(`pairing/exchange?pairingToken=${percentEncode(exchange.pairingToken)}`,
        { method: "POST", body: exchange })).status, 401);
      assert.equal((await call(`pairing/status?receipt=${percentEncode(receipt)}`,
        { headers: { "x-bfe-receipt": receipt } })).status, 401);
      assert.equal((await call("pairing/ack", { method: "POST", headers: { "x-bfe-receipt": receipt },
        body: { deliveryId } })).status, 401);
      stage = "explicit HTTPS and WSS proxy isolation";
      assert.equal(proxyHits, 0, "no HTTPS or WSS connections used the loopback proxy sentinel");

      stage = "cooperative shutdown";
      const bridgeClosed = once(ws, "close", ioDeadline());
      const shutdown = new Promise((resolve) => {
        child.send("shutdown", (error) => resolve(error ? null : closed));
      });
      const [, result] = await Promise.all([bridgeClosed, waitForClose(shutdown)]);
      assert.deepEqual(result, { code: 0, signal: null });
      assert.equal(existsSync(lockPath), false);

      stage = "scanner positive controls";
      const credentials = [token, ticket, exchange.pairingToken, receipt, deliveryId];
      const forms = credentials.map(credentialForms);
      const leaks = (text) => forms.some((variants) => [...variants].some((form) => text.includes(form)));
      assert.equal(leaks("static scanner control"), false);
      for (const variants of forms) {
        for (const form of variants) assert.equal(leaks(`in-memory control: ${form}`), true);
      }
      stage = "captured server stdout";
      const out = stdout();
      assert.equal(leaks(out), false, "credential in server stdout");
      assert.ok(out.includes(`BF&E server listening on ${origin}`));
      assert.ok(out.includes(`BF&E bridge listening on wss://${HOST}:${port}/bridge`));
      stage = "captured server stderr";
      const err = stderr();
      assert.equal(leaks(err), false, "credential in server stderr");
      stage = "retained JSONL credential scan and activity";
      const files = readdirSync(stateDir).filter((name) => /^audit(?:-unauth)?\.jsonl(?:\.\d+)?$/.test(name));
      assert.ok(files.every((name) => AUDIT_FILES.includes(name)));
      const logs = new Map(files.map((name) => {
        const path = join(stateDir, name);
        const stat = lstatSync(path);
        assert.ok(stat.isFile() && stat.nlink === 1 && stat.size <= SINK_LIMIT);
        const text = readFileSync(path, "utf8");
        assert.equal(leaks(text), false, "credential in retained JSONL");
        return [name, text];
      }));
      const records = (name) => logs.get(name).trim().split(/\r?\n/).map((line) => JSON.parse(line));
      assert.ok(records("audit.jsonl").some((record) =>
        record.type === "roots.read" && record.deviceId === deviceId && record.outcome === "ok"));
      assert.ok(records("audit-unauth.jsonl").some((record) =>
        record.type === "pairing.exchange" && record.outcome === "denied" &&
        record.srcClass === "direct" && record.reason === "credentials"));
      assert.equal(new AuditLog({ stateDir, pepper }).verifyChain().ok, true);
      t.diagnostic(`Scanned ${credentials.length} credential values, stdout, stderr (${Buffer.byteLength(err)} bytes), and ${files.length} retained JSONL files.`);
      t.diagnostic("Access logging is disabled. Rotation, SQLite authority rows and Serve/proxy sinks are outside this test.");
    } catch {
      // Transport errors can include the original request URL; keep failure output static.
      failure = `Live canary failed at ${stage}; credential and sink contents withheld.`;
    } finally {
      for (const ws of sockets) ws.terminate();
      agent.destroy();
      const report = await cleanupFixture(fixture, child, closed);
      if (report) {
        t.diagnostic(report);
        failure ??= report;
      }
    }
    if (failure) assert.fail(failure);
  });

test("Node network debug is refused before a live canary fixture is created", () => {
  const fixture = mkdtempSync(join(tmpdir(), "bfe-canary-debug-"));
  try {
    const env = { ...process.env, TMP: fixture, TEMP: fixture, TMPDIR: fixture, NODE_DEBUG: "hTtP*" };
    delete env.NODE_TEST_CONTEXT;
    delete env.NODE_OPTIONS;
    const result = spawnSync(process.execPath, ["--test", `--test-name-pattern=^${LIVE_TEST}$`,
      fileURLToPath(import.meta.url)], { env, encoding: "utf8", maxBuffer: SINK_LIMIT, timeout: 20_000 });
    assert.equal(result.status, 1, "debug-only subprocess must refuse");
    assert.ok(result.stdout.includes(DEBUG_REFUSAL), "static debug refusal expected");
    assert.equal(readdirSync(fixture).length, 0, "debug refusal precedes scratch setup");
  } finally {
    rmSync(fixture, { recursive: true, force: true, maxRetries: 3 });
  }
});

test("live canary cleanup retains scratch until child close is confirmed", async () => {
  const base = join(tmpdir(), "opencode");
  mkdirSync(base, { recursive: true });
  const pending = new Promise(() => {});
  for (const [result, termination] of [[false, "termination refused"], [new Error(), "termination failed"],
    [true, "termination requested"]]) {
    const fixture = mkdtempSync(join(base, "bfe-canary-cleanup-"));
    let detached = false;
    const child = {
      exitCode: null, signalCode: null,
      kill() {
        if (result instanceof Error) throw result;
        return result;
      },
      unref() { detached = true; },
    };
    try {
      const report = await cleanupFixture(fixture, child, pending, 20);
      assert.equal(report, `Server exit unconfirmed (${termination}); retained tmpdir()/opencode/${basename(fixture)}.`);
      assert.equal(existsSync(fixture), true);
      assert.equal(detached, true);
      child.exitCode = 0;
      assert.equal(await cleanupFixture(fixture, child, Promise.resolve({ code: 0, signal: null }), 20), undefined);
      assert.equal(existsSync(fixture), false);
    } finally {
      rmSync(fixture, { recursive: true, force: true, maxRetries: 3 });
    }
  }
});
