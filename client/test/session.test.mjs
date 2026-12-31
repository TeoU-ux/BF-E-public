import assert from "node:assert/strict";
import { createHmac, createPublicKey, encapsulate, randomBytes, randomUUID } from "node:crypto";
import { test } from "node:test";
import { PROTOCOL_VERSION, SECURITY_EPOCH } from "@bfe/protocol";
import { registerHooks } from "node:module";
import { readFileSync } from "node:fs";
import { disconnect, getToken, pair, requestToken, resume } from "../src/session.ts";

const secret = () => randomBytes(32).toString("base64url");
const dev = "http://127.0.0.1:4700";

function browser(t, origin = dev) {
  const storage = new Map();
  globalThis.window = {
    location: new URL(origin),
    sessionStorage: {
      getItem: key => storage.get(key) ?? null,
      setItem: (key, value) => storage.set(key, value),
      removeItem: key => storage.delete(key),
    },
  };
  t.after(() => {
    disconnect();
    delete globalThis.window;
  });
  const qr = {
    v: 1, serverId: randomUUID(), url: origin, fp: null, pair: secret(),
    proto: PROTOCOL_VERSION, securityEpoch: SECURITY_EPOCH + 1, ttlSeconds: 120,
  };
  const health = { status: "ok", protocolVersion: PROTOCOL_VERSION };
  const info = {
    ...health, serverId: qr.serverId, securityEpoch: qr.securityEpoch,
    bootId: randomUUID(), appVersion: "0.1.0", supportedMajors: [PROTOCOL_VERSION.major],
  };
  const receipt = secret();
  const delivery = { status: "approved", token: secret(), deliveryId: randomUUID() };
  const calls = [];
  const controller = new AbortController();
  const state = {
    storage, calls, health, info, qr, delivery, controller,
    start: (payload = JSON.stringify(qr)) => pair(payload, "Test browser", code => {
      state.code = code;
    }, controller.signal),
  };
  t.mock.method(globalThis, "fetch", async (input, init) => {
    const url = new URL(input, origin);
    const headers = new Headers(init.headers);
    const body = init.body && JSON.parse(init.body);
    calls.push({ url, init, headers, body });
    if (state.intercept) {
      const response = state.intercept(url.pathname, init);
      if (response) return response;
    }
    switch (url.pathname) {
      case "/api/v1/health": return Response.json(health);
      case "/api/v1/pairing/exchange": {
        const key = createPublicKey({
          key: Buffer.from(body.ephemeralPublicKeyB64, "base64url"), format: "der", type: "spki",
        });
        state.algorithm = key.asymmetricKeyType;
        const { ciphertext, sharedKey } = encapsulate(key);
        const mac = createHmac("sha256", sharedKey).update("bfe-pair-code").digest();
        state.expected = String(mac.readUInt32BE() % 1_000_000).padStart(6, "0");
        return Response.json({
          status: "pending", pendingId: randomUUID(), deviceId: randomUUID(), receipt,
          ciphertextB64: ciphertext.toString("base64url"),
        });
      }
      case "/api/v1/pairing/status":
        state.correctReceipt = headers.get("X-BFE-Receipt") === receipt;
        return Response.json(delivery);
      case "/api/v1/info":
        state.correctBearer = headers.get("Authorization") === `Bearer ${delivery.token}`;
        return Response.json(info);
      case "/api/v1/pairing/ack":
        state.acked = headers.get("X-BFE-Receipt") === receipt && body.deliveryId === delivery.deliveryId;
        state.storedBeforeAck = [...storage.values()].some(value => value.includes(delivery.token));
        state.activeBeforeAck = getToken();
        return Response.json({ status: "acked" });
      default: return new Response(null, { status: 404 });
    }
  });
  return state;
}

test("Node accepts browser SPKI and derives the same code; storage precedes ack", async t => {
  const s = browser(t);
  assert.equal(await resume(), false);
  await s.start();
  assert.equal(s.algorithm, "ml-kem-768");
  assert.match(s.code, /^\d{6}$/);
  assert.ok(s.expected === s.code);
  const exchange = s.calls[1].body;
  assert.equal(exchange.tokenClass, "browser");
  assert.equal(exchange.deviceName, "Test browser");
  assert.deepEqual(exchange.protocolVersion, PROTOCOL_VERSION);
  assert.ok(exchange.pairingToken === s.qr.pair);
  assert.ok(s.correctReceipt && s.correctBearer && s.acked && s.storedBeforeAck);
  assert.equal(s.activeBeforeAck, null);
  assert.ok(getToken() === s.delivery.token);
  for (const { url, init } of s.calls) {
    assert.equal(url.origin, dev);
    assert.equal(url.search, "");
    assert.equal(init.redirect, "error");
    assert.equal(init.mode, "same-origin");
    assert.equal(init.cache, "no-store");
    assert.equal(init.credentials, "omit");
  }
  assert.equal(s.storage.size, 1);
  assert.ok(![...s.storage.values()][0].includes(s.qr.pair));
  disconnect();
  assert.equal(getToken(), null);
  assert.equal(s.storage.size, 0);
});

test("the complete CLI pairing JSON works without accepting other wrappers or origins", async t => {
  const s = browser(t);
  const expiresAt = new Date(Date.now() + 120_000).toISOString();
  for (const wrapper of [
    { qr: s.qr }, { qr: s.qr, expiresAt, extra: true }, { qr: s.qr, expiresAt: "invalid" },
    { qr: { ...s.qr, url: "http://127.0.0.1:4701" }, expiresAt },
    { qr: { ...s.qr, fp: secret() }, expiresAt },
  ]) await assert.rejects(s.start(JSON.stringify(wrapper)));
  assert.equal(s.calls.length, 0);
  await s.start(JSON.stringify({ qr: s.qr, expiresAt }, null, 2));
  assert.ok(s.acked && s.correctBearer);
});

test("HTTPS session resumes only after fresh health and authenticated info", async t => {
  const s = browser(t, "https://pc.example");
  await s.start();
  const reloaded = await import("../src/session.ts?reload");
  assert.equal(reloaded.getToken(), null);
  s.calls.length = 0;
  assert.equal(await reloaded.resume(), true);
  assert.deepEqual(s.calls.map(c => c.url.pathname), ["/api/v1/health", "/api/v1/info"]);
  assert.ok(reloaded.getToken() === s.delivery.token);
  s.info.securityEpoch++;
  assert.equal(await reloaded.resume(), false);
  assert.equal(reloaded.getToken(), null);
  assert.equal(s.storage.size, 0);
});

test("invalid QR, other origin, LAN HTTP and APK fail before requests", async t => {
  const s = browser(t);
  for (const change of [
    { v: 2 }, { fp: secret() }, { url: dev + "/#x" }, { url: "http://127.0.0.1:4701" },
    { url: "http://name@127.0.0.1:4700" }, { pair: "bad" }, { serverId: "bad" },
    { ttlSeconds: 121 }, { ttlSeconds: 0 }, { securityEpoch: SECURITY_EPOCH - 1 },
    { extra: true }, { proto: { ...PROTOCOL_VERSION, extra: true } }, { proto: { major: 2, minor: 0 } },
  ]) {
    await assert.rejects(s.start(JSON.stringify({ ...s.qr, ...change })), { message: "Pairing failed" });
  }
  await assert.rejects(s.start(" ".repeat(2048) + JSON.stringify(s.qr)));
  await assert.rejects(s.start(`{${s.qr.pair}`), { message: "Pairing failed" });
  window.location = new URL("http://192.168.1.2:4700");
  s.qr.url = window.location.origin;
  await assert.rejects(s.start());
  window.location = new URL("https://localhost");
  window.Capacitor = {};
  s.qr.url = window.location.origin;
  await assert.rejects(s.start());
  assert.equal(await resume(), false);
  assert.equal(s.calls.length, 0);
});

test("incompatible health or redirects stop before exchange", async t => {
  const s = browser(t);
  s.health.protocolVersion = { major: 1, minor: 0 };
  await assert.rejects(s.start(), { status: 426 });
  s.intercept = () => Response.redirect("https://other.example");
  await assert.rejects(s.start());
  assert.deepEqual(s.calls.map(c => c.url.pathname), ["/api/v1/health", "/api/v1/health"]);
});

test("incompatible resume clears credentials and reports an update is needed", async t => {
  const s = browser(t);
  await s.start();
  s.info.supportedMajors = [];
  await assert.rejects(resume(), { status: 426 });
  assert.equal(getToken(), null);
  assert.equal(s.storage.size, 0);
});

test("incompatible delivery acknowledgement removes the saved session and reports 426", async t => {
  const s = browser(t);
  s.intercept = path => path.endsWith("/ack") && new Response(null, { status: 426 });
  await assert.rejects(s.start(), { status: 426 });
  assert.equal(getToken(), null);
  assert.equal(s.storage.size, 0);
});

test("wrong identity, epoch, protocol or inaccessible storage never ack", async t => {
  const s = browser(t);
  for (const change of [
    { serverId: randomUUID() }, { securityEpoch: s.qr.securityEpoch + 1 },
    { supportedMajors: [] }, { protocolVersion: { major: 2, minor: 0 } },
  ]) {
    const old = s.info;
    const info = { ...old, ...change };
    s.intercept = path => path.endsWith("/info") && Response.json(info);
    await assert.rejects(s.start(), { message: "Pairing failed" });
  }
  s.intercept = undefined;
  window.sessionStorage.setItem = () => { throw new Error(s.delivery.token); };
  await assert.rejects(s.start(), { message: "Pairing failed" });
  assert.equal(s.acked, undefined);
  assert.equal(getToken(), null);
  assert.equal(s.storage.size, 0);
});

test("abort stops pending polls and disconnect cancels an outstanding resume", async t => {
  const s = browser(t);
  s.intercept = path => {
    if (path.endsWith("/status")) {
      setImmediate(() => s.controller.abort());
      return Response.json({ status: "pending" });
    }
  };
  await assert.rejects(s.start(), { name: "AbortError" });
  assert.equal(s.calls.filter(c => c.url.pathname.endsWith("/status")).length, 1);
  assert.equal(s.storage.size, 0);
  s.intercept = undefined;
  s.controller = new AbortController();
  await pair(JSON.stringify(s.qr), "Test browser", () => {}, s.controller.signal);
  assert.equal(await resume({ reuseVerified: true }), true);
  assert.ok(requestToken());
  s.intercept = path => {
    if (path.endsWith("/info")) disconnect();
  };
  assert.equal(await resume(), false);
  assert.equal(getToken(), null);
  assert.equal(s.storage.size, 0);
});

test("verification outages suspend access and preserve the session until retry", async t => {
  const s = browser(t);
  await s.start();
  const saved = [...s.storage];
  for (const failure of [
    () => Promise.reject(new TypeError("offline")),
    () => Promise.reject(new DOMException("timeout", "TimeoutError")),
    () => new Response(null, { status: 503 }),
    () => new Response(null, { status: 429 }),
    () => new Response("{"),
  ]) {
    s.intercept = path => path.endsWith("/info") && failure();
    await assert.rejects(resume());
    assert.equal(getToken(), null);
    assert.throws(requestToken);
    assert.deepEqual([...s.storage], saved);
    s.intercept = undefined;
    assert.equal(await resume(), true);
    assert.ok(requestToken() === s.delivery.token);
  }
  s.intercept = path => path.endsWith("/health") && new Response(null, { status: 401 });
  await assert.rejects(resume(), error => error.status !== 401);
  assert.equal(getToken(), null);
  assert.deepEqual([...s.storage], saved);
  s.intercept = path => path.endsWith("/info") && new Response(null, { status: 401 });
  assert.equal(await resume(), false);
  assert.equal(requestToken(), null);
  assert.equal(s.storage.size, 0);
});

test("expiry while verifying cannot restore access", async t => {
  const s = browser(t);
  await s.start();
  const now = Date.now();
  s.intercept = path => {
    if (path.endsWith("/info")) t.mock.method(Date, "now", () => now + 43_200_001);
  };
  assert.equal(await resume(), false);
  assert.equal(requestToken(), null);
  assert.equal(s.storage.size, 0);
});

for (const start of ["restore", "pair"]) {
  test(`browser entry (${start}) loads roots alongside the bridge and keeps search focus`,
    { timeout: 5000 }, t => exerciseExplorer(t, start));
}

async function exerciseExplorer(t, start) {
  const s = browser(t);
  if (start === "restore") await s.start();
  s.calls.length = 0;
  const health = Promise.withResolvers();
  const listing = Promise.withResolvers();
  const socket = Promise.withResolvers();
  s.intercept = path => {
    if (path.endsWith("/health")) return health.promise;
    if (path.endsWith("/roots")) return Response.json({
      roots: [{ rootId: "root", label: "Project", writable: false }],
    });
    if (path.endsWith("/bridge-ticket")) return Response.json({ ticket: secret(), expiresInSeconds: 30 });
    if (path.endsWith("/list")) {
      listing.resolve();
      return Response.json({ entries: [], nextCursor: null });
    }
    if (path.endsWith("/search")) return Response.json({
      results: [], partial: false, visited: 0, nextCursor: null,
    });
  };

  const nodes = [];
  class Element {
    children = [];
    dataset = {};
    isConnected = true;
    classList = { contains: name => this.className?.split(" ").includes(name) };
    constructor() { nodes.push(this); }
    setAttribute() {}
    append(...items) { this.children.push(...items); }
    prepend(item) { this.children.unshift(item); }
    add(item) { this.append(item); }
    replaceChildren(...items) { this.children = items; }
    querySelector() { return new Element(); }
    focus() { document.activeElement = this; }
    close() {}
  }
  const globals = {
    location: window.location, Option: Element,
    document: Object.assign(new EventTarget(), {
      createElement: () => new Element(), createElementNS: () => new Element(),
      querySelector: id => id === "#welcome" ? { content: { cloneNode: () => new Element() } } : new Element(),
    }),
    WebSocket: class { constructor() { socket.resolve(); } close() {} },
  };
  const original = Object.getOwnPropertyDescriptors(globalThis);
  Object.assign(globalThis, globals);
  // Supply Vite's browser base and extension resolution without a server.
  const hooks = registerHooks({
    resolve(specifier, context, next) {
      if (context.parentURL?.includes("/src/main.ts?")) {
        if (specifier === "./style.css") return { shortCircuit: true, url: "data:text/javascript," };
        if (specifier.startsWith(".")) return next(specifier + ".ts", context);
      }
      return next(specifier, context);
    },
    load(url, context, next) {
      if (!url.includes("/src/main.ts?")) return next(url, context);
      const source = readFileSync(new URL(url), "utf8").replace("import.meta.env.BASE_URL", '"/"');
      return { shortCircuit: true, format: "module-typescript", source };
    },
  });
  t.after(() => {
    hooks.deregister();
    nodes.find(node => node.className === "disconnect")?.onclick();
    for (const key of Object.keys(globals)) {
      if (original[key]) Object.defineProperty(globalThis, key, original[key]);
      else delete globalThis[key];
    }
  });
  await import(`../src/main.ts?${start}`);
  await new Promise(resolve => setImmediate(resolve));
  if (start === "pair") {
    nodes.find(node => node.id === "device-name").value = "Test browser";
    nodes.find(node => node.id === "payload").value = JSON.stringify(s.qr);
    void nodes.find(node => node.className === "pair").onsubmit({ preventDefault() {} });
  }
  assert.deepEqual(s.calls.map(c => c.url.pathname), ["/api/v1/health"]);
  health.resolve(Response.json(s.health));
  await Promise.all([listing.promise, socket.promise]);
  assert.equal(s.calls.filter(c => c.url.pathname.endsWith("/health")).length, 1);
  assert.ok(getToken());
  const input = nodes.find(node => node.type === "search");
  input.value = "hello";
  nodes.find(node => node.className === "searchbar").onsubmit({ preventDefault() {} });
  input.focus();
  input.value = "";
  input.oninput();
  assert.equal(document.activeElement, input);
}
