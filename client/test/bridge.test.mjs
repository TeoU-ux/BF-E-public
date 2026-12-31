import assert from "node:assert/strict";
import { getEventListeners } from "node:events";
import { registerHooks } from "node:module";
import { test } from "node:test";
import { setImmediate } from "node:timers/promises";

// Keep the browser session and ticket endpoint out of the socket unit tests.
const hooks = registerHooks({
  resolve(specifier, context, next) {
    if (context.parentURL?.endsWith("/src/bridge.ts") &&
        ["./session.ts", "./api/generated/index.ts"].includes(specifier)) {
      const source = `
        export const PROTOCOL_VERSION = { major: 1, minor: 2 };
        export const getToken = () => globalThis.session.token;
        export const resume = () => globalThis.session.resume();
        export const createClient = getToken => ({ ticket: () => globalThis.session.ticket(getToken()) });
      `;
      return { shortCircuit: true, url: `data:text/javascript,${encodeURIComponent(source)}` };
    }
    return next(specifier, context);
  },
});
const { connectBridge } = await import("../src/bridge.ts");
hooks.deregister();

const file = { rootId: "root", path: "src/a.ts", hash: "original" };
const welcome = { type: "welcome", bootId: "first", protocolVersion: { major: 1, minor: 2 }, appVersion: "0.1.0" };
const synced = { type: "stale", files: [] };
const change = { type: "event", event: "file.changed", bootId: "first", rootId: "root", path: "b", kind: "modified" };

function setup(t, overrides = {}, origin = "https://example.test:4700") {
  t.mock.timers.enable({ apis: ["setTimeout", "setInterval", "Date"] });
  const sockets = [], statuses = [], changes = [], requests = [];
  class Socket {
    static OPEN = 1;
    readyState = 0;
    sent = [];
    constructor(url) {
      this.url = new URL(url);
      sockets.push(this);
    }
    open() { this.readyState = 1; this.onopen(); }
    send(data) { this.sent.push(JSON.parse(data)); }
    receive(frame) { this.onmessage?.({ data: JSON.stringify(frame) }); }
    close(code = 1000) { this.readyState = 3; this.onclose?.({ code }); }
  }
  const session = {
    token: "mock-device",
    async resume() { requests.push("resume"); return true; },
    async ticket(token) {
      assert.equal(token, session.token);
      requests.push("ticket");
      return { ticket: `fake&${requests.length}`, expiresInSeconds: 60 };
    },
    ...overrides,
  };
  const document = Object.assign(new EventTarget(), { visibilityState: "visible" });
  const location = new URL("/view", origin);
  const globals = { document, location, session, WebSocket: Socket };
  const original = Object.getOwnPropertyDescriptors(globalThis);
  Object.assign(globalThis, globals);
  const state = { sockets, statuses, changes, requests, document, session, file };
  state.stop = connectBridge({
    getOpenFile: () => state.file,
    onStatus: s => statuses.push(s),
    onChange: (...args) => changes.push(args),
  });
  t.after(() => {
    state.stop();
    for (const key of Object.keys(globals)) {
      if (original[key]) Object.defineProperty(globalThis, key, original[key]);
      else delete globalThis[key];
    }
  });
  return state;
}

test("verified session, single-use ticket, hello and hash sync precede online; ping and cleanup", async t => {
  const state = setup(t);
  await setImmediate();
  const [ws] = state.sockets;
  assert.deepEqual(state.requests, ["resume", "ticket"]);
  assert.equal(ws.url.href, "wss://example.test:4700/bridge?ticket=fake%262");
  ws.open();
  assert.deepEqual(ws.sent, [{ type: "hello", protocolVersion: welcome.protocolVersion, appVersion: "0.1.0" }]);
  ws.receive(welcome);
  assert.deepEqual(ws.sent.at(-1), { type: "sync", openFiles: [file] });
  assert.deepEqual(state.statuses, ["connecting"]);
  ws.receive({ type: "stale", files: [{ ...file, reason: "changed" }] });
  assert.deepEqual(state.changes, [[file.rootId, file.path]]);
  assert.deepEqual(state.statuses, ["connecting", "online"]);
  t.mock.timers.tick(20_000);
  assert.deepEqual(ws.sent.at(-1), { type: "ping" });
  ws.receive({ type: "pong" });
  state.stop();
  assert.equal(ws.readyState, 3);
  assert.equal(getEventListeners(state.document, "visibilitychange").length, 0);
  ws.receive({ ...change, seq: 1 });
  t.mock.timers.tick(120_000);
  await setImmediate();
  assert.equal(state.sockets.length, 1);
  assert.equal(ws.sent.length, 3);
  assert.equal(state.changes.length, 1);
});

test("event gaps, boot changes and foreground sync use the current file", async t => {
  const state = setup(t);
  await setImmediate();
  const [ws] = state.sockets;
  ws.open();
  ws.receive(welcome);
  ws.receive(synced);
  ws.receive({ ...change, seq: 10 });
  ws.receive({ ...change, seq: 11 });
  assert.equal(ws.sent.length, 2);
  state.file = { ...file, hash: "current", content: "must stay local" };
  ws.receive({ ...change, seq: 13 });
  assert.deepEqual(ws.sent[2], { type: "sync", openFiles: [{ ...file, hash: "current" }] });
  ws.receive(synced);
  ws.receive({ ...change, seq: 14, bootId: "second" });
  assert.equal(ws.sent[3].type, "sync");
  ws.receive(synced);
  assert.equal(state.changes.length, 4);
  state.file = null;
  state.document.visibilityState = "hidden";
  state.document.dispatchEvent(new Event("visibilitychange"));
  assert.equal(ws.sent.length, 4);
  state.document.visibilityState = "visible";
  state.document.dispatchEvent(new Event("visibilitychange"));
  assert.deepEqual(ws.sent[4], { type: "sync", openFiles: [] });
});

test("reverify and reticket at 500ms to 10s; only a completed sync resets backoff", async t => {
  const { sockets, requests, statuses } = setup(t);
  await setImmediate();
  for (const delay of [500, 1000, 2000, 4000, 8000, 10000, 10000, 500]) {
    const ws = sockets.at(-1);
    ws.open();
    ws.receive(welcome);
    if (sockets.length === 8) ws.receive(synced);
    ws.close(4410);
    assert.equal(statuses.at(-1), "offline");
    t.mock.timers.tick(delay - 1);
    await setImmediate();
    assert.equal(sockets.at(-1), ws);
    t.mock.timers.tick(1);
    await setImmediate();
    assert.notEqual(sockets.at(-1).url.href, ws.url.href);
    assert.deepEqual(requests.slice(-2), ["resume", "ticket"]);
  }
  sockets.at(-1).close(4401);
  t.mock.timers.tick(60_000);
  await setImmediate();
  assert.equal(statuses.at(-1), "revoked");
  assert.equal(sockets.length, 9);
});

for (const protocolVersion of [{ major: 2, minor: 0 }, { major: 1, minor: 1 }, { major: 1, minor: "2" }]) {
  test(`incompatible welcome ${JSON.stringify(protocolVersion)} stops before sync`, async t => {
    const { sockets, statuses } = setup(t);
    await setImmediate();
    const [ws] = sockets;
    ws.open();
    ws.receive({ ...welcome, protocolVersion });
    t.mock.timers.tick(60_000);
    await setImmediate();
    assert.equal(ws.readyState, 3);
    assert.equal(ws.sent.length, 1);
    assert.equal(statuses.at(-1), "incompatible");
    assert.equal(sockets.length, 1);
  });
}

test("cleanup ignores a late ticket after a transient failure", async t => {
  const pending = Promise.withResolvers();
  let attempts = 0;
  const state = setup(t, { async ticket() {
    if (++attempts === 1) throw new Error("offline");
    return pending.promise;
  } });
  await setImmediate();
  assert.equal(state.statuses.at(-1), "offline");
  t.mock.timers.tick(500);
  await setImmediate();
  assert.equal(attempts, 2);
  state.stop();
  pending.resolve({ ticket: "late", expiresInSeconds: 60 });
  await setImmediate();
  assert.equal(state.sockets.length, 0);
});

test("loopback dev uses ws; stale replies serialize concurrent resync requests", async t => {
  const state = setup(t, {}, "http://127.0.0.1:5173");
  await setImmediate();
  const [ws] = state.sockets;
  assert.equal(ws.url.protocol, "ws:");
  ws.open();
  ws.receive({ ...welcome, protocolVersion: { major: 1, minor: 3 } });
  ws.receive({ ...change, seq: 1 });
  ws.receive({ ...change, seq: 3 });
  assert.equal(ws.sent.length, 2);
  ws.receive(synced);
  assert.equal(ws.sent.length, 3);
  ws.receive(synced);
  assert.equal(state.statuses.at(-1), "online");
});

test("refuse non-loopback HTTP before requesting any credentials", async t => {
  const state = setup(t, {}, "http://example.test");
  await setImmediate();
  assert.deepEqual(state.requests, []);
  assert.equal(state.statuses.at(-1), "offline");
});

test("ticket rejection ends a revoked session without reconnecting", async t => {
  const state = setup(t, { async ticket() { throw { status: 401 }; } });
  await setImmediate();
  t.mock.timers.tick(60_000);
  await setImmediate();
  assert.deepEqual(state.statuses, ["connecting", "revoked"]);
  assert.equal(state.sockets.length, 0);
});

test("stalled sync times out and shutdown cancels the scheduled reconnect", async t => {
  const state = setup(t);
  await setImmediate();
  const [ws] = state.sockets;
  ws.open();
  ws.receive(welcome);
  t.mock.timers.tick(10_000);
  assert.equal(ws.readyState, 3);
  assert.equal(state.statuses.at(-1), "offline");
  state.stop();
  t.mock.timers.tick(10_000);
  await setImmediate();
  assert.equal(state.sockets.length, 1);
});

test("ignore pre-welcome events; invalid frames reconnect and explicit version errors stop", async t => {
  const state = setup(t);
  await setImmediate();
  const [ws] = state.sockets;
  ws.open();
  ws.receive({ ...change, seq: 1 });
  assert.deepEqual(state.changes, []);
  ws.onmessage({ data: "{" });
  assert.equal(ws.readyState, 3);
  t.mock.timers.tick(500);
  await setImmediate();
  const next = state.sockets[1];
  next.open();
  next.receive({ type: "error", code: "VERSION_MISMATCH" });
  t.mock.timers.tick(60_000);
  await setImmediate();
  assert.equal(next.readyState, 3);
  assert.equal(state.sockets.length, 2);
  assert.equal(state.statuses.at(-1), "incompatible");
});
