import assert from "node:assert/strict";
import { test } from "node:test";
import {
  BridgeHub,
  CLOSE_AUTH,
  CLOSE_RATE_LIMITED,
  CLOSE_REAP_TIMEOUT,
  CLOSE_RIGHTS_CHANGED,
  CLOSE_TOO_LARGE,
  CLOSE_VERSION_MISMATCH,
} from "../dist/bridge-hub.js";

class FakeConnection {
  constructor() {
    this.sent = [];
    this.closed = null;
    this.messageHandlers = [];
    this.closeHandlers = [];
  }
  sendText(text) {
    this.sent.push(JSON.parse(text));
  }
  close(code = 1000, reason = "") {
    this.closed = { code, reason };
    for (const h of this.closeHandlers) h();
  }
  onMessage(handler) {
    this.messageHandlers.push(handler);
  }
  onClose(handler) {
    this.closeHandlers.push(handler);
  }
  onPong(handler) {
    this.pong = handler;
  }
  async emit(frame) {
    const data = typeof frame === "string" ? frame : JSON.stringify(frame);
    for (const h of this.messageHandlers) await h(data);
  }
  async disconnect() {
    for (const h of this.closeHandlers) await h();
  }
}

function identity(overrides = {}) {
  return {
    deviceId: "dev-1",
    tokenClass: "apk",
    rightsEpoch: 1,
    securityEpoch: 1,
    rootIds: ["root-a"],
    ...overrides,
  };
}

function makeHub(overrides = {}) {
  let now = 1_000_000;
  const consumed = [];
  const hub = new BridgeHub({
    appVersion: "0.2.0",
    bootId: "boot-test",
    now: () => now,
    consumeTicket: (ticket) => {
      consumed.push(ticket);
      return ticket === "good" ? identity() : null;
    },
    ...overrides,
  });
  return { hub, consumed, advance: (ms) => { now += ms; } };
}

const hello = (overrides = {}) => ({
  type: "hello",
  protocolVersion: { major: 1, minor: 2 },
  appVersion: "0.1.0",
  ...overrides,
});

test("hello -> welcome; identity comes from ticket, never client fields", async () => {
  const { hub } = makeHub({
    onSync: (ctx) => {
      assert.equal(ctx.identity.deviceId, "dev-1");
      return [];
    },
  });
  const conn = new FakeConnection();
  assert.equal(hub.attach(conn, "good"), true);
  await conn.emit(hello({ deviceId: "spoofed" }));
  assert.deepEqual(conn.sent[0], {
    type: "welcome",
    protocolVersion: { major: 1, minor: 2 },
    appVersion: "0.2.0",
    bootId: "boot-test",
  });
  await conn.emit({ type: "sync", openFiles: [] });
  assert.deepEqual(conn.sent[1], { type: "stale", files: [] });
  hub.close();
});

test("invalid ticket is rejected at attach and never registered", () => {
  const { hub } = makeHub();
  const conn = new FakeConnection();
  assert.equal(hub.attach(conn, "bad"), false);
  assert.equal(conn.closed.code, CLOSE_AUTH);
  assert.equal(hub.connectionCount(), 0);
  hub.close();
});

test("unsupported major -> VERSION_MISMATCH + close; ticket already burned", async () => {
  const { hub, consumed } = makeHub();
  const conn = new FakeConnection();
  hub.attach(conn, "good");
  await conn.emit(hello({ protocolVersion: { major: 2, minor: 0 } }));
  assert.equal(conn.sent[0].code, "VERSION_MISMATCH");
  assert.equal(conn.closed.code, CLOSE_VERSION_MISMATCH);
  assert.deepEqual(consumed, ["good"]); // consumed once, before hello
  assert.equal(hub.connectionCount(), 0);
  hub.close();
});

test("protocol 1.2 is the floor; newer minors are compatible", async () => {
  const { hub } = makeHub();
  for (const minor of [0, 1, 3]) {
    const conn = new FakeConnection();
    hub.attach(conn, "good");
    await conn.emit(hello({ protocolVersion: { major: 1, minor } }));
    if (minor < 2) {
      assert.equal(conn.sent[0].code, "VERSION_MISMATCH");
      assert.equal(conn.closed.code, CLOSE_VERSION_MISMATCH);
    } else {
      assert.equal(conn.sent[0].type, "welcome");
    }
  }
  hub.close();
});

test("malformed initial frame closes and cannot be retried", async () => {
  const { hub } = makeHub();
  for (const frame of ["{", [], hello({ protocolVersion: null }), hello({ appVersion: undefined }), hello({ appVersion: " " })]) {
    const conn = new FakeConnection();
    hub.attach(conn, "good");
    await conn.emit(frame);
    await conn.emit(hello());
    assert.equal(conn.closed?.code, CLOSE_AUTH);
    assert.deepEqual(conn.sent.map((f) => f.code), ["VALIDATION"]);
    assert.equal(hub.connectionCount(), 0);
  }
});

test("frame before hello is rejected", async () => {
  const { hub } = makeHub();
  const conn = new FakeConnection();
  hub.attach(conn, "good");
  await conn.emit({ type: "ping" });
  assert.equal(conn.sent[0].type, "error");
  assert.equal(conn.closed.code, CLOSE_AUTH);
  hub.close();
});

test("oversize frame -> TOO_LARGE + close 4413", async () => {
  const { hub } = makeHub({ maxFrameBytes: 16 });
  const conn = new FakeConnection();
  hub.attach(conn, "good");
  await conn.emit(`"${"x".repeat(64)}"`);
  assert.equal(conn.sent[0].code, "TOO_LARGE");
  assert.equal(conn.closed.code, CLOSE_TOO_LARGE);
  hub.close();
});

test("invalid JSON -> VALIDATION error, socket stays open", async () => {
  const { hub } = makeHub();
  const conn = new FakeConnection();
  hub.attach(conn, "good");
  await conn.emit(hello());
  await conn.emit("{not json");
  assert.equal(conn.sent[1].code, "VALIDATION");
  assert.equal(conn.closed, null);
  hub.close();
});

test("control-frame rate limit -> RATE_LIMITED + close", async () => {
  const { hub } = makeHub({ maxControlFramesPerMinute: 3 });
  const conn = new FakeConnection();
  hub.attach(conn, "good");
  await conn.emit(hello()); // 1
  await conn.emit({ type: "ping" }); // 2
  await conn.emit({ type: "ping" }); // 3
  await conn.emit({ type: "ping" }); // 4 -> over
  assert.deepEqual(conn.sent.at(-2), { type: "pong" });
  assert.equal(conn.sent.at(-1).code, "RATE_LIMITED");
  assert.equal(conn.closed.code, CLOSE_RATE_LIMITED);
  hub.close();
});

test("ping -> pong and refreshes liveness for the reaper", async () => {
  const { hub, advance } = makeHub({ reapAfterMs: 90_000 });
  const conn = new FakeConnection();
  hub.attach(conn, "good");
  await conn.emit(hello());
  advance(80_000);
  await conn.emit({ type: "ping" });
  assert.deepEqual(conn.sent.at(-1), { type: "pong" });
  advance(80_000); // 160s since connect, 80s since ping
  hub.reapExpired();
  assert.equal(conn.closed, null);
  hub.close();
});

test("sync openFiles and returned stale entries are filtered to authorized roots", async () => {
  let seen;
  const { hub } = makeHub({
    onSync: (ctx, openFiles) => {
      seen = openFiles;
      return [
        { rootId: "root-a", path: "src/app.ts", reason: "changed" },
        { rootId: "root-secret", path: "etc/passwd", reason: "changed" },
      ];
    },
  });
  const conn = new FakeConnection();
  hub.attach(conn, "good");
  await conn.emit(hello());
  await conn.emit({
    type: "sync",
    openFiles: [
      { rootId: "root-a", path: "src/app.ts", hash: "abc" },
      { rootId: "root-secret", path: "etc/passwd", hash: "x" },
    ],
  });
  assert.deepEqual(seen, [{ rootId: "root-a", path: "src/app.ts", hash: "abc" }]);
  assert.deepEqual(conn.sent[1], {
    type: "stale",
    files: [{ rootId: "root-a", path: "src/app.ts", reason: "changed" }],
  });
  hub.close();
});

test("sync handler throwing collapses to generic INTERNAL", async () => {
  const { hub } = makeHub({
    onSync: () => {
      throw new Error("secret db path /home/fixture/.bfe");
    },
  });
  const conn = new FakeConnection();
  hub.attach(conn, "good");
  await conn.emit(hello());
  await conn.emit({ type: "sync", openFiles: [] });
  assert.equal(conn.sent[1].code, "INTERNAL");
  assert.ok(!JSON.stringify(conn.sent[1]).includes("/home/fixture"));
  hub.close();
});

test("sync validates file paths and caps the original list at 16, including unauthorized entries", async () => {
  const seen = [];
  const { hub } = makeHub({ onSync: (_, files) => { seen.push(files); return []; } });
  const conn = new FakeConnection();
  hub.attach(conn, "good");
  await conn.emit(hello());
  const files = Array.from({ length: 16 }, (_, i) => ({ rootId: "root-a", path: `src/${i}.ts` }));
  await conn.emit({ type: "sync", openFiles: files });
  assert.deepEqual(seen, [files]); // hash optional
  for (const openFiles of [
    [...files, { rootId: "other", path: "x" }],
    [null], [{ ...files[0], hash: 123 }],
    ...["", "/x", "C:/x", "a\\x", "../x", "a//b", "NUL.txt", "a:x"].map((path) => [{ ...files[0], path }]),
  ]) {
    await conn.emit({ type: "sync", openFiles });
    assert.equal(conn.sent.at(-1).code, "VALIDATION");
  }
  assert.equal(seen.length, 1);
  hub.close();
});

test("events require welcome and sequence numbers count only visible events per socket", async () => {
  const consumed = [];
  const hub = new BridgeHub({
    bootId: "boot-test",
    now: () => 0,
    consumeTicket: (t) => {
      consumed.push(t);
      return t === "a" ? identity() : identity({ deviceId: "dev-2", rootIds: ["root-b"] });
    },
  });
  const c1 = new FakeConnection();
  const c2 = new FakeConnection();
  hub.attach(c1, "a");
  hub.attach(c2, "b");
  const change = { event: "file.changed", rootId: "root-a", path: "src/app.ts", kind: "modified" };
  assert.equal(hub.publishEvent(change), 0);
  assert.deepEqual(c1.sent, []);
  await c1.emit(hello());
  await c2.emit(hello());
  assert.equal(hub.publishEvent(change), 1);
  assert.deepEqual(c1.sent.at(-1), {
    type: "event",
    seq: 1,
    bootId: "boot-test",
    event: "file.changed",
    rootId: "root-a",
    path: "src/app.ts",
    kind: "modified",
  });
  assert.equal(c2.sent.length, 1); // welcome only
  assert.equal(hub.publishEvent({ ...change, rootId: "root-b" }), 1);
  assert.equal(c2.sent.at(-1).seq, 1);
  assert.equal(hub.publishEvent(change), 1);
  assert.equal(c1.sent.at(-1).seq, 2);
  hub.close();
});

test("watcher sees the union of welcomed roots through disconnect, closeDevice and shutdown", async () => {
  const updates = [];
  const { hub } = makeHub({
    consumeTicket: (id) => identity({ deviceId: id, rootIds: ["shared", id] }),
    onRootsChanged: (ids) => updates.push(ids),
  });
  const [a, b, c] = [new FakeConnection(), new FakeConnection(), new FakeConnection()];
  hub.attach(a, "a");
  hub.attach(b, "b");
  hub.attach(c, "c");
  assert.deepEqual(hub.activeRootIds(), []);
  await a.emit(hello());
  await b.emit(hello());
  assert.deepEqual(hub.activeRootIds(), ["shared", "a", "b"]);
  await a.disconnect();
  await c.emit(hello());
  hub.closeDevice("b");
  hub.close();
  assert.deepEqual(updates, [
    ["shared", "a"], ["shared", "a", "b"], ["shared", "b"],
    ["shared", "b", "c"], ["shared", "c"], [],
  ]);
});

test("global rights change closes welcomed and pending sessions with 4410", async () => {
  const { hub } = makeHub({ consumeTicket: (deviceId) => identity({ deviceId }) });
  const a = new FakeConnection();
  const b = new FakeConnection();
  hub.attach(a, "a");
  hub.attach(b, "b");
  await a.emit(hello());
  hub.closeAllForRightsChange();
  assert.equal(a.closed.code, 4410);
  assert.equal(b.closed.code, 4410);
  assert.equal(hub.connectionCount(), 0);
  assert.deepEqual(hub.activeRootIds(), []);
});

test("invalid identity closes before hello, sync, handlers, ping, pong, or heartbeat checks", async () => {
  for (const action of ["hello", "sync", "echo", "ping", "pong", "reap", "revalidate"]) {
    let valid = true;
    let calls = 0;
    const { hub } = makeHub({
      validateIdentity: () => valid,
      onSync: () => { calls++; return []; },
      handlers: { echo: () => { calls++; } },
    });
    const conn = new FakeConnection();
    hub.attach(conn, "good");
    if (action !== "hello") await conn.emit(hello());
    valid = false;
    if (action === "pong") conn.pong();
    else if (action === "reap") hub.reapExpired();
    else if (action === "revalidate") hub.revalidate();
    else await conn.emit(action === "hello" ? hello() : { type: action, openFiles: [] });
    assert.equal(conn.closed?.code, CLOSE_AUTH, action);
    assert.equal(calls, 0);
    assert.equal(conn.sent.length, action === "hello" ? 0 : 1);
    assert.deepEqual(hub.activeRootIds(), []);
  }
});

test("revocation while awaiting sync or a handler suppresses replies and errors", async () => {
  for (const type of ["sync", "echo", "error"]) {
    let valid = true;
    const pending = Promise.withResolvers();
    const { hub } = makeHub({
      validateIdentity: () => valid,
      onSync: () => pending.promise,
      handlers: { echo: () => pending.promise, error: () => pending.promise },
    });
    const conn = new FakeConnection();
    hub.attach(conn, "good");
    await conn.emit(hello());
    const response = conn.emit({ type, openFiles: [] });
    valid = false;
    if (type === "error") pending.reject(new Error("failed"));
    else pending.resolve(type === "sync" ? [] : { type: "echo.reply" });
    await response;
    assert.equal(conn.closed?.code, CLOSE_AUTH, type);
    assert.equal(conn.sent.length, 1);
  }
});

test("at most 2 sockets per device", async () => {
  const { hub } = makeHub();
  const conns = [new FakeConnection(), new FakeConnection(), new FakeConnection()];
  assert.equal(hub.attach(conns[0], "good"), true);
  assert.equal(hub.attach(conns[1], "good"), true);
  assert.equal(hub.attach(conns[2], "good"), false);
  assert.equal(conns[2].closed.code, CLOSE_RATE_LIMITED);
  hub.close();
});

test("closeDevice with rights-changed code drops only that device's sockets", async () => {
  const { hub } = makeHub();
  const conn = new FakeConnection();
  hub.attach(conn, "good");
  await conn.emit(hello());
  hub.closeDevice("dev-1", CLOSE_RIGHTS_CHANGED);
  assert.equal(conn.closed.code, CLOSE_RIGHTS_CHANGED);
  assert.equal(hub.connectionCount(), 0);
  hub.close();
});

test("reaper closes a silent socket at the deadline", async () => {
  const { hub, advance } = makeHub({ reapAfterMs: 90_000, maxSocketAgeMs: 3_600_000 });
  const conn = new FakeConnection();
  hub.attach(conn, "good");
  await conn.emit(hello());
  advance(90_000);
  hub.reapExpired();
  assert.equal(conn.closed.code, CLOSE_REAP_TIMEOUT);
  hub.close();
});

test("transport pong refreshes liveness without extending maximum age", async () => {
  const { hub, advance } = makeHub({ maxSocketAgeMs: 120_000 });
  const conn = new FakeConnection();
  hub.attach(conn, "good");
  await conn.emit(hello());
  advance(80_000);
  conn.pong();
  advance(20_000);
  hub.reapExpired();
  assert.equal(conn.closed, null);
  advance(20_000);
  hub.reapExpired();
  assert.equal(conn.closed.code, CLOSE_REAP_TIMEOUT);
});

test("late pong cannot revive a silent socket between reaper ticks", async () => {
  const { hub, advance } = makeHub();
  const conn = new FakeConnection();
  hub.attach(conn, "good");
  await conn.emit(hello());
  advance(90_001);
  conn.pong();
  assert.equal(conn.closed?.code, CLOSE_REAP_TIMEOUT);
});

test("unknown frame type without a handler -> VALIDATION", async () => {
  const { hub } = makeHub();
  const conn = new FakeConnection();
  hub.attach(conn, "good");
  await conn.emit(hello());
  await conn.emit({ type: "execute.create", runId: "client-chosen" });
  assert.equal(conn.sent.at(-1).code, "VALIDATION");
  hub.close();
});

test("registered frame handler reply is sent back", async () => {
  const { hub } = makeHub({
    handlers: {
      echo: (ctx, frame) => ({ type: "echo.reply", value: frame.value, deviceId: ctx.identity.deviceId }),
    },
  });
  const conn = new FakeConnection();
  hub.attach(conn, "good");
  await conn.emit(hello());
  await conn.emit({ type: "echo", value: 7 });
  assert.deepEqual(conn.sent.at(-1), { type: "echo.reply", value: 7, deviceId: "dev-1" });
  hub.close();
});
