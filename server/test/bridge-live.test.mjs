import assert from "node:assert/strict";
import { once } from "node:events";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomBytes } from "node:crypto";
import { test } from "node:test";
import { WebSocket } from "ws";
import { buildApp, TicketStore } from "../dist/app.js";
import { DeviceTokenStore } from "../dist/device-tokens.js";
import { RootsStore } from "../dist/roots-store.js";

test("tickets expire, are single-use, and support revocation", () => {
  let now = 0;
  const store = new TicketStore(() => now);
  const id = { deviceId: "one", tokenClass: "browser", rootIds: ["x"], rightsEpoch: 1, securityEpoch: 1 };
  const ticket = store.mint(id);
  assert.deepEqual(store.consumeTicket(ticket), id);
  assert.equal(store.consumeTicket(ticket), null);
  const expired = store.mint(id);
  now += 60_000;
  assert.equal(store.consumeTicket(expired), null);
  const revoked = store.mint(id);
  store.invalidate("one");
  assert.equal(store.consumeTicket(revoked), null);
  for (let i = 1; i < 30; i++) store.mint(id);
  assert.throws(() => store.mint(id), { code: "RATE_LIMITED" });
});

test("real bridge: scope, hello, sync, desktop changes and rights invalidation", { timeout: 15000 }, async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "bfe-live-"));
  t.after(() => rmSync(dir, { recursive: true, force: true, maxRetries: 3 }));
  const roots = new RootsStore({ stateDir: dir });
  const register = (name) => {
    const path = join(dir, name);
    mkdirSync(path);
    return roots.register(roots.preview({ path, label: name }).previewToken).id;
  };
  const allowed = register("visible");
  const denied = register("hidden");
  const file = join(dir, "visible", "test.txt");
  writeFileSync(file, "\ufeffHello\r\n");
  const { createBridge } = await import("../dist/bridge-runtime.js");
  const tokens = new DeviceTokenStore({
    stateDir: dir, pepper: randomBytes(32),
    onAuthorizationChange: (id) => bridge.invalidate(id),
  });
  const bridge = createBridge(tokens, roots, "test-boot");
  const { deviceId } = tokens.createPendingDevice({
    name: "test", tokenClass: "browser", expiresAt: new Date(Date.now() + 600000).toISOString(),
    rights: { [allowed]: { read: true, edit: true }, [denied]: { read: false, edit: false } },
  });
  const { token } = tokens.approveDevice(deviceId);
  const listenerOrigin = "http://127.0.0.1:4700";
  const host = new URL(listenerOrigin).host;
  const app = buildApp({ tokenStore: tokens, rootsStore: roots, guard: roots.guard, bridge, listenerOrigin,
    credentialClass: "browser" });
  const url = await app.listen({ host: "127.0.0.1", port: 0 });
  t.after(() => app.close());
  const headers = { authorization: `Bearer ${token}`, host, origin: listenerOrigin };
  const api = (path, method = "GET") => app.inject({ url: `/api/v1/${path}`, method, headers });
  const mint = async () => (await api("bridge-ticket", "POST")).json().ticket;
  const connect = (ticket, requestHost = host, origin = listenerOrigin) =>
    new WebSocket(`${url.replace("http:", "ws:")}/bridge?ticket=${ticket}`, { headers: { host: requestHost }, origin });
  const apk = tokens.createPendingDevice({
    name: "test apk", tokenClass: "apk", expiresAt: new Date(Date.now() + 600000).toISOString(),
    rights: { [allowed]: { read: true, edit: false } },
  });
  tokens.approveDevice(apk.deviceId);
  const apkTicket = bridge.tickets.mint({
    deviceId: apk.deviceId, tokenClass: "apk", rootIds: [allowed],
    securityEpoch: tokens.securityEpoch(), rightsEpoch: tokens.rightsEpoch(),
  });
  const crossed = connect(apkTicket);
  t.after(() => crossed.terminate());
  const rejected = once(crossed, "close");
  await once(crossed, "open");
  crossed.send(JSON.stringify({ type: "hello", protocolVersion: { major: 1, minor: 2 }, appVersion: "0.1.0" }));
  assert.equal(await Promise.race([rejected.then(([code]) => code), once(crossed, "message").then(() => "accepted")]), 4401);
  assert.equal(bridge.tickets.consumeTicket(apkTicket), null);
  const ticket = await mint();
  for (const [requestHost, origin] of [["example.invalid", listenerOrigin], [host, "http://example.invalid"]]) {
    const response = await app.inject({ url: "/api/v1/health", headers: { host: requestHost, origin } });
    assert.equal(response.statusCode, 403);
    const rejected = connect(ticket, requestHost, origin);
    const [, upgrade] = await once(rejected, "unexpected-response");
    assert.equal(upgrade.statusCode, 401);
    upgrade.resume();
    rejected.on("error", () => {});
    rejected.terminate();
  }
  // Rejected upgrades must not consume the ticket.
  const ws = connect(ticket);
  t.after(() => ws.terminate());
  const message = async () => JSON.parse((await once(ws, "message"))[0].toString());
  await once(ws, "open");
  ws.send(JSON.stringify({ type: "hello", protocolVersion: { major: 1, minor: 2 }, appVersion: "0.1.0" }));
  const welcome = await message();
  assert.equal(welcome.type, "welcome");
  assert.equal(welcome.bootId, (await api("info")).json().bootId);
  assert.deepEqual(bridge.hub.activeRootIds(), [allowed]);
  assert.deepEqual((await api("roots")).json().roots.map((r) => r.rootId), [allowed]);
  const path = `file?rootId=${allowed}&path=test.txt`;
  const preview = (await api(path)).json();
  assert.equal(preview.bomPresent, true);
  assert.equal(preview.content, "Hello\r\n");
  assert.equal(preview.editable, false);
  assert.equal((await api(path, "PUT")).statusCode, 403);
  assert.equal(readFileSync(file, "utf8"), "\ufeffHello\r\n");
  const openFiles = [allowed, denied].map((rootId) => ({ rootId, path: "test.txt", hash: preview.hash }));
  ws.send(JSON.stringify({ type: "sync", openFiles }));
  assert.deepEqual(await message(), { type: "stale", files: [] });
  const replay = connect(ticket);
  assert.equal((await once(replay, "close"))[0], 4401);
  writeFileSync(join(dir, "hidden", "test.txt"), "hidden");
  writeFileSync(join(dir, "visible", ".env"), "excluded");
  writeFileSync(file, "updated");
  const event = await message();
  assert.equal(event.event, "file.changed");
  assert.equal(event.rootId, allowed);
  assert.equal(event.path, "test.txt");
  ws.send(JSON.stringify({ type: "sync", openFiles }));
  assert.deepEqual((await message()).files, [{ rootId: allowed, path: "test.txt", reason: "changed" }]);
  const obsolete = await mint();
  const close = once(ws, "close");
  tokens.updateDeviceRights(deviceId, {});
  assert.equal((await close)[0], 4410);
  assert.equal((await once(connect(obsolete), "close"))[0], 4401);
  assert.equal((await api(path)).statusCode, 403);
  assert.equal((await api("bridge-ticket", "POST")).statusCode, 403);
});
