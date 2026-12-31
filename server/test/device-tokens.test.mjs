import assert from "node:assert/strict";
import { test, describe, beforeEach, afterEach } from "node:test";
import { mkdtempSync, rmSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { randomBytes } from "node:crypto";
import { DeviceTokenError, DeviceTokenStore } from "../dist/device-tokens.js";

describe("DeviceTokenStore", () => {
  let tempDir;
  let store;
  let pepper;
  let path;

  function pending(overrides = {}) {
    return store.createPendingDevice({
      name: "Phone",
      tokenClass: "apk",
      rights: { root: { read: true, edit: false } },
      expiresAt: new Date(Date.now() + 3600_000).toISOString(),
      ...overrides,
    }).deviceId;
  }

  beforeEach(() => {
    tempDir = mkdtempSync(join(tmpdir(), "bfe-tokens-"));
    path = join(tempDir, "tokens.json");
    pepper = randomBytes(32);
    store = new DeviceTokenStore({ stateDir: tempDir, pepper });
    store.load();
  });

  afterEach(() => {
    if (tempDir && existsSync(tempDir)) rmSync(tempDir, { recursive: true, force: true });
  });

  test("pending device cannot authenticate until approved; approval issues a token", () => {
    const pending = store.createPendingDevice({
      name: "Test Phone",
      tokenClass: "apk",
      rights: { "root-1": { read: true, edit: false } },
      expiresAt: new Date(Date.now() + 12 * 3600 * 1000).toISOString(),
    });
    assert.ok(pending.deviceId);
    assert.equal(store.findByToken("anything"), null);

    const { token } = store.approveDevice(pending.deviceId);
    assert.ok(token.length >= 40);
    const found = store.findByToken(token);
    assert.equal(found.deviceId, pending.deviceId);
    assert.deepEqual(found.rights, { "root-1": { read: true, edit: false } });
    assert.equal(store.findByToken(token + "x"), null);
  });

  test("revoked devices no longer authenticate", () => {
    const pending = store.createPendingDevice({
      name: "Phone",
      tokenClass: "browser",
      rights: {},
      expiresAt: new Date(Date.now() + 3600 * 1000).toISOString(),
    });
    const { token } = store.approveDevice(pending.deviceId);
    assert.ok(store.findByToken(token));
    store.revokeDevice(pending.deviceId);
    assert.equal(store.findByToken(token), null);
  });

  test("browser tokens are clamped to read-only and 12h at approval", () => {
    const pending = store.createPendingDevice({
      name: "Browser",
      tokenClass: "browser",
      rights: { "root-1": { read: true, edit: true } },
      expiresAt: new Date(Date.now() + 365 * 24 * 3600 * 1000).toISOString(),
    });
    const { token } = store.approveDevice(pending.deviceId);
    const found = store.findByToken(token);
    assert.equal(found.rights["root-1"].edit, false);
    const ttlMs = Date.parse(found.expiresAt) - Date.parse(found.createdAt);
    assert.ok(ttlMs <= 12 * 3600 * 1000 + 5000);
  });

  test("records persist across reload; rightsEpoch bumps independently", () => {
    const pending = store.createPendingDevice({
      name: "Phone",
      tokenClass: "apk",
      rights: {},
      expiresAt: new Date(Date.now() + 3600 * 1000).toISOString(),
    });
    const { token } = store.approveDevice(pending.deviceId);
    const epochBefore = store.rightsEpoch();
    store.bumpRightsEpoch();

    const reloaded = new DeviceTokenStore({ stateDir: tempDir, pepper: randomBytes(32) });
    // Different pepper => tokens do not verify (expected); same-pepper reload below.
    assert.equal(reloaded.findByToken(token), null);

    const samePepper = new DeviceTokenStore({ stateDir: tempDir, pepper });
    assert.ok(samePepper.findByToken(token));
    assert.equal(samePepper.rightsEpoch(), epochBefore + 1);
  });

  test("deleteDevice removes pending records (deny/expire path)", () => {
    const pending = store.createPendingDevice({
      name: "Phone",
      tokenClass: "apk",
      rights: {},
      expiresAt: new Date(Date.now() + 3600 * 1000).toISOString(),
    });
    store.deleteDevice(pending.deviceId);
    assert.equal(store.listDevices().length, 0);
    assert.throws(() => store.approveDevice(pending.deviceId));
  });

  test("accepts the inventory placeholder and the epoch-only restore of an empty inventory", () => {
    for (const epoch of [1, 2]) {
      writeFileSync(path, JSON.stringify(epoch === 1 ? {} : { securityEpoch: epoch, rightsEpoch: epoch }));
      store.load();
      assert.equal(store.securityEpoch(), epoch);
      assert.equal(store.rightsEpoch(), epoch);
      assert.deepEqual(store.listDevices(), []);
      assert.equal(store.approveDevice(pending()).device.issuedSecurityEpoch, epoch);
    }
  });

  test("corrupt reloads block cached credentials and writes without resetting the file", () => {
    const { token } = store.approveDevice(pending());
    const state = JSON.parse(readFileSync(path, "utf8"));
    const [device] = state.devices;
    const badRecord = (changes) => ({ ...state, devices: [{ ...device, ...changes }] });
    for (const invalid of [
      "{", null, [], { unexpected: true }, { devices: [] }, { ...state, devices: {} },
      { ...state, securityEpoch: 0 }, { ...state, rightsEpoch: 1.5 },
      { ...state, devices: [null] }, { ...state, devices: [device, device] },
      { ...state, devices: [device, { ...device, deviceId: pending() }] },
      badRecord({ tokenClass: "other" }), badRecord({ deviceId: "" }),
      badRecord({ approvedAt: null }), badRecord({ issuedSecurityEpoch: null }),
      badRecord({ issuedRightsEpoch: 0 }), badRecord({ revokedAt: "" }),
      badRecord({ expiresAt: "invalid" }), badRecord({ expiresAt: "2027-02-30T00:00:00.000Z" }),
      badRecord({ tokenHmac: null }), badRecord({ tokenHmac: device.tokenHmac + "xx" }),
      badRecord({ rights: [] }), badRecord({ rights: { root: { read: "false", edit: true } } }),
      badRecord({ rights: { root: { read: true } } }), badRecord({ token: "unexpected" }),
    ]) {
      const contents = typeof invalid === "string" ? invalid : JSON.stringify(invalid);
      writeFileSync(path, contents);
      assert.throws(() => store.load(), DeviceTokenError);
      assert.throws(() => store.findByToken(token), DeviceTokenError);
      assert.throws(() => store.bumpRightsEpoch(), DeviceTokenError);
      assert.ok(readFileSync(path, "utf8") === contents);
    }
  });

  test("invalid rights and malformed expirations cannot be persisted", () => {
    assert.throws(() => pending({ expiresAt: "invalid" }), DeviceTokenError);
    assert.throws(() => pending({ rights: { root: { read: "true", edit: false } } }), DeviceTokenError);
    const id = pending();
    assert.throws(() => store.updateDeviceRights(id, { root: { read: false, edit: 1 } }), DeviceTokenError);
    assert.equal(store.rightsEpoch(), 1);
    store.load();
    assert.equal(store.listDevices().length, 1);
  });

  test("pending and approved credentials are rejected at the exact expiration boundary", (t) => {
    const now = Date.now();
    t.mock.timers.enable({ apis: ["Date"], now });
    const expiresAt = new Date(now + 1000).toISOString();
    const waiting = pending({ expiresAt });
    const id = pending({ expiresAt });
    const { token } = store.approveDevice(id);
    t.mock.timers.tick(1000);
    assert.throws(() => store.approveDevice(waiting), DeviceTokenError);
    assert.equal(store.findByToken(token), null);
    assert.equal(store.getActiveDevice(id), null);
    assert.equal(store.listDevices()[0].approvedAt, null);
  });

  test("WS revalidation is read-only and rejects missing, pending and pre-restore devices", () => {
    const id = pending();
    assert.equal(store.getActiveDevice("missing"), null);
    assert.equal(store.getActiveDevice(id), null);
    const { token, device } = store.approveDevice(id);
    const before = readFileSync(path, "utf8");
    const active = store.getActiveDevice(id);
    assert.deepEqual(active, device);
    assert.ok(!("tokenHmac" in active));
    assert.ok(readFileSync(path, "utf8") === before);
    const snapshot = JSON.parse(before);
    snapshot.securityEpoch++;
    snapshot.rightsEpoch++;
    writeFileSync(path, JSON.stringify(snapshot));
    store.load();
    assert.equal(store.getActiveDevice(id), null);
    assert.equal(store.findByToken(token), null);
  });

  test("input and public rights are detached from stored rights across all access paths", () => {
    const rights = { root: { read: true, edit: false } };
    const id = pending({ rights });
    rights.root.edit = true;
    const { device, token } = store.approveDevice(id);
    assert.equal(device.rights.root.edit, false);
    device.rights.root.edit = true;
    for (const read of [() => store.listDevices()[0], () => store.findByToken(token), () => store.getActiveDevice(id)]) {
      const view = read();
      assert.equal(view.rights.root.edit, false);
      view.rights.root.edit = true;
    }
    assert.equal(store.listDevices()[0].rights.root.edit, false);
    const edited = store.updateDeviceRights(id, rights);
    assert.equal(edited.issuedRightsEpoch, store.rightsEpoch());
    rights.root.edit = false;
    edited.rights.root.read = false;
    assert.deepEqual(store.findByToken(token).rights.root, { read: true, edit: true });
  });

  test("browser rights edits stay read-only across reload without changing the caller's input", () => {
    const rights = { root: { read: true, edit: true } };
    const id = pending({ tokenClass: "browser", rights });
    const { token } = store.approveDevice(id);
    assert.equal(rights.root.edit, true);
    assert.equal(store.updateDeviceRights(id, rights).rights.root.edit, false);
    assert.equal(rights.root.edit, true);
    store.load();
    assert.equal(store.findByToken(token).rights.root.edit, false);
  });

  test("authorization notifications observe committed revocation, deletion and global epoch changes", () => {
    const events = [];
    store = new DeviceTokenStore({
      stateDir: tempDir, pepper,
      onAuthorizationChange(id) {
        const disk = JSON.parse(readFileSync(path, "utf8"));
        assert.equal(disk.rightsEpoch, store.rightsEpoch());
        assert.equal(disk.devices.length, store.listDevices().length);
        if (id !== null) {
          assert.equal(store.getActiveDevice(id), null);
          assert.ok(disk.devices.every((d) => d.deviceId !== id || (d.revokedAt && d.tokenHmac === null)));
        }
        events.push([id, disk.rightsEpoch, disk.devices.length]);
      },
    });
    const id = pending();
    const { token } = store.approveDevice(id);
    store.findByToken(token);
    store.updateDeviceRights(id, {});
    store.bumpRightsEpoch();
    store.revokeDevice(id);
    store.load();
    assert.equal(store.findByToken(token), null);
    store.deleteDevice(id);
    assert.deepEqual(events, [[null, 2, 1], [null, 3, 1], [id, 3, 1], [id, 3, 0]]);
  });

  test("failed persistence leaves every operation's state and notifications untouched", () => {
    const events = [];
    store = new DeviceTokenStore({ stateDir: tempDir, pepper, onAuthorizationChange: (id) => events.push(id) });
    const id = pending();
    const { token } = store.approveDevice(id);
    const waiting = pending();
    const before = structuredClone(store.listDevices());
    const disk = readFileSync(path, "utf8");
    mkdirSync(`${path}.tmp`);
    for (const change of [
      () => pending(), () => store.approveDevice(waiting), () => store.findByToken(token, "127.0.0.1"),
      () => store.bumpRightsEpoch(), () => store.updateDeviceRights(id, {}),
      () => store.revokeDevice(id), () => store.deleteDevice(id),
    ]) {
      assert.throws(change);
      assert.deepEqual(store.listDevices(), before);
      assert.equal(store.rightsEpoch(), 1);
      assert.deepEqual(events, []);
      assert.ok(readFileSync(path, "utf8") === disk);
    }
    assert.equal(store.getActiveDevice(id).lastUsedAt, null);
  });

  test("a throwing authorization-change callback does not misreport committed changes", () => {
    store = new DeviceTokenStore({
      stateDir: tempDir, pepper,
      onAuthorizationChange() { throw new Error("bridge unavailable"); },
    });
    const id = pending();
    const { token } = store.approveDevice(id);

    // Global epoch bump commits durably despite the failed notification.
    store.bumpRightsEpoch();
    assert.equal(store.rightsEpoch(), 2);

    // Revocation commits despite the failed notification.
    store.revokeDevice(id);
    assert.equal(store.findByToken(token), null);
    assert.equal(store.getActiveDevice(id), null);

    // Root-epoch apply reports the notification failure without throwing,
    // and the epoch is already applied (and persists on the next save).
    assert.equal(store.applyRootRightsEpoch(3), false);
    assert.equal(store.rightsEpoch(), 3);
    assert.throws(() => store.applyRootRightsEpoch(3), DeviceTokenError);
    pending();
    const reloaded = new DeviceTokenStore({ stateDir: tempDir, pepper });
    assert.equal(reloaded.rightsEpoch(), 3);
  });
});
