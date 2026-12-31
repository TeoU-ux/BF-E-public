import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { test } from "node:test";
import { StateInventory } from "../dist/state-inventory.js";
import { SingleInstanceLock } from "../dist/single-instance.js";

const index = new URL("../dist/index.js", import.meta.url).href;
const tls = new URL("../dist/tls-identity.js", import.meta.url).href;
const tokens = new URL("../dist/device-tokens.js", import.meta.url).href;
const lockModule = new URL("../dist/single-instance.js", import.meta.url).href;

function checkOutput(actual, expected) {
  assert.equal(actual === expected, true, "startup output mismatch");
}

function checkSnapshot(actual, expected) {
  const same = actual.length === expected.length && actual.every(([path, bytes], i) =>
    path === expected[i][0] && bytes.equals(expected[i][1]));
  assert.equal(same, true, "fixture file inventory or bytes changed");
}

test("comparison failures do not expose output or fixture bytes", () => {
  const canary = "synthetic-private-output-canary";
  for (const check of [
    () => checkOutput(canary, "expected"),
    () => checkSnapshot([["fixture", Buffer.from(canary)]], [["fixture", Buffer.from("expected")]]),
  ]) {
    assert.throws(check, (error) => !error.message.includes(canary));
  }
});

for (const corrupt of [false, true]) {
  test(`entrypoint ${corrupt ? "refuses corrupt authority" : "reaches TLS with intact authority"}`, (t) => {
    const base = join(tmpdir(), "opencode");
    mkdirSync(base, { recursive: true });
    const scratch = mkdtempSync(join(base, "bfe-corrupt-authority-"));
    t.after(() => rmSync(scratch, { recursive: true, force: true, maxRetries: 3 }));
    const stateDir = join(scratch, "state");
    const previous = process.env.BFE_STATE_DIR;
    process.env.BFE_STATE_DIR = stateDir;
    try {
      const inventory = new StateInventory();
      inventory.ensurePrivateState();
      const lock = new SingleInstanceLock({ stateDir, bootId: inventory.bootId });
      lock.acquire();
      try {
        const store = inventory.initializeSecurityState({ allowCreate: true });
        try {
          assert.equal(store.execute({ type: "rights.advance" }).outcome, "committed");
          assert.ok(store.auditRecords().length > 0);
        } finally { store.close(); }
      } finally { lock.release(); }
    } finally {
      if (previous === undefined) delete process.env.BFE_STATE_DIR;
      else process.env.BFE_STATE_DIR = previous;
    }

    const dbPath = join(stateDir, "authority", "security.sqlite");
    if (corrupt) {
      // Functional integrity check only: change fixture data without modifying its authenticator.
      const db = new DatabaseSync(dbPath);
      try {
        const result = db.prepare("UPDATE audit SET record=json_set(record,'$.reason','tampered') WHERE seq=1").run();
        assert.equal(result.changes, 1);
      } finally { db.close(); }
    }
    const snapshot = () => {
      const files = readdirSync(stateDir, { recursive: true, withFileTypes: true })
        .filter((entry) => entry.isFile())
        .map((entry) => join(entry.parentPath, entry.name)).sort();
      return files.map((path) => [path, readFileSync(path)]);
    };
    const before = snapshot();
    const env = { ...process.env, BFE_STATE_DIR: stateDir, BFE_BIND: "127.0.0.1",
      BFE_API_PORT: "4710", BFE_ADMIN_PORT: "4711" };
    delete env.BFE_STATE_FORMAT;
    delete env.NODE_OPTIONS;
    const child = spawnSync(process.execPath, ["--input-type=module", "-e", `
      const flags = { token: false, tls: false, listen: false, released: false };
      const { Server } = await import("node:net");
      Server.prototype.listen = () => { flags.listen = true; throw Error("TEST_LISTEN"); };
      const { TlsIdentity } = await import(${JSON.stringify(tls)});
      TlsIdentity.prototype.initialize = () => { flags.tls = true; throw Error("TEST_TLS"); };
      const { DeviceTokenStore } = await import(${JSON.stringify(tokens)});
      const load = DeviceTokenStore.prototype.load;
      DeviceTokenStore.prototype.load = function (...args) { flags.token = true; return load.apply(this, args); };
      const { SingleInstanceLock } = await import(${JSON.stringify(lockModule)});
      const release = SingleInstanceLock.prototype.release;
      SingleInstanceLock.prototype.release = function (...args) {
        const result = release.apply(this, args); flags.released = true; return result;
      };
      try { await import(${JSON.stringify(index)}); }
      catch (error) { console.error(error.message); process.exitCode = 1; }
      finally { console.log(JSON.stringify(flags)); }
    `], { env, encoding: "utf8", timeout: 15_000 });
    assert.equal(child.error === undefined, true, "startup child launched without error");
    assert.equal(child.signal, null);
    assert.equal(child.status, 1);
    checkOutput(child.stderr.trim(), "BF&E server startup refused.");
    checkOutput(child.stdout.trim(),
      JSON.stringify({ token: !corrupt, tls: !corrupt, listen: false, released: true }));
    assert.equal(existsSync(join(stateDir, "server.lock")), false);
    for (const name of ["tokens.json", "pairing.json", "identity.key", "identity.crt", "identity.json", "service.json"]) {
      assert.equal(existsSync(join(stateDir, name)), false, name);
    }
    if (corrupt) checkSnapshot(snapshot(), before);
  });
}
