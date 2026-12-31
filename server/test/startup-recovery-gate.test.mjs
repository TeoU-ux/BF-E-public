import assert from "node:assert/strict";
import { test } from "node:test";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { AuditLog } from "../dist/audit-log.js";
import { DeviceTokenStore } from "../dist/device-tokens.js";

const inventoryUrl = new URL("../dist/state-inventory.js", import.meta.url).href;
const tlsUrl = new URL("../dist/tls-identity.js", import.meta.url).href;
const tokensUrl = new URL("../dist/device-tokens.js", import.meta.url).href;
const indexUrl = new URL("../dist/index.js", import.meta.url).href;
const reason = "BF&E startup recovery required.";
const canary = "private-recovery-canary";
const snapshot = (stateDir) => readdirSync(stateDir).sort()
  .filter((name) => /^(audit.*|pairing\.json|tokens\.json)$/.test(name))
  .map((name) => [name, createHash("sha256").update(readFileSync(join(stateDir, name))).digest("hex")]);

for (const scenario of ["approved", "denied", "absent", "root-ready", "corrupt", "pruned"]) {
  test(`startup refuses ${scenario} recovery evidence without changing authorization or audit`, () => {
    const parent = join(tmpdir(), "opencode");
    mkdirSync(parent, { recursive: true });
    const scratch = mkdtempSync(join(parent, "bfe-startup-recovery-"));
    const stateDir = join(scratch, "state");
    const env = { ...process.env, BFE_STATE_DIR: stateDir, BFE_BIND: "127.0.0.1",
      BFE_API_PORT: "4710", BFE_ADMIN_PORT: "4711" };
    try {
      const setup = spawnSync(process.execPath, ["--input-type=module", "-e", `
        const { StateInventory } = await import(${JSON.stringify(inventoryUrl)});
        const inventory = new StateInventory();
        inventory.initialize();
      `], { env, encoding: "utf8", timeout: 15_000 });
      assert.equal(setup.error === undefined && setup.status === 0, true, "private fixture initialized");
      // initialize() without a lock creates a fixture-only lock; startup must acquire its own.
      rmSync(join(stateDir, "server.lock"));
      const pepper = readFileSync(join(stateDir, "pepper.bin"));
      const log = new AuditLog({ stateDir, pepper });
      const tokens = new DeviceTokenStore({ stateDir, pepper });
      tokens.load();
      let deviceId = canary;
      if (scenario === "approved" || scenario === "denied") {
        ({ deviceId } = tokens.createPendingDevice({
          name: canary, tokenClass: "apk", rights: {},
          expiresAt: new Date(Date.now() + 60_000).toISOString(),
        }));
        tokens.approveDevice(deviceId);
        if (scenario === "denied") tokens.revokeDevice(deviceId);
      }
      log.appendIntent(canary, { type: scenario === "root-ready" ? "roots.register" : "pairing.approve", deviceId });
      if (scenario === "root-ready") {
        log.append({ type: "roots.register.ready", intentId: canary, rootId: canary });
        const configPath = join(stateDir, "config.json");
        const config = JSON.parse(readFileSync(configPath, "utf8"));
        writeFileSync(configPath, JSON.stringify({ ...config, roots: [{ id: canary }] }));
      }
      if (scenario === "corrupt") writeFileSync(log.path, `{${canary}\n`);
      if (scenario === "pruned") {
        const records = Array.from({ length: 5 }, () => log.append({ type: "file.read" }));
        records.forEach((record, index) =>
          writeFileSync(`${log.path}.${5 - index}`, `${JSON.stringify(record)}\n`));
        writeFileSync(log.path, "");
        assert.equal(log.verifyChain().ok, true, "pruned fixture has a valid retained chain");
      }
      const before = snapshot(stateDir);
      const child = spawnSync(process.execPath, ["--input-type=module", "-e", `
        const { Server } = await import("node:net");
        Server.prototype.listen = function () { throw new Error("TEST_LISTENER_REACHED"); };
        const { TlsIdentity } = await import(${JSON.stringify(tlsUrl)});
        TlsIdentity.prototype.initialize = async function () { throw new Error("TEST_TLS_REACHED"); };
        const { DeviceTokenStore } = await import(${JSON.stringify(tokensUrl)});
        const load = DeviceTokenStore.prototype.load;
        DeviceTokenStore.prototype.load = function () {
          console.log("TEST_TOKEN_LOAD_REACHED");
          return load.call(this);
        };
        try { await import(${JSON.stringify(indexUrl)}); }
        catch (error) { console.error(error.message); process.exitCode = 1; }
      `], { env, encoding: "utf8", timeout: 15_000 });
      const output = `${child.stdout ?? ""}${child.stderr ?? ""}`;
      assert.equal(child.error === undefined && child.signal === null && child.status === 1, true,
        "startup exits nonzero without timeout");
      assert.equal(output.includes(canary) || output.includes(deviceId) || output.includes(stateDir), false,
        "diagnostics do not disclose fixture identifiers, paths or audit contents");
      assert.equal(JSON.stringify(snapshot(stateDir)) === JSON.stringify(before), true,
        "audit, pairing and token bytes remain unchanged");
      for (const name of ["service.json", "identity.key", "identity.crt", "identity.json"]) {
        assert.equal(existsSync(join(stateDir, name)), false, "no service or TLS identity created");
      }
      assert.equal(output.trim() === reason, true, "static recovery refusal precedes token loading, TLS and listeners");
    } finally {
      rmSync(scratch, { recursive: true, force: true });
    }
  });
}
