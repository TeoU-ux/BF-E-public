import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  appendFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, truncateSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { AUDIT_FILE_NAME, AuditLog } from "../dist/audit-log.js";

const inventoryUrl = new URL("../dist/state-inventory.js", import.meta.url).href;
const tlsUrl = new URL("../dist/tls-identity.js", import.meta.url).href;
const tokensUrl = new URL("../dist/device-tokens.js", import.meta.url).href;
const indexUrl = new URL("../dist/index.js", import.meta.url).href;
const limit = 20_000_000;

for (const pruned of [false, true]) {
  test(`startup ${pruned ? "refuses writer-pruned" : "reaches TLS for clear"} audit history`, { timeout: 120_000 }, (t) => {
    const base = join(tmpdir(), "opencode");
    mkdirSync(base, { recursive: true });
    const scratch = mkdtempSync(join(base, "bfe-pruned-startup-"));
    t.after(() => rmSync(scratch, { recursive: true, force: true, maxRetries: 3 }));
    const stateDir = join(scratch, "state");
    const env = { ...process.env, BFE_STATE_DIR: stateDir, BFE_BIND: "127.0.0.1",
      BFE_API_PORT: "4710", BFE_ADMIN_PORT: "4711" };
    delete env.BFE_STATE_FORMAT;
    delete env.NODE_OPTIONS;
    const setup = spawnSync(process.execPath, ["--input-type=module", "-e", `
      const { StateInventory } = await import(${JSON.stringify(inventoryUrl)});
      new StateInventory().initialize();
    `], { env, encoding: "utf8", timeout: 15_000 });
    assert.equal(setup.error === undefined && setup.status === 0, true, "private fixture initialized");
    rmSync(join(stateDir, "server.lock"));

    const audit = new AuditLog({ stateDir, pepper: readFileSync(join(stateDir, "pepper.bin")) });
    audit.append({ type: "file.read" });
    if (pruned) {
      const padding = Buffer.alloc(limit, 0x20);
      padding[limit - 1] = 0x0a;
      for (let turn = 0; turn < 5; turn++) {
        const size = statSync(audit.path).size;
        // Whitespace-only fixture padding forces rotation without changing authenticated records.
        appendFileSync(audit.path, padding.subarray(size));
        audit.append({ type: "file.read" });
        assert.equal(statSync(`${audit.path}.1`).size, limit);
        truncateSync(`${audit.path}.1`, size);
      }
      assert.deepEqual(readdirSync(stateDir).filter((name) =>
        name === AUDIT_FILE_NAME || name.startsWith(`${AUDIT_FILE_NAME}.`)).sort(),
      [AUDIT_FILE_NAME, ...[1, 2, 3, 4].map((n) => `${AUDIT_FILE_NAME}.${n}`)].sort());
      const records = readFileSync(audit.path, "utf8").trimEnd().split("\n").map(JSON.parse);
      assert.equal(records[0].type, "audit.overflow");
      assert.equal(records[0].rotationPruned, true);
      assert.equal(audit.verifyChain().ok, true);
      assert.equal(audit.inspectRecovery().status, "ambiguous");
      assert.equal(audit.inspectRecovery().code, "RECOVERY_RETAINED_PREFIX");
    } else {
      assert.equal(audit.inspectRecovery().status, "clear");
    }

    const snapshot = () => readdirSync(stateDir).sort()
      .filter((name) => /^(audit.*|pairing\.json|tokens\.json)$/.test(name))
      .map((name) => [name, readFileSync(join(stateDir, name))]);
    const before = snapshot();
    assert.ok(before.some(([name]) => name === "tokens.json"));
    assert.ok(before.some(([name]) => name === "pairing.json"));
    const child = spawnSync(process.execPath, ["--input-type=module", "-e", `
      const flags = { token: false, tls: false, listen: false };
      const { Server } = await import("node:net");
      Server.prototype.listen = function () { flags.listen = true; throw new Error("TEST_LISTEN"); };
      const { TlsIdentity } = await import(${JSON.stringify(tlsUrl)});
      TlsIdentity.prototype.initialize = async function () { flags.tls = true; throw new Error("TEST_TLS"); };
      const { DeviceTokenStore } = await import(${JSON.stringify(tokensUrl)});
      const load = DeviceTokenStore.prototype.load;
      DeviceTokenStore.prototype.load = function () { flags.token = true; return load.call(this); };
      try { await import(${JSON.stringify(indexUrl)}); }
      catch (error) { console.error(error.message); process.exitCode = 1; }
      finally { console.log(JSON.stringify(flags)); }
    `], { env, encoding: "utf8", timeout: 15_000 });
    assert.equal(child.error === undefined && child.signal === null && child.status === 1, true,
      "startup exits without timeout");
    assert.deepEqual(JSON.parse(child.stdout.trim()),
      { token: !pruned, tls: !pruned, listen: false });
    assert.equal(child.stderr.trim(), pruned ? "BF&E startup recovery required." : "BF&E server startup refused.");
    if (pruned) assert.deepEqual(snapshot(), before, "audit and authorization bytes are unchanged");
    for (const name of ["service.json", "identity.key", "identity.crt", "identity.json"]) {
      assert.equal(existsSync(join(stateDir, name)), false, "no service or TLS identity created");
    }
  });
}
