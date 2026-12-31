import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { restoreBackup, verifyBackup, writeEncryptedArchive } from "../dist/backup.js";
import { DeviceTokenStore } from "../dist/device-tokens.js";
import { ensurePrivateDirectory } from "../dist/windows-state-acl.js";

const PEPPER = Buffer.alloc(32, 71);
const PASSPHRASE = "synthetic retention archive fixture";

/*
 * Capture provenance: the existing server/dist/audit-log.js at capture
 * time exposed the historical .5 slots; no build was run. Its exact source
 * revision and artifact digest were not recorded. The six segments below are
 * its emitted stdout, split at the filename headers. The capture ran from
 * the project root in PowerShell:

@'
import fs from 'node:fs';
import { syncBuiltinESMExports } from 'node:module';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
const base = join(tmpdir(), 'opencode');
fs.mkdirSync(base, { recursive: true });
const dir = fs.mkdtempSync(join(base, 'bfe-legacy-audit-generation-'));
const active = join(dir, 'audit.jsonl');
const stat = fs.statSync;
try {
  const { AuditLog, AUDIT_FILES } = await import('./server/dist/audit-log.js');
  if (!AUDIT_FILES.includes('audit.jsonl.5')) throw Error('missing historical allowlist');
  const audit = new AuditLog({ stateDir: dir, pepper: Buffer.alloc(32, 71) });
  audit.append({ type: 'server.boot' });
  fs.statSync = (path, ...args) => path === active ? { size: 20 * 1024 * 1024 + 1 } : stat(path, ...args);
  syncBuiltinESMExports();
  for (let n = 1; n <= 6; n++) audit.append({ type: 'file.read', relPath: `fixture-${n}.txt`, outcome: 'ok' });
  if (audit.verifyChain().count !== 12 || !audit.verifyChain().ok) throw Error('historical fixture invalid');
  for (const name of AUDIT_FILES.slice(0, 6)) {
    console.log(name);
    process.stdout.write(fs.readFileSync(join(dir, name), 'utf8'));
  }
} finally {
  fs.statSync = stat;
  syncBuiltinESMExports();
  fs.rmSync(dir, { recursive: true, force: true });
}
'@ | node --input-type=module -
 */
const legacySegments = [
  `{"seq":2,"ts":"2026-12-24T15:19:39.021Z","type":"audit.overflow","outcome":"rotated","prevMac":"f9dc245bc04bc830c704835d21673a349b9fc0229b3f69e950ccea6057d6dfa3","mac":"d70fe7dcd1b050087d328b673b650cf0299b2aaa7b4fca566c4746caac38733d"}
{"seq":3,"ts":"2026-12-24T15:19:39.023Z","type":"file.read","relPath":"fixture-1.txt","outcome":"ok","prevMac":"d70fe7dcd1b050087d328b673b650cf0299b2aaa7b4fca566c4746caac38733d","mac":"af6955fff9ebac24d8deb6fcaac6bdbbe638dde36f4e503eda331e752d8d32ed"}
`,
  `{"seq":4,"ts":"2026-12-24T15:19:39.029Z","type":"audit.overflow","outcome":"rotated","prevMac":"af6955fff9ebac24d8deb6fcaac6bdbbe638dde36f4e503eda331e752d8d32ed","mac":"1754b7a59f0ace719b7d0affc8c7117470fe100a8328ce6a4d03515061d637cb"}
{"seq":5,"ts":"2026-12-24T15:19:39.031Z","type":"file.read","relPath":"fixture-2.txt","outcome":"ok","prevMac":"1754b7a59f0ace719b7d0affc8c7117470fe100a8328ce6a4d03515061d637cb","mac":"219d42a51798e7cb93ad094164372b67b6319b16a5b56bb90651a89872940de3"}
`,
  `{"seq":6,"ts":"2026-12-24T15:19:39.040Z","type":"audit.overflow","outcome":"rotated","prevMac":"219d42a51798e7cb93ad094164372b67b6319b16a5b56bb90651a89872940de3","mac":"72bbcb9307fdd4ef1967c8ef34001b5511cb370b35be15a283d200a7cc872815"}
{"seq":7,"ts":"2026-12-24T15:19:39.042Z","type":"file.read","relPath":"fixture-3.txt","outcome":"ok","prevMac":"72bbcb9307fdd4ef1967c8ef34001b5511cb370b35be15a283d200a7cc872815","mac":"ae2ad1592aaf02571250ed6ad90e1217e360e5749ada0c2711e7bcef1b966515"}
`,
  `{"seq":8,"ts":"2026-12-24T15:19:39.053Z","type":"audit.overflow","outcome":"rotated","prevMac":"ae2ad1592aaf02571250ed6ad90e1217e360e5749ada0c2711e7bcef1b966515","mac":"3cb7b875994a85f353b70e65daa90bdf91ffe91b2f215935ebc145b2f4864141"}
{"seq":9,"ts":"2026-12-24T15:19:39.055Z","type":"file.read","relPath":"fixture-4.txt","outcome":"ok","prevMac":"3cb7b875994a85f353b70e65daa90bdf91ffe91b2f215935ebc145b2f4864141","mac":"a9b3a9d8984522bfd39a9f7e87cdb89249195a47c98288a503ac1c303bb2c744"}
`,
  `{"seq":10,"ts":"2026-12-24T15:19:39.065Z","type":"audit.overflow","outcome":"rotated","prevMac":"a9b3a9d8984522bfd39a9f7e87cdb89249195a47c98288a503ac1c303bb2c744","mac":"274ced123bbd03fd0314941d4537518947e56e36917e147919c1a1a41f94af48"}
{"seq":11,"ts":"2026-12-24T15:19:39.067Z","type":"file.read","relPath":"fixture-5.txt","outcome":"ok","prevMac":"274ced123bbd03fd0314941d4537518947e56e36917e147919c1a1a41f94af48","mac":"800784779ccfedd208501d416f57b91440cc1f03524f8ca83f1075114d60e7fc"}
`,
  `{"seq":12,"ts":"2026-12-24T15:19:39.079Z","type":"audit.overflow","outcome":"rotated","prevMac":"800784779ccfedd208501d416f57b91440cc1f03524f8ca83f1075114d60e7fc","mac":"cabb1ceb367f09d6ea2eefac3ed24c66ac45107103cfbd3921fa30e130dfd829"}
{"seq":13,"ts":"2026-12-24T15:19:39.081Z","type":"file.read","relPath":"fixture-6.txt","outcome":"ok","prevMac":"cabb1ceb367f09d6ea2eefac3ed24c66ac45107103cfbd3921fa30e130dfd829","mac":"521cd06740cd4043000ff4cd324bc2a38c130a8e26aaf00c41af7dcf4dc4034a"}
`,
];
const auditNames = ["audit.jsonl.5", "audit.jsonl.4", "audit.jsonl.3", "audit.jsonl.2", "audit.jsonl.1", "audit.jsonl"];

test("historical six-slot encrypted audit archive compatibility", { timeout: 30_000 }, async (t) => {
  const base = join(tmpdir(), "opencode");
  mkdirSync(base, { recursive: true });
  const scratch = mkdtempSync(join(base, "bfe-retention-archive-"));
  t.after(() => rmSync(scratch, { recursive: true, force: true }));
  const home = join(scratch, "private");
  ensurePrivateDirectory(home);
  const fixtureDir = join(home, "credential-fixture");
  ensurePrivateDirectory(fixtureDir);

  const tokens = new DeviceTokenStore({ stateDir: fixtureDir, pepper: PEPPER });
  tokens.load();
  const pending = tokens.createPendingDevice({
    name: "Synthetic archive device",
    tokenClass: "apk",
    rights: { root1: { read: true, edit: false } },
    expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
  });
  const { token } = tokens.approveDevice(pending.deviceId);
  assert.ok(tokens.findByToken(token), "fixture token must authenticate before restore");
  const expectedEpochs = { securityEpoch: tokens.securityEpoch() + 1, rightsEpoch: tokens.rightsEpoch() + 1 };
  const stateFiles = {
    "pepper.bin": PEPPER.toString("base64"),
    "tokens.json": readFileSync(join(fixtureDir, "tokens.json")).toString("base64"),
  };

  async function archive(name, files) {
    const outPath = join(home, `${name}.bfe.json`);
    await writeEncryptedArchive({ outPath, passphrase: PASSPHRASE, payload: { files } });
    const envelope = JSON.parse(readFileSync(outPath, "utf8"));
    assert.ok(typeof envelope.data === "string" && envelope.data.length > 0 &&
      typeof envelope.cipher?.tag === "string" && !Object.hasOwn(envelope, "files"), "fixture must be encrypted");
    return outPath;
  }

  for (const [mode, emptyActive] of [["captured populated active", false], ["derivative with empty active", true]]) {
    await t.test(mode, async () => {
      // The derivative replaces only the active bytes with an empty file to
      // model the boundary before the first post-rotation record is written.
      const audit = Object.fromEntries(auditNames.map((name, index) =>
        [name, Buffer.from(emptyActive && name === "audit.jsonl" ? "" : legacySegments[index])]));
      assert.equal(JSON.parse(audit["audit.jsonl.5"].toString().split("\n", 1)[0]).seq, 2);
      const pairing = {
        secret: "synthetic-legacy-pairing-secret",
        receipts: { "synthetic-legacy-receipt": { deviceId: pending.deviceId } },
        ...(emptyActive
          ? { pendingId: "synthetic-pending", receiptHmac: "b".repeat(64) }
          : { outstanding: { secretHmac: "a".repeat(64), expiresAt: Date.now() + 120_000 } }),
      };
      const files = {
        ...stateFiles,
        "pairing.json": Buffer.from(JSON.stringify(pairing)).toString("base64"),
        ...Object.fromEntries(Object.entries(audit).map(([name, bytes]) => [name, bytes.toString("base64")])),
      };
      const name = emptyActive ? "empty-active" : "populated-active";
      const inPath = await archive(name, files);
      assert.deepEqual(await verifyBackup({ outPath: inPath, passphrase: PASSPHRASE }),
        { ok: true, files: Object.keys(files).sort() });

      const stateDir = join(home, `${name}-restored`);
      assert.deepEqual(await restoreBackup({ stateDir, inPath, passphrase: PASSPHRASE }), expectedEpochs);
      assert.deepEqual(readdirSync(stateDir).filter((entry) => entry.startsWith("audit.jsonl")).sort(),
        [...auditNames].sort());
      for (const [file, bytes] of Object.entries(audit)) {
        assert.ok(readFileSync(join(stateDir, file)).equals(bytes), `restored ${file} bytes must match`);
      }
      const pepper = readFileSync(join(stateDir, "pepper.bin"));
      assert.ok(pepper.equals(PEPPER), "restored pepper must match");
      const tokenState = JSON.parse(readFileSync(join(stateDir, "tokens.json"), "utf8"));
      assert.ok(Array.isArray(tokenState.devices) && tokenState.devices.length === 0,
        "restored token inventory must be empty before loading");
      const restored = new DeviceTokenStore({ stateDir, pepper });
      restored.load();
      assert.ok(restored.findByToken(token) === null, "fixture token must be revoked");
      const pairingAfter = JSON.parse(readFileSync(join(stateDir, "pairing.json"), "utf8"));
      assert.ok(pairingAfter.outstanding === null && pairingAfter.receiptHmac === null &&
        pairingAfter.pending === null && !Object.hasOwn(pairingAfter, "pendingId"), "fixture pairing authority must be cleared");
      assert.ok(pairingAfter.secret === null, "legacy pairing secret must be cleared");
      assert.ok(pairingAfter.receipts !== null && typeof pairingAfter.receipts === "object" &&
        !Array.isArray(pairingAfter.receipts) && Object.keys(pairingAfter.receipts).length === 0,
        "legacy pairing receipt inventory must be empty");
    });
  }

  await t.test("a gap inside the historical rotations is refused", async () => {
    const files = { ...stateFiles };
    for (const [index, name] of auditNames.entries()) {
      if (name !== "audit.jsonl.3") files[name] = Buffer.from(legacySegments[index]).toString("base64");
    }
    const inPath = await archive("missing-middle", files);
    const stateDir = join(home, "missing-middle-restored");
    const invalidAudit = {
      code: "INVALID_AUDIT",
      message: "Missing or invalid retained audit history. If this is an older archive, re-export from the original stopped state if available.",
    };
    await assert.rejects(verifyBackup({ outPath: inPath, passphrase: PASSPHRASE }), invalidAudit);
    await assert.rejects(restoreBackup({ stateDir, inPath, passphrase: PASSPHRASE }), invalidAudit);
    assert.equal(existsSync(stateDir), false);
  });
});
