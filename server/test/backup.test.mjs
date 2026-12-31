import assert from "node:assert/strict";
import { test, describe, beforeEach, afterEach } from "node:test";
import { mkdtempSync, mkdirSync, rmSync, existsSync, writeFileSync, readFileSync, readdirSync, renameSync } from "node:fs";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { createServer } from "node:net";
import { request } from "node:https";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { randomBytes, createCipheriv } from "node:crypto";
import { hashRaw } from "@node-rs/argon2";
import { fileURLToPath } from "node:url";
import { AuditLog } from "../dist/audit-log.js";
import { exportBackup, restoreBackup, restoreGateBackup, verifyBackup, BackupError } from "../dist/backup.js";
import { DeviceTokenStore } from "../dist/device-tokens.js";
import { TlsIdentity } from "../dist/tls-identity.js";
import { assertPrivateFiles, ensurePrivateDirectory } from "../dist/windows-state-acl.js";
import { captureSource, prepareRestoreParent, restoreDestination, withStoppedState } from "../../scripts/backup.mjs";

const PASS = "correct horse battery staple";

function writeState(stateDir, pepper) {
  writeFileSync(join(stateDir, "pepper.bin"), pepper);
  writeFileSync(join(stateDir, "config.json"), JSON.stringify({ profile: "lan-tls", roots: [] }, null, 2));
  writeFileSync(join(stateDir, "admin.json"), JSON.stringify({ hash: "$argon2id$fake", createdAt: null }, null, 2));
  writeFileSync(join(stateDir, "identity.key"), "-----BEGIN PRIVATE KEY-----\nfake\n-----END PRIVATE KEY-----\n");
  writeFileSync(join(stateDir, "identity.crt"), "-----BEGIN CERTIFICATE-----\nfake\n-----END CERTIFICATE-----\n");
  writeFileSync(join(stateDir, "identity.json"), JSON.stringify({ serverId: "srv-1", fp: "sha256-x" }));
  new AuditLog({ stateDir, pepper }).append({ type: "server.boot" });
  writeFileSync(
    join(stateDir, "pairing.json"),
    JSON.stringify({ outstanding: { secretHmac: "deadbeef" }, receiptHmac: "cafe" }),
  );
  // Non-allowlisted files must never enter the archive.
  writeFileSync(join(stateDir, "server.lock"), JSON.stringify({ pid: 1 }));
  writeFileSync(join(stateDir, "notes-secret.txt"), "do not back up");
}

async function writeV1Archive(path, files) {
  const kdf = { memoryCost: 65_536, timeCost: 3, parallelism: 4, outputLen: 32 };
  const salt = randomBytes(16);
  const nonce = randomBytes(12);
  const key = await hashRaw(PASS, { ...kdf, salt });
  const aad = Buffer.from(
    `bfe-backup-v1|argon2id|m=${kdf.memoryCost},t=${kdf.timeCost},p=${kdf.parallelism},len=${kdf.outputLen}` +
      `|salt=${salt.toString("base64")}|nonce=${nonce.toString("base64")}`,
    "utf8",
  );
  const cipher = createCipheriv("aes-256-gcm", key, nonce);
  cipher.setAAD(aad);
  const data = Buffer.concat([cipher.update(JSON.stringify({ v: 1, files }), "utf8"), cipher.final()]);
  writeFileSync(path, JSON.stringify({
    v: 1,
    kdf: { name: "argon2id", ...kdf, salt: salt.toString("base64") },
    cipher: { name: "aes-256-gcm", nonce: nonce.toString("base64"), tag: cipher.getAuthTag().toString("base64") },
    data: data.toString("base64"),
  }));
}

describe("encrypted backup/restore", () => {
  let root;
  let temporary;
  let stateDir;
  let archivePath;
  let pepper;
  let rawToken;
  let epochsBefore;

  beforeEach(() => {
    temporary = mkdtempSync(join(tmpdir(), "bfe-backup-"));
    root = join(temporary, "private");
    ensurePrivateDirectory(root);
    stateDir = join(root, "state");
    archivePath = join(root, "out", "backup.bfe-backup.json");
    pepper = randomBytes(32);
    ensurePrivateDirectory(stateDir);
    writeState(stateDir, pepper);
    const store = new DeviceTokenStore({ stateDir, pepper });
    store.load();
    const pending = store.createPendingDevice({
      name: "Test Phone",
      tokenClass: "apk",
      rights: { "root-1": { read: true, edit: false } },
      expiresAt: new Date(Date.now() + 3600 * 1000).toISOString(),
    });
    rawToken = store.approveDevice(pending.deviceId).token;
    assert.ok(store.findByToken(rawToken), "precondition: token authenticates before backup");
    epochsBefore = { security: store.securityEpoch(), rights: store.rightsEpoch() };
  });

  afterEach(() => {
    if (temporary && existsSync(temporary)) rmSync(temporary, { recursive: true, force: true });
  });

  test("roundtrip: export -> wipe -> restore brings files back (pepper inside ciphertext)", async () => {
    const exported = await exportBackup({ stateDir, passphrase: PASS, outPath: archivePath });
    assert.ok(!exported.files.includes("server.lock"), "server.lock excluded");
    assert.ok(!exported.files.includes("notes-secret.txt"), "non-allowlisted file excluded");
    assert.ok(exported.files.includes("pepper.bin"), "pepper included per SECURITY §5.4 manifest");

    const verified = await verifyBackup({ outPath: archivePath, passphrase: PASS });
    assert.equal(verified.ok, true);
    assert.deepEqual(verified.files, exported.files);

    const configBefore = readFileSync(join(stateDir, "config.json"), "utf8");
    rmSync(stateDir, { recursive: true, force: true });
    assert.ok(!existsSync(stateDir));

    const restored = await restoreBackup({ stateDir, passphrase: PASS, inPath: archivePath });
    ensurePrivateDirectory(stateDir);
    assertPrivateFiles(["pepper.bin", "identity.key"].map((name) => join(stateDir, name)));
    assert.equal(readFileSync(join(stateDir, "config.json"), "utf8"), configBefore);
    assert.deepEqual(readFileSync(join(stateDir, "pepper.bin")), pepper, "pepper restored byte-equal");
    assert.ok(readFileSync(join(stateDir, "identity.key"), "utf8").includes("PRIVATE KEY"));
    assert.deepEqual(new AuditLog({ stateDir, pepper }).verifyChain(), { ok: true, count: 1 });
    assert.ok(!existsSync(join(stateDir, "server.lock")));
    assert.ok(!existsSync(join(stateDir, "notes-secret.txt")));
    assert.equal(restored.securityEpoch, epochsBefore.security + 1);
    assert.equal(restored.rightsEpoch, epochsBefore.rights + 1);
  });

  test("wrong passphrase is rejected and nothing is written", async () => {
    await exportBackup({ stateDir, passphrase: PASS, outPath: archivePath });
    const target = join(root, "restored-wrong");
    await assert.rejects(restoreBackup({ stateDir: target, passphrase: "wrong passphrase", inPath: archivePath }), (err) => {
      assert.ok(err instanceof BackupError);
      assert.equal(err.code, "DECRYPT_FAILED");
      return true;
    });
    assert.ok(!existsSync(target), "no state dir created on decryption failure");
    await assert.rejects(verifyBackup({ outPath: archivePath, passphrase: "wrong passphrase" }), BackupError);
  });

  test("restored snapshot tokens do not authenticate (epoch bump, same pepper)", async () => {
    await exportBackup({ stateDir, passphrase: PASS, outPath: archivePath });
    const target = join(root, "restored");
    await restoreBackup({ stateDir: target, passphrase: PASS, inPath: archivePath });

    // Keep the pepper for audit validation while advancing both epochs and clearing credentials.
    const restoredPepper = readFileSync(join(target, "pepper.bin"));
    assert.deepEqual(restoredPepper, pepper);
    const store = new DeviceTokenStore({ stateDir: target, pepper: restoredPepper });
    store.load();
    assert.equal(store.securityEpoch(), epochsBefore.security + 1);
    assert.equal(store.rightsEpoch(), epochsBefore.rights + 1);
    assert.deepEqual(JSON.parse(readFileSync(join(target, "tokens.json"), "utf8")).devices, []);
    assert.equal(store.findByToken(rawToken), null, "pre-restore token must not authenticate");

    // Pairing secrets/receipts from the snapshot are cleared (§5.1b).
    const pairing = JSON.parse(readFileSync(join(target, "pairing.json"), "utf8"));
    assert.equal(pairing.outstanding, null);
    assert.equal(pairing.receiptHmac, null);
  });

  test("a stopped repo+state backup restores the worktree and starts on loopback with snapshot tokens rejected", { timeout: 45_000 }, async () => {
    const rootRightsEpoch = epochsBefore.rights + 7;
    writeFileSync(join(stateDir, "config.json"), JSON.stringify({ roots: [], rootRightsEpoch }));
    const audit = new AuditLog({ stateDir, pepper });
    audit.append({ type: "file.read", outcome: "ok" });
    renameSync(audit.path, `${audit.path}.1`);
    writeFileSync(audit.path, "");
    audit.append({ type: "server.boot" });
    for (const name of ["identity.key", "identity.crt", "identity.json"]) rmSync(join(stateDir, name));
    const identity = new TlsIdentity({ stateDir });
    await identity.initialize();
    const pin = await identity.getFingerprint();

    const checkout = join(root, "checkout");
    mkdirSync(checkout);
    writeFileSync(join(checkout, "tracked.ts"), "edited worktree\r\n");
    writeFileSync(join(checkout, "new.ts"), "untracked source\n");
    writeFileSync(join(checkout, "release.keystore"), "fixture-not-for-backup");
    writeFileSync(join(checkout, "signing-password.txt"), "fixture-not-for-backup");
    const head = "a".repeat(40);
    const snapshots = {
      "rev-parse --verify HEAD": `${head}\n`,
      [`ls-tree -r --name-only -z ${head}`]: "tracked.ts\0deleted.ts\0",
      "ls-files -z --cached": "tracked.ts\0release.keystore\0",
      "ls-files -z --others --exclude-standard": "new.ts\0signing-password.txt\0",
    };
    const source = captureSource(checkout, (_dir, ...args) => Buffer.from(snapshots[args.join(" ")]));
    assert.deepEqual(source.files.map(({ path, tracked }) => [path, tracked]), [["new.ts", false], ["tracked.ts", true]]);
    assert.deepEqual(source.deleted, ["deleted.ts"]);

    const scratchDir = join(root, "rotated-restore");
    const target = join(scratchDir, "state");
    const lockPath = join(stateDir, "server.lock");
    await assert.rejects(withStoppedState(stateDir, () => assert.fail("must not enter while locked")), /State lock exists/);
    assert.equal(JSON.parse(readFileSync(lockPath, "utf8")).pid, 1);
    rmSync(lockPath); // Fixture only; the operator command never removes pre-existing lock markers.
    const exported = await withStoppedState(stateDir, async () => {
      assert.equal(JSON.parse(readFileSync(lockPath, "utf8")).pid, process.pid);
      return exportBackup({ stateDir, passphrase: PASS, outPath: archivePath, source });
    });
    assert.ok(!existsSync(lockPath));
    assert.ok(exported.files.includes("audit.jsonl.1"));
    assert.equal((await verifyBackup({ passphrase: PASS, outPath: archivePath, requireSource: true })).sourceFiles, 2);
    const epochs = await withStoppedState(stateDir, () => restoreGateBackup({
      scratchDir, passphrase: PASS, inPath: archivePath,
    }));
    ensurePrivateDirectory(scratchDir);
    ensurePrivateDirectory(target);
    assertPrivateFiles(["pepper.bin", "identity.key"].map((name) => join(target, name)));
    assert.equal(epochs.fp, pin);
    assert.equal(epochs.serverId, JSON.parse(readFileSync(join(stateDir, "identity.json"), "utf8")).serverId);
    assert.deepEqual(new AuditLog({ stateDir: target, pepper }).verifyChain(), { ok: true, count: 3 });
    assert.equal(epochs.securityEpoch, epochsBefore.security + 1);
    assert.equal(epochs.rightsEpoch, rootRightsEpoch + 1);
    assert.equal(await new TlsIdentity({ stateDir: target }).getFingerprint(), pin);
    assert.equal(readFileSync(join(scratchDir, "repo", "tracked.ts"), "utf8"), "edited worktree\r\n");
    assert.equal(readFileSync(join(scratchDir, "repo", "new.ts"), "utf8"), "untracked source\n");
    assert.ok(!existsSync(join(scratchDir, "repo", "release.keystore")));
    assert.ok(!existsSync(join(scratchDir, "repo", "signing-password.txt")));
    const manifest = JSON.parse(readFileSync(join(scratchDir, "source-manifest.json"), "utf8"));
    assert.deepEqual(manifest.deleted, ["deleted.ts"]);
    assert.equal(manifest.head, head);

    const reservations = [createServer(), createServer()];
    const ports = await Promise.all(reservations.map(async (server) => {
      server.listen(0, "127.0.0.1");
      await once(server, "listening");
      return String(server.address().port);
    }));
    await Promise.all(reservations.map((server) => new Promise((resolve) => server.close(resolve))));
    const child = spawn(process.execPath, [fileURLToPath(new URL("../dist/index.js", import.meta.url))], {
      env: { ...process.env, BFE_STATE_DIR: target, BFE_BIND: "127.0.0.1", BFE_API_PORT: ports[0], BFE_ADMIN_PORT: ports[1] },
      timeout: 25_000,
    });
    const closed = once(child, "close");
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (chunk) => { stdout += chunk; });
    child.stderr.on("data", (chunk) => { stderr += chunk; });
    try {
      let output = "";
      for await (const chunk of child.stdout.iterator({ destroyOnReturn: false })) {
        output += chunk;
        if (output.includes("BF&E admin listening")) break;
      }
      assert.match(output, /BF&E admin listening/);
      const ca = readFileSync(join(target, "identity.crt"));
      const status = (path, headers) => new Promise((resolve, reject) => {
        const req = request(`https://127.0.0.1:${ports[0]}${path}`, { ca, headers, timeout: 3000 }, (res) => {
          res.resume();
          resolve(res.statusCode);
        });
        req.on("error", reject);
        req.on("timeout", () => req.destroy(new Error("Restored server did not respond")));
        req.end();
      });
      assert.equal(await status("/api/v1/health"), 200);
      assert.equal(await status("/api/v1/roots", { authorization: `Bearer ${rawToken}` }), 401);
    } finally {
      child.kill();
      await closed;
    }
    for (const log of [stdout, stderr, readFileSync(join(target, "audit.jsonl"), "utf8"),
      readFileSync(join(target, "audit.jsonl.1"), "utf8")]) {
      assert.equal(log.includes(rawToken), false, "snapshot credential must not appear in local log sinks");
    }
  });

  for (const missing of ["config.json", "tokens.json", "admin.json", "pairing.json"]) {
    test(`gate restore refuses source-less archives missing ${missing} before creating a target`, async () => {
      for (const name of ["identity.key", "identity.crt", "identity.json"]) rmSync(join(stateDir, name));
      await new TlsIdentity({ stateDir }).initialize();
      rmSync(join(stateDir, missing));
      const snapshot = () => Object.fromEntries(readdirSync(stateDir).sort()
        .map((name) => [name, readFileSync(join(stateDir, name))]));
      const before = snapshot();
      await exportBackup({ stateDir, passphrase: PASS, outPath: archivePath });
      const target = join(root, "incomplete-restore");
      try {
        await assert.rejects(restoreGateBackup({
          scratchDir: target, passphrase: PASS, inPath: archivePath,
        }), { code: "INVALID_STATE" });
      } finally {
        assert.deepEqual(snapshot(), before, "source state remains byte-equal");
      }
      assert.equal(existsSync(target), false, "incomplete state must not create a restore target");
    });
  }

  test("backup refuses a missing retained segment before producing an archive", async () => {
    const audit = new AuditLog({ stateDir, pepper });
    const second = audit.append({ type: "server.boot" });
    writeFileSync(audit.path, `${JSON.stringify(second)}\n`);
    await assert.rejects(exportBackup({ stateDir, passphrase: PASS, outPath: archivePath }), { code: "INVALID_AUDIT" });
    assert.ok(!existsSync(archivePath));
  });

  test("backup requires the active audit file, but accepts a new empty log", async () => {
    const path = join(stateDir, "audit.jsonl");
    rmSync(path);
    await assert.rejects(exportBackup({ stateDir, passphrase: PASS, outPath: archivePath }), { code: "INVALID_AUDIT" });
    assert.ok(!existsSync(archivePath));
    writeFileSync(path, "");
    await exportBackup({ stateDir, passphrase: PASS, outPath: archivePath });
    assert.equal((await verifyBackup({ passphrase: PASS, outPath: archivePath })).ok, true);
  });

  test("legacy archive missing a required rotation is rejected before restore creates a target", async () => {
    const audit = new AuditLog({ stateDir, pepper });
    const second = audit.append({ type: "server.boot" });
    const legacy = join(root, "legacy.json");
    await writeV1Archive(legacy, {
      "pepper.bin": pepper.toString("base64"),
      "audit.jsonl": Buffer.from(`${JSON.stringify(second)}\n`).toString("base64"),
    });
    const target = join(root, "legacy-restore");
    await assert.rejects(verifyBackup({ outPath: legacy, passphrase: PASS }), {
      code: "INVALID_AUDIT",
      message: /re-export from the original stopped state/,
    });
    await assert.rejects(restoreBackup({ stateDir: target, passphrase: PASS, inPath: legacy }), { code: "INVALID_AUDIT" });
    assert.ok(!existsSync(target));
  });

  test("a complete legacy v1 archive still restores with credentials cleared", async () => {
    const files = Object.fromEntries(["pepper.bin", "tokens.json", "pairing.json", "audit.jsonl"]
      .map((name) => [name, readFileSync(join(stateDir, name)).toString("base64")]));
    const legacy = join(root, "legacy.json");
    await writeV1Archive(legacy, files);
    const target = join(root, "legacy-restore");
    const epochs = await restoreBackup({ stateDir: target, passphrase: PASS, inPath: legacy });
    assert.equal(epochs.securityEpoch, epochsBefore.security + 1);
    assert.deepEqual(JSON.parse(readFileSync(join(target, "tokens.json"), "utf8")).devices, []);
  });

  test("v2 authenticates both the wrapped key and the payload", async () => {
    await exportBackup({ stateDir, passphrase: PASS, outPath: archivePath });
    const original = JSON.parse(readFileSync(archivePath, "utf8"));
    assert.equal(original.v, 2);
    assert.equal(Buffer.from(original.wrappedKey.data, "base64").length, 32);
    for (const field of ["wrappedKey", "cipher"]) {
      const archive = structuredClone(original);
      const tag = Buffer.from(archive[field].tag, "base64");
      tag[0] ^= 1;
      archive[field].tag = tag.toString("base64");
      writeFileSync(archivePath, JSON.stringify(archive));
      await assert.rejects(verifyBackup({ outPath: archivePath, passphrase: PASS }), { code: "DECRYPT_FAILED" });
    }
  });

  test("export and restore leave existing destinations untouched", async () => {
    await exportBackup({ stateDir, passphrase: PASS, outPath: archivePath });
    const original = readFileSync(archivePath);
    await assert.rejects(exportBackup({ stateDir, passphrase: PASS, outPath: archivePath }), { code: "EEXIST" });
    assert.deepEqual(readFileSync(archivePath), original);

    const stateBefore = readFileSync(join(stateDir, "tokens.json"));
    await assert.rejects(restoreBackup({ stateDir, passphrase: PASS, inPath: archivePath }), {
      code: "RESTORE_TARGET_EXISTS",
    });
    assert.deepEqual(readFileSync(join(stateDir, "tokens.json")), stateBefore);
  });

  test("operator restores are confined to the private base excluded from file roots", () => {
    const base = join(root, ".bfe", "restores");
    const target = join(base, "run-01");
    assert.equal(restoreDestination(target, root), target);
    assert.throws(() => restoreDestination(base, root), /scratch destination/);
    assert.throws(() => restoreDestination(join(root, "shared", "run-01"), root), /scratch destination/);
    const nested = join(base, "nested", "run-01");
    prepareRestoreParent(restoreDestination(nested, root), root);
    ensurePrivateDirectory(join(base, "nested"));
  });

  test("restore refuses a missing or non-private parent without writing or changing permissions", async () => {
    await exportBackup({ stateDir, passphrase: PASS, outPath: archivePath });
    const shared = join(root, "shared");
    mkdirSync(shared);
    for (const parent of [shared, join(root, "missing")]) {
      const target = join(parent, "restore");
      await assert.rejects(restoreBackup({ stateDir: target, passphrase: PASS, inPath: archivePath }));
      assert.equal(existsSync(target), false);
    }
    assert.throws(() => ensurePrivateDirectory(shared), /verified current-user-only Windows ACL/);
  });

  test("path-traversal entry in a crafted archive is rejected, nothing written", async () => {
    // Craft a validly-encrypted archive (independent of backup.ts writers)
    // carrying a traversal entry alongside a legitimate one.
    const craftedPath = join(root, "crafted.json");
    await writeV1Archive(craftedPath, {
      "config.json": Buffer.from("{}").toString("base64"),
      "../evil.json": Buffer.from("pwned").toString("base64"),
    });

    const target = join(root, "restored-traversal");
    await assert.rejects(restoreBackup({ stateDir: target, passphrase: PASS, inPath: craftedPath }), (err) => {
      assert.ok(err instanceof BackupError);
      assert.equal(err.code, "UNSAFE_ENTRY");
      return true;
    });
    assert.ok(!existsSync(target), "nothing written when any entry is unsafe");
    assert.ok(!existsSync(join(root, "evil.json")));
  });
});
