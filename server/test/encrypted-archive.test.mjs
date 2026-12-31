import assert from "node:assert/strict";
import { afterEach, beforeEach, describe, test } from "node:test";
import { closeSync, existsSync, ftruncateSync, linkSync, mkdirSync, mkdtempSync, openSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { createCipheriv, randomBytes } from "node:crypto";
import { hashRaw } from "@node-rs/argon2";
import { BackupError, readEncryptedArchive, restoreBackup, restoreGateBackup, verifyBackup, writeEncryptedArchive } from "../dist/backup.js";

const PASS = "synthetic archive fixture passphrase";
const TEMP = join(tmpdir(), "opencode");

async function writeLegacyFixture(outPath, payload) {
  const kdf = { memoryCost: 65_536, timeCost: 3, parallelism: 4, outputLen: 32 };
  const salt = randomBytes(16);
  const nonce = randomBytes(12);
  const key = await hashRaw(PASS, { ...kdf, salt });
  try {
    const cipher = createCipheriv("aes-256-gcm", key, nonce);
    cipher.setAAD(Buffer.from(
      `bfe-backup-v1|argon2id|m=65536,t=3,p=4,len=32|salt=${salt.toString("base64")}|nonce=${nonce.toString("base64")}`,
    ));
    const data = Buffer.concat([cipher.update(JSON.stringify(payload)), cipher.final()]);
    writeFileSync(outPath, JSON.stringify({
      v: 1, kdf: { name: "argon2id", ...kdf, salt: salt.toString("base64") },
      cipher: { name: "aes-256-gcm", nonce: nonce.toString("base64"), tag: cipher.getAuthTag().toString("base64") },
      data: data.toString("base64"),
    }));
  } finally {
    key.fill(0);
  }
}

describe("generic encrypted archive I/O", () => {
  let root;
  let inPath;
  beforeEach(() => {
    mkdirSync(TEMP, { recursive: true });
    root = mkdtempSync(join(TEMP, "bfe-encrypted-archive-"));
    inPath = join(root, "archive.json");
  });
  afterEach(() => rmSync(root, { recursive: true, force: true }));

  test("roundtrips a generic evidence object and overrides its version without mutation", async () => {
    const payload = { kind: "bfe-preservation-v1", v: 19, nested: { names: ["one", "二"], count: 2 }, empty: null };
    await writeEncryptedArchive({ payload, passphrase: PASS, outPath: inPath });
    assert.deepEqual(await readEncryptedArchive({ inPath, passphrase: PASS }), { ...payload, v: 2 });
    assert.equal(payload.v, 19);
    const envelope = JSON.parse(readFileSync(inPath, "utf8"));
    assert.equal(envelope.v, 2);
    assert.equal(envelope.kdf.name, "argon2id");
    assert.equal(envelope.cipher.name, "aes-256-gcm");
    assert.equal(Buffer.from(envelope.wrappedKey.data, "base64").length, 32);
    assert.equal(readFileSync(inPath, "utf8").includes(payload.kind), false);
  });

  test("rejects a wrong passphrase", async () => {
    await writeEncryptedArchive({ payload: { kind: "fixture" }, passphrase: PASS, outPath: inPath });
    await assert.rejects(readEncryptedArchive({ inPath, passphrase: "wrong" }), { code: "DECRYPT_FAILED" });
  });

  test("reads legacy v1 objects but rejects nonobjects and mismatched payload versions", async () => {
    const payload = { v: 1, kind: "legacy-fixture", nested: { count: 1 } };
    await writeLegacyFixture(inPath, payload);
    assert.deepEqual(await readEncryptedArchive({ inPath, passphrase: PASS }), payload);
    for (const invalid of [null, [], "value", { v: 2 }, {}]) {
      await writeLegacyFixture(inPath, invalid);
      await assert.rejects(readEncryptedArchive({ inPath, passphrase: PASS }), { code: "DECRYPT_FAILED" });
    }
  });

  test("rejects malformed, missing, directory, hardlinked and oversized input", async () => {
    await assert.rejects(readEncryptedArchive({ inPath, passphrase: PASS }), BackupError);
    await assert.rejects(readEncryptedArchive({ inPath: root, passphrase: PASS }), BackupError);
    for (const raw of ["not JSON", "null", "[]", "{}", '{"v":2}']) {
      writeFileSync(inPath, raw);
      await assert.rejects(readEncryptedArchive({ inPath, passphrase: PASS }), { code: "DECRYPT_FAILED" });
    }
    const hardlink = join(root, "hardlink.json");
    linkSync(inPath, hardlink);
    await assert.rejects(readEncryptedArchive({ inPath, passphrase: PASS }), { code: "DECRYPT_FAILED" });
    rmSync(hardlink);
    const fd = openSync(inPath, "w");
    try {
      ftruncateSync(fd, 512 * 1024 * 1024 + 1);
    } finally {
      closeSync(fd);
    }
    await assert.rejects(readEncryptedArchive({ inPath, passphrase: PASS }), { code: "DECRYPT_FAILED" });
  });

  test("evidence without the normal allowlisted files map cannot verify or restore", async () => {
    await writeEncryptedArchive({ payload: { kind: "bfe-preservation-v1" }, passphrase: PASS, outPath: inPath });
    const target = join(root, "restore");
    await assert.rejects(verifyBackup({ outPath: inPath, passphrase: PASS }), { code: "DECRYPT_FAILED" });
    await assert.rejects(restoreBackup({ inPath, passphrase: PASS, stateDir: target }), { code: "DECRYPT_FAILED" });
    await assert.rejects(restoreGateBackup({ inPath, passphrase: PASS, scratchDir: target }), { code: "DECRYPT_FAILED" });
    assert.equal(existsSync(target), false);
  });

  test("never overwrites an existing archive", async () => {
    writeFileSync(inPath, "existing bytes");
    await assert.rejects(writeEncryptedArchive({ payload: {}, passphrase: PASS, outPath: inPath }), { code: "EEXIST" });
    assert.equal(readFileSync(inPath, "utf8"), "existing bytes");
  });

  test("preflights payload expansion before producing an oversized archive", async (t) => {
    const byteLength = Buffer.byteLength;
    t.mock.method(Buffer, "byteLength", (value, encoding) =>
      typeof value === "string" && value.includes('"kind":"oversized-fixture"')
        ? Math.floor((512 * 1024 * 1024 - 4096) * 3 / 4) + 1
        : byteLength(value, encoding));
    const outPath = join(root, "uncreated", "archive.json");
    await assert.rejects(writeEncryptedArchive({
      payload: { kind: "oversized-fixture" }, passphrase: PASS, outPath,
    }), { code: "ARCHIVE_TOO_LARGE" });
    assert.equal(existsSync(join(root, "uncreated")), false);
  });

  test("checks the final serialized envelope size before creating its destination", async (t) => {
    const byteLength = Buffer.byteLength;
    t.mock.method(Buffer, "byteLength", (value, encoding) =>
      typeof value === "string" && value.includes('"wrappedKey":')
        ? 512 * 1024 * 1024 + 1
        : byteLength(value, encoding));
    const outPath = join(root, "uncreated", "archive.json");
    await assert.rejects(writeEncryptedArchive({
      payload: { kind: "fixture" }, passphrase: PASS, outPath,
    }), { code: "ARCHIVE_TOO_LARGE" });
    assert.equal(existsSync(join(root, "uncreated")), false);
  });

  test("rejects empty passphrases and nonobject writer payloads without creating output", async () => {
    await assert.rejects(writeEncryptedArchive({ payload: {}, passphrase: "", outPath: inPath }), BackupError);
    await assert.rejects(readEncryptedArchive({ inPath, passphrase: "" }), BackupError);
    for (const payload of [null, [], "value", 1]) {
      await assert.rejects(writeEncryptedArchive({ payload, passphrase: PASS, outPath: inPath }), BackupError);
    }
    assert.equal(existsSync(inPath), false);
  });
});
