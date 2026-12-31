import assert from "node:assert/strict";
import { test, describe, before, after, beforeEach, afterEach } from "node:test";
import { mkdirSync, mkdtempSync, readdirSync, rmSync, existsSync, readFileSync, writeFileSync } from "node:fs";
import { createHash, createPrivateKey, X509Certificate } from "node:crypto";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { execFileSync, spawnSync } from "node:child_process";
import { TlsIdentity } from "../dist/tls-identity.js";
import { assertPrivateFiles, ensurePrivateDirectory } from "../dist/windows-state-acl.js";

const OPENSSL = "C:/Program Files/Git/usr/bin/openssl.exe";

describe("TlsIdentity", () => {
  let tempDir;
  let scratch;
  let originalStateDir;

  before(() => {
    originalStateDir = process.env.BFE_STATE_DIR;
  });

  after(() => {
    if (originalStateDir) process.env.BFE_STATE_DIR = originalStateDir;
    else delete process.env.BFE_STATE_DIR;
  });

  beforeEach(() => {
    scratch = mkdtempSync(join(tmpdir(), "bfe-tls-"));
    tempDir = join(scratch, "private state & fixture");
    process.env.BFE_STATE_DIR = tempDir;
  });

  afterEach(() => {
    if (scratch && existsSync(scratch)) rmSync(scratch, { recursive: true, force: true });
    if (originalStateDir) process.env.BFE_STATE_DIR = originalStateDir;
    else delete process.env.BFE_STATE_DIR;
  });

  test("generates ML-DSA-65 key and self-signed cert via OpenSSL (post-quantum)", async () => {
    const tls = new TlsIdentity();
    await tls.initialize();
    ensurePrivateDirectory(tempDir);
    assertPrivateFiles(["identity.key", "identity.crt", "identity.json"].map((file) => join(tempDir, file)));

    const key = readFileSync(join(tempDir, "identity.key"), "utf8");
    const crt = readFileSync(join(tempDir, "identity.crt"), "utf8");

    assert.ok(key.includes("-----BEGIN PRIVATE KEY-----"));
    assert.ok(crt.includes("-----BEGIN CERTIFICATE-----"));
    assert.equal(createPrivateKey(key).asymmetricKeyType, "ml-dsa-65");
    const cert = new X509Certificate(crt);
    assert.equal(cert.publicKey.asymmetricKeyType, "ml-dsa-65");
    assert.ok(cert.verify(cert.publicKey));
    const identity = JSON.parse(readFileSync(join(tempDir, "identity.json"), "utf8"));
    assert.ok(typeof identity.serverId === "string" && identity.serverId.length > 0);
    assert.equal(identity.fp, await tls.getFingerprint());
    const pem = execFileSync(OPENSSL, ["x509", "-in", join(tempDir, "identity.crt"), "-pubkey", "-noout"]);
    const der = execFileSync(OPENSSL, ["pkey", "-pubin", "-outform", "DER"], { input: pem });
    assert.equal(identity.fp, `sha256-${createHash("sha256").update(der).digest("hex")}`);
  });

  test("refuses an unprotected state directory before writing TLS identity files", async () => {
    mkdirSync(tempDir);
    await assert.rejects(new TlsIdentity().initialize(), /verified current-user-only Windows ACL/);
    assert.deepEqual(readdirSync(tempDir), []);
  });

  test("cert contains correct SANs from configured bind addresses", async () => {
    const tls = new TlsIdentity({ bindHosts: ["192.168.1.50", "myserver.local"] });
    await tls.initialize();

    const sanOut = spawnSync(OPENSSL, ["x509", "-in", join(tempDir, "identity.crt"), "-noout", "-ext", "subjectAltName"], { encoding: "utf8" }).stdout;
    assert.ok(sanOut.includes("192.168.1.50"), sanOut);
    assert.ok(sanOut.includes("myserver.local"), sanOut);
  });

  test("reissue preserves key (same SPKI fingerprint) when SANs change", async () => {
    const tls1 = new TlsIdentity({ bindHosts: ["192.168.1.50"] });
    await tls1.initialize();
    const fp1 = await tls1.getFingerprint();
    const metadata = join(tempDir, "identity.json");
    const originalIdentity = readFileSync(metadata, "utf8");

    await tls1.reissue(["192.168.1.51", "newhost.local"]);
    const fp2 = await tls1.getFingerprint();

    assert.equal(fp1, fp2, "SPKI fingerprint must be identical after reissue");
    assert.equal(readFileSync(metadata, "utf8"), originalIdentity);
    const certPath = join(tempDir, "identity.crt");
    assertPrivateFiles([join(tempDir, "identity.key"), certPath, metadata]);
    const reissued = readFileSync(certPath, "utf8");
    assert.ok((await TlsIdentity.verify({ certPath, pin: fp1, host: "newhost.local" })).ok);
    await assert.rejects(tls1.reissue(["newhost.local,DNS:extra.local"]), /invalid SAN/i);
    const invalidExpiry = new TlsIdentity({ validityDays: 0 });
    await assert.rejects(invalidExpiry.reissue(["different.local"]), /certificate generation failed/);
    assert.equal(readFileSync(certPath, "utf8"), reissued);
    assert.equal(readFileSync(metadata, "utf8"), originalIdentity);
  });

  test("IPv6 binds get IP SANs and equivalent spelling does not trigger reissue", async () => {
    await new TlsIdentity({ bindHosts: ["::1", "PC.local"] }).initialize();
    const certPath = join(tempDir, "identity.crt");
    const original = readFileSync(certPath, "utf8");
    const pin = TlsIdentity.spkiFingerprint(certPath);
    assert.ok(new X509Certificate(original).checkIP("::1"));
    assert.ok((await TlsIdentity.verify({ certPath, pin, host: "::1" })).ok);
    await new TlsIdentity({ bindHosts: ["0:0:0:0:0:0:0:1", "pc.local", "::1"] }).initialize();
    assert.equal(readFileSync(certPath, "utf8"), original);
  });

  test("startup reissues only for changed binds and preserves ML-DSA key, serverId and pin", async () => {
    const certPath = join(tempDir, "identity.crt");
    const keyPath = join(tempDir, "identity.key");
    const metadata = join(tempDir, "identity.json");
    const start = (bindHosts) => new TlsIdentity({ stateDir: tempDir, bindHosts }).initialize();
    await start(["192.168.1.50", "pc.local"]);
    const original = readFileSync(certPath, "utf8");
    const key = readFileSync(keyPath);
    const identity = readFileSync(metadata, "utf8");
    const { fp: pin } = JSON.parse(identity);
    await start(["pc.local", "192.168.1.50"]);
    assert.equal(readFileSync(certPath, "utf8"), original);
    await start(["192.168.1.50"]);
    assert.equal((await TlsIdentity.verify({ certPath, pin, host: "pc.local" })).ok, false);
    await start(["192.168.1.5"]);
    assert.equal((await TlsIdentity.verify({ certPath, pin, host: "192.168.1.5" })).ok, true);
    assert.equal((await TlsIdentity.verify({ certPath, pin, host: "192.168.1.50" })).ok, false);
    assert.ok(readFileSync(keyPath).equals(key));
    assert.equal(readFileSync(metadata, "utf8"), identity);
    assert.equal(new X509Certificate(readFileSync(certPath)).publicKey.asymmetricKeyType, "ml-dsa-65");
  });

  for (const missing of ["key", "crt", "json"]) {
    test(`missing identity.${missing} fails closed, leaving surviving files untouched`, async () => {
      const tls = new TlsIdentity();
      await tls.initialize();
      const path = join(tempDir, `identity.${missing}`);
      rmSync(path);
      const survivors = ["key", "crt", "json"].filter(ext => ext !== missing)
        .map(ext => join(tempDir, `identity.${ext}`));
      const before = survivors.map(file => readFileSync(file));
      await assert.rejects(tls.initialize(), /incomplete/i);
      await assert.rejects(tls.reissue(["192.168.1.5"]), /incomplete/i);
      assert.equal(existsSync(path), false);
      survivors.forEach((file, i) => assert.ok(readFileSync(file).equals(before[i])));
    });
  }

  test("a mismatched key or metadata cannot be adopted through startup or reissue", async () => {
    const tls = new TlsIdentity();
    await tls.initialize();
    const certPath = join(tempDir, "identity.crt");
    const original = readFileSync(certPath);
    const metadata = join(tempDir, "identity.json");
    const identity = readFileSync(metadata);
    writeFileSync(metadata, JSON.stringify({ serverId: "test", fp: "wrong" }));
    await assert.rejects(tls.initialize());
    writeFileSync(metadata, "{");
    await assert.rejects(tls.initialize());
    writeFileSync(metadata, identity);
    const other = join(tempDir, "other");
    await new TlsIdentity({ stateDir: other }).initialize();
    writeFileSync(join(tempDir, "identity.key"), readFileSync(join(other, "identity.key")));
    await assert.rejects(new TlsIdentity({ bindHosts: ["192.168.1.5"] }).initialize());
    await assert.rejects(tls.reissue(["192.168.1.5"]));
    assert.ok(readFileSync(certPath).equals(original));
    assert.ok(readFileSync(metadata).equals(identity));
  });

  test("default startup refuses an existing EC fallback identity", async () => {
    await new TlsIdentity({ algorithm: "EC-P256" }).initialize();
    await assert.rejects(new TlsIdentity().initialize());
  });

  test("verifier accepts valid cert with matching pin, valid date, matching SAN", async () => {
    const tls = new TlsIdentity({ bindHosts: ["192.168.1.50"] });
    await tls.initialize();
    const fp = await tls.getFingerprint();

    const result = await TlsIdentity.verify({
      certPath: join(tempDir, "identity.crt"),
      pin: fp,
      host: "192.168.1.50",
    });

    assert.equal(result.ok, true);
  });

  test("verifier requires an exact IP or DNS SAN", async () => {
    const tls = new TlsIdentity({ bindHosts: ["192.168.1.50", "myserver.local"] });
    await tls.initialize();
    const certPath = join(tempDir, "identity.crt");
    const pin = await tls.getFingerprint();
    assert.ok((await TlsIdentity.verify({ certPath, pin, host: "MYSERVER.local" })).ok);
    for (const host of ["192.168.1.5", "myserver", "myserver.loc", ".local", "myserver.local.evil", ""]) {
      const result = await TlsIdentity.verify({ certPath, pin, host });
      assert.equal(result.ok, false, host);
      assert.match(result.reason, /SAN/);
    }
  });

  test("no CN fallback, wildcard expansion, or DNS SAN for an IP", async () => {
    const tls = new TlsIdentity();
    await tls.initialize();
    const certPath = join(tempDir, "fixture.crt");
    const pin = await tls.getFingerprint();
    for (const [host, san] of [["pc.local", null], ["pc.local", "DNS:*.local"], ["127.0.0.1", "DNS:127.0.0.1"]]) {
      execFileSync(OPENSSL, ["req", "-new", "-x509", "-key", join(tempDir, "identity.key"),
        "-subj", `/CN=${host}`, "-out", certPath, ...(san ? ["-addext", `subjectAltName=${san}`] : [])]);
      assert.equal((await TlsIdentity.verify({ certPath, pin, host })).ok, false);
    }
    writeFileSync(certPath, "invalid");
    assert.equal((await TlsIdentity.verify({ certPath, pin, host: "pc.local" })).ok, false);
  });

  for (const [boundary, reason, offset] of [["validFromDate", /not yet valid/, -1000], ["validToDate", /expired/, 1000]]) {
    test(`verifier and startup reject dates outside ${boundary}`, async (t) => {
      const tls = new TlsIdentity();
      await tls.initialize();
      const certPath = join(tempDir, "identity.crt");
      const cert = new X509Certificate(readFileSync(certPath));
      const pin = await tls.getFingerprint();
      t.mock.method(Date, "now", () => cert[boundary].getTime() + offset);
      const result = await TlsIdentity.verify({ certPath, pin, host: "127.0.0.1" });
      assert.equal(result.ok, false);
      assert.match(result.reason, reason);
      await assert.rejects(tls.initialize(), reason);
    });
  }

  test("verifier rejects wrong SAN", async () => {
    const tls = new TlsIdentity({ bindHosts: ["192.168.1.50"] });
    await tls.initialize();
    const fp = await tls.getFingerprint();

    const result = await TlsIdentity.verify({
      certPath: join(tempDir, "identity.crt"),
      pin: fp,
      host: "192.168.1.51",
    });

    assert.equal(result.ok, false);
    assert.ok(result.reason.includes("SAN"));
  });

  test("verifier rejects wrong pin", async () => {
    const tls = new TlsIdentity({ bindHosts: ["192.168.1.50"] });
    await tls.initialize();
    const wrongPin = "sha256-" + "a".repeat(64);

    const result = await TlsIdentity.verify({
      certPath: join(tempDir, "identity.crt"),
      pin: wrongPin,
      host: "192.168.1.50",
    });

    assert.equal(result.ok, false);
    assert.ok(result.reason.includes("pin"));
  });
});
