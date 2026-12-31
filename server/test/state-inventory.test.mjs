import assert from "node:assert/strict";
import { test, describe, beforeEach, afterEach } from "node:test";
import { linkSync, mkdirSync, mkdtempSync, rmSync, existsSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { PROTOCOL_VERSION } from "@bfe/protocol";
import { StateInventory } from "../dist/state-inventory.js";
import { assertPrivateFiles, ensurePrivateDirectory } from "../dist/windows-state-acl.js";

describe("StateInventory", () => {
  let tempDir;
  let scratch;
  beforeEach((t) => {
    scratch = mkdtempSync(join(tmpdir(), "bfe-test-"));
    tempDir = join(scratch, "private state");
    t.mock.property(process, "env", {
      ...process.env, BFE_STATE_DIR: tempDir, LOCALAPPDATA: join(tempDir, "local"),
      TEMP: scratch, TMP: scratch, TMPDIR: scratch,
    });
  });

  afterEach(() => {
    if (existsSync(scratch)) rmSync(scratch, { recursive: true, force: true });
  });

  test("defaults to LOCALAPPDATA/BF&E and refuses a missing or relative base", () => {
    delete process.env.BFE_STATE_DIR;
    assert.equal(new StateInventory().stateDir, join(tempDir, "local", "BF&E"));
    delete process.env.LOCALAPPDATA;
    assert.throws(() => new StateInventory(), /LOCALAPPDATA/);
    process.env.LOCALAPPDATA = "relative";
    assert.throws(() => new StateInventory(), /LOCALAPPDATA/);
  });

  test("legacy state requires explicit selection before any new state is created", () => {
    delete process.env.BFE_STATE_DIR;
    const legacy = join(scratch, "bfe", "BF&E");
    mkdirSync(legacy, { recursive: true });
    writeFileSync(join(legacy, "identity.json"), '{"serverId":"legacy"}');
    assert.throws(() => new StateInventory(), /legacy.*BFE_STATE_DIR/i);
    assert.equal(existsSync(process.env.LOCALAPPDATA), false);
    process.env.BFE_STATE_DIR = legacy;
    assert.equal(new StateInventory().stateDir, legacy);
    assert.deepEqual(readdirSync(legacy), ["identity.json"]);
  });

  test("creates all required state files on first init", () => {
    const inventory = new StateInventory();
    inventory.initialize();
    assertPrivateFiles(["pepper.bin", "admin.json", "tokens.json", "pairing.json"].map((file) => join(tempDir, file)));

    const required = [
      "config.json",
      // identity.key/crt/json are owned by TlsIdentity, not StateInventory
      "pepper.bin",
      "admin.json",
      "tokens.json",
      "pairing.json",
      "audit.jsonl",
      "server.lock",
      "backups/",
    ];
    assert.equal(existsSync(join(tempDir, "service.json")), false);
    assert.deepEqual(JSON.parse(readFileSync(join(tempDir, "tokens.json"), "utf8")), {});

    for (const f of required) {
      const full = join(tempDir, f);
      if (f.endsWith("/")) {
        assert.ok(existsSync(full), `directory ${f} should exist`);
      } else {
        assert.ok(existsSync(full), `file ${f} should exist`);
      }
    }
  });

  for (const artifact of ["state-format.json", "authority", "security.sqlite", "security.sqlite-journal"]) {
    test(`legacy initialization refuses ${artifact} instead of creating a second authority`, () => {
      ensurePrivateDirectory(tempDir);
      if (artifact === "authority") mkdirSync(join(tempDir, artifact));
      else writeFileSync(join(tempDir, artifact), "synthetic authority marker");
      const before = readdirSync(tempDir);
      assert.throws(() => new StateInventory().initialize(), /security state format requires explicit initialization/i);
      assert.deepEqual(readdirSync(tempDir), before);
      if (artifact !== "authority") {
        assert.equal(readFileSync(join(tempDir, artifact), "utf8"), "synthetic authority marker");
      }
    });
  }

  test("config.json contains roots, binds, profile, caps (lower-only)", () => {
    const inventory = new StateInventory();
    inventory.initialize();

    const config = JSON.parse(readFileSync(join(tempDir, "config.json"), "utf8"));
    assert.ok(Array.isArray(config.roots));
    assert.ok(config.binds);
    assert.equal(config.profile, "lan-tls");
    assert.ok(typeof config.editCapBytes === "number" && config.editCapBytes > 0);
    assert.ok(typeof config.viewCapBytes === "number" && config.viewCapBytes > 0);
    assert.ok(config.editCapBytes <= config.viewCapBytes);
  });

  test("does not fabricate TLS identity files (TlsIdentity owns them)", () => {
    const inventory = new StateInventory();
    inventory.initialize();

    assert.equal(existsSync(join(tempDir, "identity.key")), false);
    assert.equal(existsSync(join(tempDir, "identity.crt")), false);
    assert.equal(existsSync(join(tempDir, "identity.json")), false);
  });

  test("pepper.bin is 32 bytes of random data", () => {
    const inventory = new StateInventory();
    inventory.initialize();

    const pepper = readFileSync(join(tempDir, "pepper.bin"));
    assert.equal(pepper.length, 32);
  });

  test("admin.json starts unenrolled (AdminAuth owns the real Argon2id hash)", () => {
    const inventory = new StateInventory();
    inventory.initialize();

    const admin = JSON.parse(readFileSync(join(tempDir, "admin.json"), "utf8"));
    assert.equal(admin.hash, null);
    assert.equal(admin.createdAt, null);
  });

  test("server.lock contains pid and bootId", () => {
    const inventory = new StateInventory();
    inventory.initialize();

    const lock = JSON.parse(readFileSync(join(tempDir, "server.lock"), "utf8"));
    assert.equal(lock.pid, process.pid);
    assert.equal(lock.bootId, inventory.bootId);
  });

  test("publishService atomically replaces stale metadata using this boot and TLS identity", () => {
    ensurePrivateDirectory(tempDir);
    const file = join(tempDir, "service.json");
    writeFileSync(file, "stale");
    const previous = join(tempDir, "previous");
    linkSync(file, previous);
    const inventory = new StateInventory();
    inventory.initialize();
    assert.equal(readFileSync(file, "utf8"), "stale");
    const serverId = crypto.randomUUID();
    writeFileSync(join(tempDir, "identity.json"), JSON.stringify({ serverId, fp: "private-fixture" }));
    const url = "https://127.0.0.1:4710";
    inventory.publishService(serverId, url);
    assert.deepEqual(JSON.parse(readFileSync(file, "utf8")), {
      id: serverId, appVersion: "0.1.0", protocolVersion: PROTOCOL_VERSION,
      url, pid: process.pid, bootId: inventory.bootId,
    });
    assert.equal(readFileSync(previous, "utf8"), "stale");
  });

  test("invalid identity, credentials or non-origin URLs cannot replace service metadata", () => {
    const inventory = new StateInventory();
    inventory.initialize();
    const serverId = crypto.randomUUID();
    writeFileSync(join(tempDir, "identity.json"), JSON.stringify({ serverId }));
    const url = "https://localhost:4710";
    inventory.publishService(serverId, url);
    const file = join(tempDir, "service.json");
    const previous = readFileSync(file, "utf8");
    assert.throws(() => inventory.publishService("wrong", url), /identity/);
    for (const invalid of ["https://user:pass@localhost", `${url}?token=test`, `${url}/path`, `${url}#secret`]) {
      assert.throws(() => inventory.publishService(serverId, invalid), /origin/);
    }
    assert.equal(readFileSync(file, "utf8"), previous);
  });

  test("failed publication cleans up the temporary file", () => {
    const inventory = new StateInventory();
    inventory.initialize();
    const serverId = crypto.randomUUID();
    writeFileSync(join(tempDir, "identity.json"), JSON.stringify({ serverId }));
    mkdirSync(join(tempDir, "service.json"));
    const before = readdirSync(tempDir);
    assert.throws(() => inventory.publishService(serverId, "https://127.0.0.1:4710"));
    assert.deepEqual(readdirSync(tempDir), before);
  });

  test("second initialize() on same instance is idempotent (does not overwrite)", () => {
    const inventory = new StateInventory();
    inventory.initialize();
    const firstPepper = readFileSync(join(tempDir, "pepper.bin"));

    inventory.initialize();
    const secondPepper = readFileSync(join(tempDir, "pepper.bin"));

    assert.deepEqual(firstPepper, secondPepper);
    assert.equal(existsSync(join(tempDir, "identity.json")), false);
  });

  test("BFE_STATE_DIR override works", () => {
    const customDir = join(scratch, "custom");
    process.env.BFE_STATE_DIR = customDir;
    try {
      const inventory = new StateInventory();
      inventory.initialize();
      assert.ok(existsSync(join(customDir, "config.json")));
    } finally {
      rmSync(customDir, { recursive: true, force: true });
      process.env.BFE_STATE_DIR = tempDir;
    }
  });

  test("refuses an existing non-private scratch directory before populating state", () => {
    const dir = join(scratch, "public");
    mkdirSync(dir);
    process.env.BFE_STATE_DIR = dir;
    assert.throws(() => new StateInventory().initialize(), /verified current-user-only Windows ACL/);
    assert.deepEqual(readdirSync(dir), []);
  });

  test("an established identity cannot silently recreate missing state", () => {
    const inventory = new StateInventory();
    inventory.initialize();
    writeFileSync(join(tempDir, "identity.json"), JSON.stringify({ serverId: "established" }));
    rmSync(join(tempDir, "audit.jsonl"));
    assert.throws(() => new StateInventory().initialize(), /missing.*audit\.jsonl/i);
    assert.equal(existsSync(join(tempDir, "audit.jsonl")), false);
  });
});
