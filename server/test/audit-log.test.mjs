import assert from "node:assert/strict";
import { test, describe, beforeEach, afterEach } from "node:test";
import { mkdtempSync, rmSync, existsSync, readFileSync, writeFileSync, appendFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { randomBytes } from "node:crypto";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { AUDIT_FILES, AuditLog, verifyAuditSnapshot } from "../dist/audit-log.js";
import { ensurePrivateDirectory } from "../dist/windows-state-acl.js";

const FILE_LIMIT = 20_000_000;

function padTo(path, size) {
  const padding = Buffer.alloc(size - fs.statSync(path).size, 0x20);
  padding[padding.length - 1] = 0x0a;
  appendFileSync(path, padding);
}

describe("AuditLog (HMAC hash chain)", () => {
  let tempDir;
  let scratch;
  let pepper;
  let log;

  beforeEach(() => {
    scratch = mkdtempSync(join(tmpdir(), "bfe-audit-"));
    tempDir = join(scratch, "state");
    ensurePrivateDirectory(tempDir);
    pepper = randomBytes(32);
    log = new AuditLog({ stateDir: tempDir, pepper });
  });

  afterEach(() => {
    if (scratch && existsSync(scratch)) rmSync(scratch, { recursive: true, force: true });
  });

  test("appended records verify as an intact chain", () => {
    log.append({ type: "pairing.mint", outcome: "ok" });
    log.append({ type: "file.read", deviceId: "dev-1", rootId: "r1", relPath: "notes.txt", outcome: "ok" });
    log.append({ type: "file.write", deviceId: "dev-1", outcome: "ok" });
    const result = log.verifyChain();
    assert.equal(result.ok, true);
    assert.equal(result.count, 3);
  });

  test("tampering with a record breaks verification", () => {
    log.append({ type: "file.read", outcome: "ok" });
    log.append({ type: "file.write", outcome: "ok" });
    const path = join(tempDir, "audit.jsonl");
    const lines = readFileSync(path, "utf8").trim().split("\n");
    const tampered = JSON.parse(lines[0]);
    tampered.outcome = "denied";
    lines[0] = JSON.stringify(tampered);
    writeFileSync(path, lines.join("\n") + "\n");

    const result = log.verifyChain();
    assert.equal(result.ok, false);
  });

  test("startup refuses a corrupt retained record before publishing either listener", () => {
    writeFileSync(join(tempDir, "pepper.bin"), pepper);
    const first = log.append({ type: "file.read", outcome: "ok" });
    const second = log.append({ type: "auth.login", outcome: "ok" });
    writeFileSync(`${log.path}.1`, `${JSON.stringify(first)}\n`);
    writeFileSync(log.path, `${JSON.stringify(second)}\n`);
    assert.deepEqual(log.verifyChain(), { ok: true, count: 2 });
    writeFileSync(`${log.path}.1`, `${JSON.stringify({ ...first, outcome: "denied" })}\n`);

    const child = spawnSync(process.execPath, [fileURLToPath(new URL("../dist/index.js", import.meta.url))], {
      env: { ...process.env, BFE_STATE_DIR: tempDir, BFE_BIND: "127.0.0.1", BFE_API_PORT: "14700", BFE_ADMIN_PORT: "14701" },
      encoding: "utf8",
      timeout: 15000,
    });
    assert.ifError(child.error);
    assert.equal(child.status, 1, child.stderr);
    assert.match(child.stderr, /BF&E startup recovery required\./);
    assert.doesNotMatch(child.stdout, /listening/);
    assert.equal(existsSync(join(tempDir, "service.json")), false);
    assert.equal(existsSync(join(tempDir, "server.lock")), false);
  });

  test("pruned history requires all retained rotations; active log can be empty", () => {
    log.append({ type: "server.boot" });
    const records = Array.from({ length: 5 }, () => log.append({ type: "file.read", outcome: "ok" }));
    records.forEach((record, index) => writeFileSync(`${log.path}.${5 - index}`, `${JSON.stringify(record)}\n`));
    writeFileSync(log.path, "");
    assert.deepEqual(log.verifyChain(), { ok: true, count: 5 });
    const snapshot = () => verifyAuditSnapshot(pepper, (name) =>
      existsSync(join(tempDir, name)) ? readFileSync(join(tempDir, name), "utf8") : undefined);
    assert.ok(AUDIT_FILES.includes("audit.jsonl.5") && AUDIT_FILES.includes("audit-unauth.jsonl.5"));
    assert.deepEqual(snapshot(), { ok: true, count: 5 });
    const before = fs.readdirSync(tempDir).sort().map((name) => [name, readFileSync(join(tempDir, name))]);
    assert.throws(() => new AuditLog({ stateDir: tempDir, pepper }).append({ type: "file.read" }), /retention limit/);
    assert.deepEqual(fs.readdirSync(tempDir).sort().map((name) => [name, readFileSync(join(tempDir, name))]), before);

    // Removing only the legacy oldest segment must not qualify this as new pruning.
    rmSync(`${log.path}.5`);
    assert.equal(snapshot().ok, false);
    writeFileSync(`${log.path}.5`, before.find(([name]) => name.endsWith(".5"))[1]);

    // The records are still consecutive, but a retention slot is missing.
    appendFileSync(`${log.path}.4`, readFileSync(`${log.path}.3`));
    rmSync(`${log.path}.3`);
    assert.deepEqual(log.verifyChain(), { ok: false, count: 5, reason: "incomplete audit rotation" });
  });

  test("a legacy over-cap archive verifies read-only but a fresh append refuses without changing files", () => {
    const first = log.append({ type: "server.boot" });
    writeFileSync(`${log.path}.1`, `${JSON.stringify(first)}\n`);
    writeFileSync(log.path, "");
    padTo(`${log.path}.1`, FILE_LIMIT + 1);
    const before = readFileSync(`${log.path}.1`);
    const fresh = new AuditLog({ stateDir: tempDir, pepper });
    assert.deepEqual(fresh.verifyChain(), { ok: true, count: 1 });
    assert.equal(fresh.inspectRecovery().status, "clear");
    assert.throws(() => fresh.append({ type: "file.read" }), /retention limit/);
    assert.deepEqual(fs.readdirSync(tempDir).sort(), ["audit.jsonl", "audit.jsonl.1"]);
    assert.equal(fs.statSync(log.path).size, 0);
    assert.deepEqual(readFileSync(`${log.path}.1`), before);
  });

  test("a compatible historical genesis can be extended without rewriting its archive", () => {
    const genesis = log.append({ type: "server.boot" });
    const original = `${JSON.stringify(genesis)}\n`;
    writeFileSync(`${log.path}.1`, original);
    writeFileSync(log.path, "");
    const fresh = new AuditLog({ stateDir: tempDir, pepper });
    assert.deepEqual(fresh.verifyChain(), { ok: true, count: 1 });
    assert.equal(fresh.append({ type: "file.read" }).prevMac, genesis.mac);
    assert.equal(readFileSync(`${log.path}.1`, "utf8"), original);
    assert.deepEqual(fresh.verifyChain(), { ok: true, count: 2 });
  });

  test("rotation refuses to evict a complete legacy genesis when survivors lack versioned proof", () => {
    const records = Array.from({ length: 5 }, () => log.append({ type: "file.read" }));
    records.forEach((record, index) => {
      const path = index === 4 ? log.path : `${log.path}.${4 - index}`;
      writeFileSync(path, `${JSON.stringify(record)}\n`);
    });
    padTo(log.path, FILE_LIMIT);
    const before = fs.readdirSync(tempDir).sort().map((name) => [name, readFileSync(join(tempDir, name))]);
    const fresh = new AuditLog({ stateDir: tempDir, pepper });
    assert.equal(fresh.inspectRecovery().status, "clear");
    assert.throws(() => fresh.append({ type: "file.read" }), /cannot prove the rotated layout/);
    assert.deepEqual(fs.readdirSync(tempDir).sort().map((name) => [name, readFileSync(join(tempDir, name))]), before);
  });

  test("refusing a legacy mutation intent keeps the same writer available for audited reads", () => {
    const genesis = log.append({ type: "server.boot" });
    writeFileSync(`${log.path}.1`, `${JSON.stringify(genesis)}\n`);
    writeFileSync(log.path, "");
    const fresh = new AuditLog({ stateDir: tempDir, pepper });
    const firstRead = fresh.append({ type: "file.read" });
    const before = readFileSync(log.path);
    assert.throws(() => fresh.appendIntent("operation", { type: "roots.register" }), /retention limit/);
    assert.deepEqual(readFileSync(log.path), before);
    const nextRead = fresh.append({ type: "file.read" });
    assert.equal(nextRead.seq, firstRead.seq + 1);
    assert.equal(nextRead.prevMac, firstRead.mac);
    assert.deepEqual(fresh.verifyChain(), { ok: true, count: 3 });
    assert.equal(fresh.inspectRecovery().status, "clear");
  });

  test("a full layout with versioned survivors can admit an intent through normal rotation", () => {
    log.append({ type: "server.boot" });
    for (let turn = 0; turn < 4; turn++) {
      const activeSize = fs.statSync(log.path).size;
      padTo(log.path, FILE_LIMIT);
      log.append({ type: "file.read" });
      fs.truncateSync(`${log.path}.1`, activeSize);
    }
    padTo(log.path, FILE_LIMIT);
    const fresh = new AuditLog({ stateDir: tempDir, pepper });
    fresh.appendIntent("operation", { type: "device.revoke" });
    fresh.appendOutcome("operation", "ok");
    assert.deepEqual(fresh.verifyChain(), { ok: true, count: 11 });
    assert.equal(fresh.inspectRecovery().code, "RECOVERY_RETAINED_PREFIX");
  });

  for (const overBy of [0, 1]) {
    test(`signed UTF-8/escaped event ${overBy ? "one byte over" : "with exact fit"} includes LF`, () => {
      const event = { type: "file.read", relPath: '資料/😀/a"b\\c' };
      const measurement = new AuditLog({ stateDir: scratch, pepper });
      measurement.append({ type: "server.boot" });
      const candidate = measurement.append(event);
      const line = `${JSON.stringify(candidate)}\n`;
      const bytes = Buffer.byteLength(line);
      assert.ok(bytes > line.length);
      log.append({ type: "server.boot" });
      const priorSize = FILE_LIMIT - bytes + overBy;
      padTo(log.path, priorSize);
      const fresh = new AuditLog({ stateDir: tempDir, pepper });
      const actual = fresh.append(event);
      if (overBy) {
        assert.equal(fs.statSync(`${log.path}.1`).size, priorSize);
        const [marker, stored] = readFileSync(log.path, "utf8").trimEnd().split("\n").map((row) => JSON.parse(row));
        assert.equal(marker.type, "audit.overflow");
        assert.equal(marker.rotationVersion, 1);
        assert.equal(stored.prevMac, marker.mac);
        assert.equal(actual.seq, 3);
      } else {
        assert.equal(existsSync(`${log.path}.1`), false);
        assert.equal(fs.statSync(log.path).size, FILE_LIMIT);
        assert.equal(actual.seq, 2);
      }
      assert.equal(actual.relPath, event.relPath);
      assert.deepEqual(fresh.verifyChain(), { ok: true, count: overBy ? 3 : 2 });
    });
  }

  test("rotation with an oversized signed marker/event pair fails before touching any file", () => {
    log.append({ type: "server.boot" });
    padTo(log.path, FILE_LIMIT);
    const before = readFileSync(log.path);
    const original = Date.prototype.toISOString;
    // An ordinary sanitized event fits by construction; force the combined guard
    // using synthetic timestamps whose size does not affect the payload sanitizer.
    const timestamp = "1".repeat(FILE_LIMIT / 2);
    Date.prototype.toISOString = () => timestamp;
    try {
      assert.throws(() => log.append({ type: "file.read" }), /rotation record too large/);
    } finally {
      Date.prototype.toISOString = original;
    }
    assert.deepEqual(fs.readdirSync(tempDir), ["audit.jsonl"]);
    assert.deepEqual(readFileSync(log.path), before);
  });

  test("control/bidi characters are stripped from logged strings", () => {
    log.append({ type: "auth.login", deviceId: "bad\u0001\u202Ename\uFEFF" });
    const [record] = readFileSync(join(tempDir, "audit.jsonl"), "utf8").trim().split("\n").map((l) => JSON.parse(l));
    assert.equal(record.deviceId, "badname");
  });

  test("intent/outcome pairs reconcile dangling intents on startup", () => {
    log.appendIntent("intent-1", { type: "file.write", outcome: "intent" });
    log.append({ type: "file.read", outcome: "ok" });
    const aborted = log.reconcileOnStartup();
    assert.equal(aborted, 1);
    assert.equal(log.verifyChain().ok, true);
    // Second reconcile is a no-op (already aborted).
    assert.equal(log.reconcileOnStartup(), 0);
  });

  test("completed intents are not aborted by reconciliation", () => {
    log.appendIntent("intent-2", { type: "file.write", outcome: "intent" });
    log.appendOutcome("intent-2", "ok");
    assert.equal(log.reconcileOnStartup(), 0);
    assert.equal(log.verifyChain().ok, true);
  });

  test("root registration recovery distinguishes published config from an abandoned stage", () => {
    for (const rootId of ["registered", "abandoned"]) {
      log.appendIntent(rootId, { type: "roots.register" });
      log.append({ type: "roots.register.ready", intentId: rootId, rootId });
    }
    assert.equal(log.reconcileOnStartup(new Set(["registered"])), 2);
    const outcomes = readFileSync(log.path, "utf8").trim().split("\n").map((line) => JSON.parse(line))
      .filter(({ type }) => type === "outcome");
    assert.deepEqual(outcomes.map(({ rootId, outcome }) => [rootId, outcome]), [
      ["registered", "ok"], ["abandoned", "aborted"],
    ]);
    assert.equal(log.reconcileOnStartup(new Set(["registered"])), 0);
  });

  test("device evidence reconciles dangling pairing intents against committed token state", () => {
    const cases = [
      ["deny-absent", "pairing.deny", "gone"],
      ["deny-present", "pairing.deny", "present"],
      ["revoke-absent", "device.revoke", "gone2"],
      ["revoke-revoked", "device.revoke", "revoked-dev"],
      ["revoke-live", "device.revoke", "live"],
      ["approve-approved", "pairing.approve", "approved-dev"],
      ["approve-pending", "pairing.approve", "pending-dev"],
    ];
    for (const [intentId, type, deviceId] of cases) {
      log.appendIntent(intentId, { type, deviceId });
    }
    const reconciled = log.reconcileOnStartup(new Set(), {
      existingDeviceIds: new Set(["present", "revoked-dev", "live", "approved-dev", "pending-dev"]),
      revokedDeviceIds: new Set(["revoked-dev"]),
      approvedDeviceIds: new Set(["approved-dev"]),
    });
    assert.equal(reconciled, cases.length);
    const outcomes = readFileSync(log.path, "utf8").trim().split("\n").map((line) => JSON.parse(line))
      .filter(({ type }) => type === "outcome");
    assert.deepEqual(Object.fromEntries(outcomes.map(({ intentId, outcome }) => [intentId, outcome])), {
      "deny-absent": "denied",
      "deny-present": "aborted",
      "revoke-absent": "ok",
      "revoke-revoked": "ok",
      "revoke-live": "aborted",
      "approve-approved": "ok",
      "approve-pending": "aborted",
    });
    assert.equal(log.verifyChain().ok, true);
    assert.equal(log.reconcileOnStartup(new Set(), {
      existingDeviceIds: new Set(), revokedDeviceIds: new Set(), approvedDeviceIds: new Set(),
    }), 0);
  });

  test("without device evidence, dangling pairing intents reconcile as aborted (backward compatible)", () => {
    log.appendIntent("deny-no-evidence", { type: "pairing.deny", deviceId: "gone" });
    assert.equal(log.reconcileOnStartup(), 1);
    const outcomes = readFileSync(log.path, "utf8").trim().split("\n").map((line) => JSON.parse(line))
      .filter(({ type }) => type === "outcome");
    assert.deepEqual(outcomes.map(({ intentId, outcome }) => [intentId, outcome]), [
      ["deny-no-evidence", "aborted"],
    ]);
  });

  for (const stream of ["security", "flood"]) {
    for (const fault of ["appendFileSync", "fsyncSync", "closeSync", "renameSync", "writeFileSync"]) {
      test(`${stream} stream refuses later writes after uncertain ${fault}`, () => {
        const path = join(tempDir, stream === "security" ? "audit.jsonl" : "audit-unauth.jsonl");
        const append = (now) => stream === "security"
          ? log.append({ type: "file.read" })
          : log.recordExchangeDenial("direct", "credentials", now);
        append(0);
        if (fault === "renameSync" || fault === "writeFileSync") {
          padTo(path, FILE_LIMIT);
        }
        const original = fs[fault];
        const failure = new Error(`injected ${fault}`);
        fs[fault] = (...args) => {
          if (fault === "appendFileSync" || fault === "closeSync" || fault === "writeFileSync") original(...args);
          throw failure;
        };
        syncBuiltinESMExports();
        try {
          assert.throws(() => append(60_000), (error) => error === failure);
        } finally {
          fs[fault] = original;
          syncBuiltinESMExports();
        }
        const files = fs.readdirSync(tempDir).sort().map((name) => [name, readFileSync(join(tempDir, name))]);
        assert.throws(() => append(120_000), (error) => error === failure);
        assert.deepEqual(fs.readdirSync(tempDir).sort().map((name) => [name, readFileSync(join(tempDir, name))]), files);
      });
    }
  }

  test("append failure is not masked by close failure", () => {
    const append = fs.appendFileSync;
    const close = fs.closeSync;
    const failure = new Error("append failed");
    fs.appendFileSync = () => { throw failure; };
    fs.closeSync = (...args) => { close(...args); throw new Error("close failed"); };
    syncBuiltinESMExports();
    try {
      assert.throws(() => log.append({ type: "file.read" }), (error) => error === failure);
      assert.throws(() => log.append({ type: "file.read" }), (error) => error === failure);
    } finally {
      fs.appendFileSync = append;
      fs.closeSync = close;
      syncBuiltinESMExports();
    }
  });

  for (const stream of ["security", "flood"]) {
    test(`${stream} rotation records overflow before the triggering event`, () => {
      const path = join(tempDir, stream === "security" ? "audit.jsonl" : "audit-unauth.jsonl");
      const append = (now) => stream === "security"
        ? log.append({ type: "file.read" })
        : log.recordExchangeDenial("direct", "credentials", now);
      append(0);
      padTo(path, FILE_LIMIT);
      append(60_000);
      const records = readFileSync(path, "utf8").trim().split("\n").map((line) => JSON.parse(line));
      assert.deepEqual(records.map(({ type }) => type), [
        "audit.overflow", stream === "security" ? "file.read" : "pairing.exchange",
      ]);
      assert.deepEqual(records.map(({ seq }) => seq), [2, 3]);
      assert.equal(records[0].rotationVersion, 1);
      assert.equal(fs.statSync(`${path}.1`).size, FILE_LIMIT);
      assert.deepEqual(log.verifyChain(), { ok: true, count: 3 });
    });

    for (const fault of ["partial write", "post-rename"]) {
      test(`${stream} ${fault} poisons only its own stream`, () => {
        const path = join(tempDir, stream === "security" ? "audit.jsonl" : "audit-unauth.jsonl");
        const append = (now) => stream === "security"
          ? log.append({ type: "file.read" })
          : log.recordExchangeDenial("direct", "credentials", now);
        const other = () => stream === "security"
          ? log.recordExchangeDenial("serve", "key", 120_000)
          : log.append({ type: "file.read" });
        append(0);
        if (fault === "post-rename") padTo(path, FILE_LIMIT);
        const method = fault === "partial write" ? "appendFileSync" : "renameSync";
        const original = fs[method];
        const failure = new Error(`injected ${fault}`);
        fs[method] = (...args) => {
          if (fault === "partial write") original(args[0], args[1].slice(0, 10));
          else original(...args);
          throw failure;
        };
        syncBuiltinESMExports();
        try {
          assert.throws(() => append(60_000), (error) => error === failure);
        } finally {
          fs[method] = original;
          syncBuiltinESMExports();
        }
        const names = fs.readdirSync(tempDir).sort();
        const before = names.map((name) => [name, readFileSync(join(tempDir, name))]);
        assert.throws(() => append(120_000), (error) => error === failure);
        assert.deepEqual(fs.readdirSync(tempDir).sort().map((name) => [name, readFileSync(join(tempDir, name))]), before);
        assert.doesNotThrow(other);
      });
    }
  }
});
