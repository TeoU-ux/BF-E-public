import assert from "node:assert/strict";
import { afterEach, beforeEach, describe, test } from "node:test";
import {
  appendFileSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, truncateSync, writeFileSync,
} from "node:fs";
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { randomBytes } from "node:crypto";
import { AuditLog } from "../dist/audit-log.js";
import { ensurePrivateDirectory } from "../dist/windows-state-acl.js";

describe("read-only audit recovery preflight", () => {
  let scratch;
  let stateDir;
  let pepper;
  let log;
  const result = (status = "clear", code = "RECOVERY_CLEAR", counts = {}) => ({
    status, code, intents: 0, resolved: 0, dangling: 0, conflicts: 0, orphans: 0, ...counts,
  });
  const files = () => readdirSync(stateDir).sort().map((name) => {
    const path = join(stateDir, name);
    const stat = statSync(path);
    return [name, readFileSync(path), stat.mtimeMs, stat.ctimeMs];
  });
  const retained = (records) => {
    assert.equal(records.length, 5);
    records.forEach((record, index) => writeFileSync(`${log.path}.${5 - index}`, `${JSON.stringify(record)}\n`));
    writeFileSync(log.path, "");
  };

  beforeEach(() => {
    const parent = join(tmpdir(), "opencode");
    mkdirSync(parent, { recursive: true });
    scratch = mkdtempSync(join(parent, "bfe-preflight-"));
    stateDir = join(scratch, "state");
    ensurePrivateDirectory(stateDir);
    pepper = randomBytes(32);
    log = new AuditLog({ stateDir, pepper });
  });
  afterEach(() => rmSync(scratch, { recursive: true, force: true }));

  test("empty history is clear without creating files", () => {
    assert.deepEqual(log.inspectRecovery(), result());
    assert.deepEqual(files(), []);
  });

  test("pending intent remains ambiguous regardless of unrelated current state", () => {
    log.appendIntent("private-intent", { type: "pairing.approve", deviceId: "private-device" });
    writeFileSync(join(stateDir, "tokens.json"), JSON.stringify({ devices: [{ approved: true }] }));
    const expected = result("ambiguous", "RECOVERY_DANGLING", { intents: 1, dangling: 1 });
    const before = files();
    assert.deepEqual(log.inspectRecovery(), expected);
    assert.deepEqual(new AuditLog({ stateDir, pepper }).inspectRecovery(), expected);
    writeFileSync(join(stateDir, "tokens.json"), "{}");
    assert.deepEqual(log.inspectRecovery(), expected);
    assert.deepEqual(files().filter(([name]) => name !== "tokens.json"), before.filter(([name]) => name !== "tokens.json"));
    assert.doesNotMatch(JSON.stringify(expected), /private-intent|private-device|tokens|state/);
  });

  test("matching schema-minimal terminal outcomes resolve without requiring operation type", () => {
    log.appendIntent("one", { type: "device.revoke", deviceId: "device" });
    log.appendOutcome("one", "ok");
    log.appendOutcome("one", "ok");
    log.append({ type: "file.read", outcome: "ok" });
    log.recordExchangeDenial("direct", "credentials", 0);
    const before = files();
    for (let index = 0; index < 3; index++) {
      assert.deepEqual(log.inspectRecovery(), result("clear", "RECOVERY_CLEAR", { intents: 1, resolved: 1 }));
    }
    assert.deepEqual(files(), before);
    // Inspection on an unloaded instance must not cache an append tail.
    const fresh = new AuditLog({ stateDir, pepper });
    fresh.inspectRecovery();
    log.append({ type: "file.read" });
    fresh.append({ type: "file.read" });
    assert.equal(fresh.verifyChain().ok, true);
  });

  for (const duplicateType of ["pairing.approve", "device.revoke"]) {
    test(`duplicate intent IDs are invalid even for ${duplicateType}`, () => {
      log.appendIntent("duplicate", { type: "pairing.approve", deviceId: "device" });
      log.appendIntent("duplicate", { type: duplicateType, deviceId: "device" });
      log.appendOutcome("duplicate", "ok");
      assert.deepEqual(log.inspectRecovery(), result("invalid", "RECOVERY_CONFLICT", { intents: 2, conflicts: 1 }));
    });
  }

  for (const conflict of ["outcome", "device", "root", "before", "ready"]) {
    test(`rejects contradictory ${conflict} evidence`, () => {
      if (conflict === "before") log.appendOutcome("one", "ok");
      log.appendIntent("one", { type: "roots.register", deviceId: "device", rootId: "root" });
      log.append({ type: "roots.register.ready", intentId: "one", rootId: "root" });
      if (conflict === "ready") log.append({ type: "roots.register.ready", intentId: "one", rootId: "other" });
      log.append({
        type: "outcome", intentId: "one", outcome: "ok",
        deviceId: conflict === "device" ? "other" : "device",
        rootId: conflict === "root" ? "other" : "root",
      });
      if (conflict === "outcome") log.appendOutcome("one", "aborted");
      assert.deepEqual(log.inspectRecovery(), result("invalid", "RECOVERY_CONFLICT", { intents: 1, conflicts: 1 }));
    });
  }

  test("root-ready is binding evidence, not a terminal outcome", () => {
    log.appendIntent("one", { type: "roots.register" });
    log.append({ type: "roots.register.ready", intentId: "one", rootId: "root" });
    assert.deepEqual(log.inspectRecovery(), result("ambiguous", "RECOVERY_DANGLING", { intents: 1, dangling: 1 }));
    log.append({ type: "outcome", intentId: "one", rootId: "root", outcome: "ok" });
    assert.deepEqual(log.inspectRecovery(), result("clear", "RECOVERY_CLEAR", { intents: 1, resolved: 1 }));
  });

  test("prepared-root evidence before its retained intent is contradictory", () => {
    log.append({ type: "roots.register.ready", intentId: "one", rootId: "root" });
    log.appendIntent("one", { type: "roots.register" });
    log.appendOutcome("one", "ok");
    assert.deepEqual(log.inspectRecovery(), result("invalid", "RECOVERY_CONFLICT", {
      intents: 1, conflicts: 1,
    }));
  });

  test("outcome root must agree with the prepared root when the intent has no root yet", () => {
    log.appendIntent("one", { type: "roots.register" });
    log.append({ type: "roots.register.ready", intentId: "one", rootId: "prepared" });
    log.append({ type: "outcome", intentId: "one", rootId: "different", outcome: "ok" });
    assert.deepEqual(log.inspectRecovery(), result("invalid", "RECOVERY_CONFLICT", { intents: 1, conflicts: 1 }));
  });

  test("prepared-root evidence without an intent is not clear in unpruned history", () => {
    log.append({ type: "roots.register.ready", intentId: "one", rootId: "root" });
    assert.deepEqual(log.inspectRecovery(), result("invalid", "RECOVERY_CONFLICT", { conflicts: 1 }));
  });

  test("prepared-root evidence must belong to root registration", () => {
    log.appendIntent("one", { type: "pairing.approve" });
    log.append({ type: "roots.register.ready", intentId: "one", rootId: "root" });
    log.appendOutcome("one", "ok");
    assert.deepEqual(log.inspectRecovery(), result("invalid", "RECOVERY_CONFLICT", { intents: 1, conflicts: 1 }));
  });

  test("prepared-root evidence must specify its root", () => {
    log.appendIntent("one", { type: "roots.register" });
    log.append({ type: "roots.register.ready", intentId: "one" });
    log.appendOutcome("one", "ok");
    assert.deepEqual(log.inspectRecovery(), result("invalid", "RECOVERY_CONFLICT", { intents: 1, conflicts: 1 }));
  });

  test("nonterminal records cannot masquerade as matching outcomes", () => {
    log.appendIntent("one", { type: "pairing.approve" });
    log.append({ type: "pairing.approve", intentId: "one", outcome: "ok" });
    assert.deepEqual(log.inspectRecovery(), result("ambiguous", "RECOVERY_DANGLING", { intents: 1, dangling: 1 }));
  });

  test("orphan outcome without retained-prefix loss is invalid", () => {
    log.appendOutcome("missing", "ok");
    assert.deepEqual(log.inspectRecovery(), result("invalid", "RECOVERY_ORPHAN_OUTCOME", { orphans: 1 }));
  });

  test("legitimate retained-prefix orphan outcomes remain qualified as ambiguous", () => {
    log.appendIntent("pruned", { type: "device.revoke" });
    const records = [log.appendOutcome("pruned", "ok")];
    for (let index = 0; index < 4; index++) records.push(log.append({ type: "file.read" }));
    retained(records);
    assert.equal(log.verifyChain().ok, true);
    const before = files();
    assert.deepEqual(log.inspectRecovery(), result("ambiguous", "RECOVERY_RETAINED_PREFIX", { orphans: 1 }));
    assert.deepEqual(files(), before);
  });

  test("pruned history is not proof of globally clear recovery even without visible orphans", () => {
    log.appendIntent("pruned", { type: "pairing.approve" });
    retained(Array.from({ length: 5 }, () => log.append({ type: "file.read" })));
    assert.deepEqual(log.inspectRecovery(), result("ambiguous", "RECOVERY_RETAINED_PREFIX"));
  });

  test("a prepared root whose intent was pruned is ambiguous, not contradictory", () => {
    log.appendIntent("pruned", { type: "roots.register" });
    const records = [log.append({ type: "roots.register.ready", intentId: "pruned", rootId: "root" })];
    for (let index = 0; index < 4; index++) records.push(log.append({ type: "file.read" }));
    retained(records);
    assert.deepEqual(log.inspectRecovery(), result("ambiguous", "RECOVERY_RETAINED_PREFIX"));
  });

  test("a complete retained archive starting at genesis can still be clear", () => {
    retained(Array.from({ length: 5 }, () => log.append({ type: "file.read" })));
    assert.deepEqual(log.inspectRecovery(), result());
  });

  test("complete versioned pruning stays ambiguous and incomplete or changed evidence is invalid", () => {
    log.appendIntent("first", { type: "device.revoke" });
    const padding = Buffer.alloc(20_000_000, 0x20);
    padding[padding.length - 1] = 0x0a;
    for (let turn = 1; turn <= 5; turn++) {
      const originalSize = statSync(log.path).size;
      appendFileSync(log.path, padding.subarray(originalSize));
      log.append({ type: "file.read" });
      truncateSync(`${log.path}.1`, originalSize);
    }

    const reopened = new AuditLog({ stateDir, pepper });
    const before = files();
    assert.deepEqual(reopened.verifyChain(), { ok: true, count: 10 });
    assert.deepEqual(reopened.inspectRecovery(), result("ambiguous", "RECOVERY_RETAINED_PREFIX"));
    assert.deepEqual(files(), before);

    const active = readFileSync(log.path, "utf8");
    const [marker, event] = active.trimEnd().split("\n");
    const oldest = readFileSync(`${log.path}.4`);
    const next = readFileSync(`${log.path}.3`);
    const invalid = result("invalid", "RECOVERY_CHAIN_INVALID");
    const assertInvalid = () => {
      assert.equal(reopened.verifyChain().ok, false);
      assert.deepEqual(reopened.inspectRecovery(), invalid);
    };

    writeFileSync(log.path, `${marker}\n`);
    assertInvalid();
    writeFileSync(log.path, `${marker}\n${event}`);
    assertInvalid();
    writeFileSync(log.path, `${marker.replace('"rotationPruned":true', '"rotationPruned":false')}\n${event}\n`);
    assertInvalid();
    writeFileSync(log.path, active);
    appendFileSync(`${log.path}.4`, padding.subarray(oldest.length - 1));
    assertInvalid();
    writeFileSync(`${log.path}.4`, Buffer.concat([oldest, next]));
    rmSync(`${log.path}.3`);
    assertInvalid();
  });

  for (const stream of ["security", "flood"]) {
    test(`corrupt ${stream} chain refuses semantic trust and does not change files`, () => {
      log.appendIntent("one", { type: "device.revoke" });
      log.recordExchangeDenial("direct", "credentials", 0);
      const path = join(stateDir, stream === "security" ? "audit.jsonl" : "audit-unauth.jsonl");
      const record = JSON.parse(readFileSync(path, "utf8"));
      writeFileSync(path, `${JSON.stringify({ ...record, outcome: "changed" })}\n`);
      const before = files();
      assert.deepEqual(log.inspectRecovery(), result("invalid", "RECOVERY_CHAIN_INVALID"));
      assert.deepEqual(files(), before);
    });
  }

  test("malformed JSON and incomplete rotation return static failure codes", () => {
    writeFileSync(log.path, "{private-path-invalid-json\n");
    assert.deepEqual(log.inspectRecovery(), result("invalid", "RECOVERY_CHAIN_INVALID"));
    writeFileSync(log.path, "");
    writeFileSync(`${log.path}.2`, "");
    assert.deepEqual(log.inspectRecovery(), result("invalid", "RECOVERY_CHAIN_INVALID"));
  });

  test("inspection failure does not latch subsequent appends", () => {
    writeFileSync(log.path, "not-json");
    assert.deepEqual(log.inspectRecovery(), result("invalid", "RECOVERY_CHAIN_INVALID"));
    writeFileSync(log.path, "");
    log.append({ type: "file.read" });
    assert.equal(log.verifyChain().ok, true);
  });

  test("inspection does not clear an existing append-failure latch", () => {
    const original = fs.fsyncSync;
    const failure = new Error("synthetic flush failure");
    fs.fsyncSync = () => { throw failure; };
    syncBuiltinESMExports();
    try {
      assert.throws(() => log.appendIntent("one", { type: "device.revoke" }), (error) => error === failure);
    } finally {
      fs.fsyncSync = original;
      syncBuiltinESMExports();
    }
    const before = files();
    assert.deepEqual(log.inspectRecovery(), result("ambiguous", "RECOVERY_DANGLING", { intents: 1, dangling: 1 }));
    assert.throws(() => log.appendOutcome("one", "ok"), (error) => error === failure);
    assert.deepEqual(files(), before);
  });

  test("oversized retained input is refused before parsing and without semantic counts", () => {
    log.appendIntent("one", { type: "device.revoke" });
    truncateSync(log.path, 120 * 1024 * 1024 + 1);
    const before = statSync(log.path);
    const original = fs.readFileSync;
    let read = false;
    fs.readFileSync = (...args) => {
      if (args[0] === log.path) {
        read = true;
        throw new Error("over-budget audit should not be read");
      }
      return original(...args);
    };
    syncBuiltinESMExports();
    try {
      assert.deepEqual(log.inspectRecovery(), result("invalid", "RECOVERY_CHAIN_INVALID"));
      assert.equal(read, false);
    } finally {
      fs.readFileSync = original;
      syncBuiltinESMExports();
    }
    const after = statSync(log.path);
    assert.equal(after.size, before.size);
    assert.equal(after.mtimeMs, before.mtimeMs);
    assert.equal(after.ctimeMs, before.ctimeMs);
  });

  for (const event of [
    { type: "pairing.approve", intentId: "", outcome: "intent" },
    { type: "outcome", outcome: "ok" },
    { type: "outcome", intentId: "one", outcome: "" },
    { type: "outcome", intentId: "one", outcome: "intent" },
  ]) {
    test(`malformed recovery record is invalid: ${JSON.stringify(event)}`, () => {
      log.append(event);
      assert.deepEqual(log.inspectRecovery(), result("invalid", "RECOVERY_CONFLICT", { conflicts: 1 }));
    });
  }
});
