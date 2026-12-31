import assert from "node:assert/strict";
import { test, describe, beforeEach, afterEach } from "node:test";
import { mkdtempSync, rmSync, existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { AdminAuth } from "../dist/admin-auth.js";

describe("AdminAuth (Argon2id)", () => {
  let tempDir;
  let now;

  beforeEach(() => {
    tempDir = mkdtempSync(join(tmpdir(), "bfe-admin-"));
    now = Date.parse("2026-12-18T12:00:00Z");
  });

  afterEach(() => {
    if (tempDir && existsSync(tempDir)) rmSync(tempDir, { recursive: true, force: true });
  });

  const make = () => new AdminAuth({ stateDir: tempDir, now: () => now });

  test("enroll stores a real Argon2id hash and verify succeeds", async () => {
    const auth = make();
    await auth.enroll("correct horse battery staple");
    const record = JSON.parse(readFileSync(join(tempDir, "admin.json"), "utf8"));
    assert.ok(record.hash.startsWith("$argon2id$"));
    assert.ok(!record.hash.includes("correct"));
    assert.equal((await auth.verifyPassword("correct horse battery staple")).ok, true);
    assert.equal((await auth.verifyPassword("wrong password value")).ok, false);
  });

  test("enroll rejects a second enrollment and short passwords", async () => {
    const auth = make();
    await assert.rejects(() => auth.enroll("short"), /at least 12/);
    await auth.enroll("correct horse battery staple");
    await assert.rejects(() => auth.enroll("another long password"), /already enrolled/);
  });

  test("verify with no enrollment fails closed (placeholder hash is not valid)", async () => {
    const auth = make();
    // Simulate the Phase 0 placeholder record from StateInventory.
    writeFileSync(join(tempDir, "admin.json"), JSON.stringify({ hash: "$argon2id$v=19$m=65536,t=3,p=4$AAAA$BBBB", createdAt: new Date().toISOString() }));
    const result = await auth.verifyPassword("correct horse battery staple");
    assert.equal(result.ok, false);
  });

  test("5 failures lock out for 15 minutes; advancing the clock unlocks", async () => {
    const auth = make();
    await auth.enroll("correct horse battery staple");

    for (let i = 0; i < 5; i++) {
      const r = await auth.verifyPassword("wrong password value");
      assert.equal(r.ok, false);
    }
    const locked = await auth.verifyPassword("correct horse battery staple");
    assert.equal(locked.ok, false);
    assert.equal(locked.locked, true);

    now += 15 * 60 * 1000 + 1000;
    assert.equal((await auth.verifyPassword("correct horse battery staple")).ok, true);
  });

  test("a successful verify resets the failure counter", async () => {
    const auth = make();
    await auth.enroll("correct horse battery staple");
    for (let i = 0; i < 4; i++) await auth.verifyPassword("wrong password value");
    assert.equal((await auth.verifyPassword("correct horse battery staple")).ok, true);
    for (let i = 0; i < 4; i++) await auth.verifyPassword("wrong password value");
    // Counter was reset by success, so 4 more failures must not lock yet.
    assert.equal((await auth.verifyPassword("correct horse battery staple")).ok, true);
  });
});
