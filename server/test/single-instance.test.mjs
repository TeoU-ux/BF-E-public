import assert from "node:assert/strict";
import { test, describe, beforeEach, afterEach } from "node:test";
import { mkdtempSync, rmSync, existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { SingleInstanceLock } from "../dist/single-instance.js";

describe("SingleInstanceLock", () => {
  let tempDir;
  let lock;

  beforeEach(() => {
    tempDir = mkdtempSync(join(tmpdir(), "bfe-lock-"));
    lock = new SingleInstanceLock({ stateDir: tempDir });
  });

  afterEach(() => {
    try { lock.release(); } catch { /* already released */ }
    if (tempDir && existsSync(tempDir)) rmSync(tempDir, { recursive: true, force: true });
  });

  test("acquire creates the lock and release removes it", () => {
    lock.acquire();
    assert.ok(existsSync(join(tempDir, "server.lock")));
    lock.release();
    assert.equal(existsSync(join(tempDir, "server.lock")), false);
  });

  test("a second live instance is refused", () => {
    lock.acquire();
    const rival = new SingleInstanceLock({ stateDir: tempDir });
    assert.throws(() => rival.acquire(), /already running/);
  });

  test("a stale lock from a dead pid is taken over", () => {
    writeFileSync(
      join(tempDir, "server.lock"),
      JSON.stringify({ pid: 2147483647, bootId: "stale-boot", startedAt: new Date(0).toISOString() }),
    );
    lock.acquire();
    lock.release();
  });

  test("a competing recovery does not remove a stale lock owned by the active recovery", () => {
    const stale = JSON.stringify({ pid: 2147483647, bootId: "stale-boot" });
    writeFileSync(lock.path, stale);
    writeFileSync(`${lock.path}.recovery`, "");
    assert.throws(() => lock.acquire(), /recovery already/);
    assert.equal(readFileSync(lock.path, "utf8"), stale);
  });
});
