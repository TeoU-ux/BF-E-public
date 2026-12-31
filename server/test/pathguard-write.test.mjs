import assert from "node:assert/strict";
import { test, describe, beforeEach, afterEach } from "node:test";
import {
  mkdtempSync,
  mkdirSync,
  rmSync,
  existsSync,
  writeFileSync,
  linkSync,
  readFileSync,
} from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  PathGuard,
  PathGuardError,
} from "../dist/pathguard.js";

function hashOf(bytes) {
  return createHash("sha256").update(bytes).digest("hex");
}

describe("PathGuard writeVerified", () => {
  let base;
  let rootDir;
  let outsideDir;
  let guard;
  let root;

  beforeEach(() => {
    base = mkdtempSync(join(tmpdir(), "bfe-guard-write-"));
    rootDir = join(base, "root");
    outsideDir = join(base, "outside");
    mkdirSync(join(rootDir, "real"), { recursive: true });
    mkdirSync(join(rootDir, ".git"), { recursive: true });
    mkdirSync(outsideDir, { recursive: true });
    writeFileSync(join(rootDir, "real", "hello.txt"), "hello");
    writeFileSync(join(rootDir, ".git", "secret.txt"), "secret");
    writeFileSync(join(outsideDir, "outside.txt"), "outside");
    writeFileSync(join(rootDir, ".env"), "TOKEN=1");
    execFileSync("cmd.exe", ["/c", "mklink", "/J", join(rootDir, "linkdir"), join(rootDir, ".git")]);
    execFileSync("cmd.exe", ["/c", "mklink", "/J", join(rootDir, "escapedir"), outsideDir]);

    guard = new PathGuard();
    root = guard.registerRoot({ path: rootDir, label: "test-root", writable: true });
  });

  afterEach(() => {
    if (base && existsSync(base)) rmSync(base, { recursive: true, force: true });
  });

  test("writes a new file in-root and returns hash/size/modifiedAt", () => {
    const content = Buffer.from("new file content\n");
    const result = guard.writeVerified(root, "real/newfile.txt", content);
    assert.equal(result.hash, hashOf(content));
    assert.equal(result.size, content.length);
    assert.ok(result.modifiedAt instanceof Date);
    assert.equal(readFileSync(join(rootDir, "real", "newfile.txt")).toString("utf8"), "new file content\n");
  });

  test("write to new file with expectedHash set is refused (STALE)", () => {
    assert.throws(
      () => guard.writeVerified(root, "real/also-new.txt", Buffer.from("x"), { expectedHash: "deadbeef" }),
      PathGuardError,
    );
    assert.equal(existsSync(join(rootDir, "real", "also-new.txt")), false);
  });

  test("overwrites existing file when expectedHash matches", () => {
    const current = readFileSync(join(rootDir, "real", "hello.txt"));
    const result = guard.writeVerified(
      root,
      "real/hello.txt",
      Buffer.from("overwritten\n"),
      { expectedHash: hashOf(current) },
    );
    assert.equal(result.hash, hashOf(Buffer.from("overwritten\n")));
    assert.equal(result.size, Buffer.byteLength("overwritten\n"));
    assert.equal(readFileSync(join(rootDir, "real", "hello.txt")).toString("utf8"), "overwritten\n");
  });

  test("refuses wrong expectedHash and leaves content unchanged", () => {
    const before = readFileSync(join(rootDir, "real", "hello.txt"));
    assert.throws(
      () => guard.writeVerified(root, "real/hello.txt", Buffer.from("tampered"), { expectedHash: "0000" }),
      PathGuardError,
    );
    assert.equal(readFileSync(join(rootDir, "real", "hello.txt")).toString("utf8"), before.toString("utf8"));
  });

  test("refuses write to denied .env segment", () => {
    assert.throws(
      () => guard.writeVerified(root, ".env", Buffer.from("TOKEN=2")),
      PathGuardError,
    );
    assert.equal(readFileSync(join(rootDir, ".env")).toString("utf8"), "TOKEN=1");
  });

  test("refuses write escaping the root via junction", () => {
    assert.throws(
      () => guard.writeVerified(root, "escapedir/outside.txt", Buffer.from("escaped")),
      PathGuardError,
    );
    assert.equal(readFileSync(join(outsideDir, "outside.txt")).toString("utf8"), "outside");
  });

  test("refuses write to hardlink target (nlink > 1)", () => {
    linkSync(join(outsideDir, "outside.txt"), join(rootDir, "hard.txt"));
    assert.throws(
      () => guard.writeVerified(root, "hard.txt", Buffer.from("hardlink-write")),
      PathGuardError,
    );
    assert.equal(readFileSync(join(rootDir, "hard.txt")).toString("utf8"), "outside");
  });

  test("refuses write to denied nested segment (.git/hooks)", () => {
    assert.throws(
      () => guard.writeVerified(root, ".git/hooks/pre-commit", Buffer.from("x")),
      PathGuardError,
    );
  });

  test("shrinking an existing file truncates via SetEndOfFile", () => {
    const current = readFileSync(join(rootDir, "real", "hello.txt"));
    const result = guard.writeVerified(
      root,
      "real/hello.txt",
      Buffer.from("hi"),
      { expectedHash: hashOf(current) },
    );
    assert.equal(result.size, 2);
    assert.equal(readFileSync(join(rootDir, "real", "hello.txt")).toString("utf8"), "hi");
  });
});
