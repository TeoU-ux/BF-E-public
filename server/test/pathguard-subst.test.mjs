import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import koffi from "koffi";
import { PathGuard, PathGuardError } from "../dist/pathguard.js";
import { ensurePrivateDirectory } from "../dist/windows-state-acl.js";

test("live SUBST root registration refuses an actual fixture mapping", {
  skip: process.env.BFE_TEST_SUBST !== "1"
    ? "explicit opt-in required: BFE_TEST_SUBST=1 changes one unused drive mapping"
    : process.platform !== "win32" ? "live SUBST proof requires Windows" : false,
}, (t) => {
  const kernel = koffi.load("kernel32.dll");
  const queryDosDevice = kernel.func(
    "uint32_t QueryDosDeviceW(uint16_t *name, uint16_t *target, uint32_t capacity)",
  );
  const getLastError = kernel.func("uint32_t GetLastError()");
  const getLogicalDrives = kernel.func("uint32_t GetLogicalDrives()");
  const getSystemDirectory = kernel.func(
    "uint32_t GetSystemDirectoryW(uint16_t *path, uint32_t capacity)",
  );
  function mapping(letter) {
    const output = Buffer.alloc(32_768 * 2);
    const written = queryDosDevice(Buffer.from(`${letter}\0`, "utf16le"), output, output.length / 2);
    if (written === 0) {
      assert.equal(getLastError(), 2, "drive inventory failed; no mapping change permitted");
      return null;
    }
    assert.ok(written < output.length / 2, "drive inventory exceeded fixed capacity");
    const value = output.toString("utf16le", 0, written * 2);
    assert.ok(value.endsWith("\0\0"), "drive inventory must contain a complete MULTI_SZ");
    return value;
  }
  const letters = Array.from({ length: 26 }, (_, index) => `${String.fromCharCode(65 + index)}:`);
  function inventory() {
    return letters.map((letter) => mapping(letter));
  }
  function unchanged(left, right) {
    return left.every((value, index) => value === right[index]);
  }
  const before = inventory();
  const logicalBefore = getLogicalDrives();
  assert.notEqual(logicalBefore, 0, "logical drive inventory failed; no mapping change permitted");
  const letter = letters.toReversed().find((candidate) => {
    const index = letters.indexOf(candidate);
    return index >= 3 && before[index] === null && !(logicalBefore & (1 << index));
  });
  if (!letter) {
    t.skip("live SUBST capability unavailable: no unused D–Z drive letter; no mappings changed");
    return;
  }
  const systemDirectory = Buffer.alloc(32_768 * 2);
  const systemLength = getSystemDirectory(systemDirectory, systemDirectory.length / 2);
  assert.ok(systemLength > 0 && systemLength < systemDirectory.length / 2,
    "trusted Windows system directory unavailable");
  const subst = join(systemDirectory.toString("utf16le", 0, systemLength * 2), "subst.exe");
  function runSubst(args) {
    try {
      execFileSync(subst, args, { stdio: "ignore", windowsHide: true, timeout: 5_000 });
    } catch {
      throw new Error("SUBST command failed; capability not proven (see cleanup diagnostics)");
    }
  }
  const temp = join(tmpdir(), "opencode");
  mkdirSync(temp, { recursive: true });
  const base = mkdtempSync(join(temp, "bfe-live-subst-"));
  const fixture = join(base, "fixture");
  const expected = `\\??\\${fixture}\0\0`;
  let attempted = false;
  let mappingRemoved = false;
  try {
    ensurePrivateDirectory(fixture);
    const name = "ordinary.txt";
    const content = "synthetic SUBST fixture";
    writeFileSync(join(fixture, name), content);
    const guard = new PathGuard();
    const ordinary = guard.registerRoot({ path: fixture, label: "ordinary", writable: false });
    assert.equal(guard.openVerifiedRead(ordinary, name).content.toString(), content);

    assert.ok(unchanged(before, inventory()), "drive inventory changed before creation; stop");
    assert.equal(getLogicalDrives(), logicalBefore, "logical drive inventory changed before creation; stop");
    // SUBST itself refuses a newly occupied letter; never delete to make room.
    attempted = true;
    runSubst([letter, fixture]);
    assert.ok(mapping(letter) === expected, "created mapping does not exactly identify the owned fixture");
    assert.equal(readFileSync(`${letter}\\${name}`, "utf8"), content);
    assert.throws(() => guard.registerRoot({ path: `${letter}\\`, label: "subst", writable: false }),
      (error) => error instanceof PathGuardError && error.code === "FORBIDDEN" && error.statusCode === 403);
  } finally {
    try {
      if (attempted) {
        const current = mapping(letter);
        if (current === expected) {
          // shortcut: external remapping can race this check; run only with explicit opt-in, not concurrently.
          runSubst([letter, "/D"]);
          mappingRemoved = mapping(letter) === null;
          assert.ok(mappingRemoved, "owned mapping removal not verified; manual cleanup required");
        } else if (current === null) {
          mappingRemoved = true;
        } else {
          throw new Error("mapping changed externally; foreign mapping untouched; fixture retained for manual cleanup");
        }
      } else {
        mappingRemoved = true;
      }
      const after = inventory();
      assert.ok(unchanged(before, after), "before/after drive mappings differ; manual review required");
      assert.equal(getLogicalDrives(), logicalBefore, "before/after logical drive inventory differs");
      t.diagnostic(`SUBST letter=${letter}; mappings before=${before.filter(Boolean).length}; after=${after.filter(Boolean).length}; all mappings preserved=true; owned mapping absent=${mappingRemoved}`);
    } finally {
      if (mappingRemoved) {
        rmSync(base, { recursive: true, force: true });
      } else {
        t.diagnostic(`manual cleanup required; retained owned fixture=${fixture}; mapping not deleted without exact ownership`);
      }
    }
  }
});
