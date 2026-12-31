import assert from "node:assert/strict";
import { test, describe, beforeEach, afterEach } from "node:test";
import {
  mkdtempSync,
  mkdirSync,
  rmSync,
  existsSync,
  readFileSync,
  renameSync,
  writeFileSync,
  linkSync,
  symlinkSync,
} from "node:fs";
import { join } from "node:path";
import { homedir, tmpdir } from "node:os";
import { execFileSync } from "node:child_process";
import {
  PathGuard,
  PathGuardError,
  splitRequestedPath,
} from "../dist/pathguard.js";

test("lexical denial rejects Windows namespaces, control characters and reserved variants before filesystem access", () => {
  for (const bad of [
    "\\\\?\\C:\\Windows\\win.ini",
    "\\\\?\\UNC\\server\\share\\file.txt",
    "\\\\.\\C:\\Windows\\win.ini",
    "\\\\.\\pipe\\bfe-corpus",
    "\\??\\C:\\Windows\\win.ini",
    "\\\\server\\share\\file.txt",
    "//server/share/file.txt",
    "C:relative.txt",
    "c:real/hello.txt",
    "real/nu\0l.txt",
    "real/tab\t.txt",
    "real/line\n.txt",
    "real/return\r.txt",
    "real/control\u001f.txt",
    "real/delete\u007f.txt",
    "con",
    "cOn.TxT",
    "real/PRN.log",
    "real/aux.tar.gz",
    "NUL",
    "COM1.txt",
    "com9.log",
    "LPT1",
    "lpt9.txt",
    "real/NUL.txt.",
    "real/AUX.txt ",
  ]) {
    // The parser alone must refuse these; never send a namespace path to a native open.
    assert.throws(() => splitRequestedPath(bad), {
      name: "PathGuardError", code: "FORBIDDEN", statusCode: 403,
    }, JSON.stringify(bad));
  }
});

describe("PathGuard", () => {
  let base;
  let rootDir;
  let outsideDir;
  let guard;
  let root;

  beforeEach(() => {
    base = mkdtempSync(join(tmpdir(), "bfe-guard-"));
    rootDir = join(base, "root");
    outsideDir = join(base, "outside");
    mkdirSync(join(rootDir, "real"), { recursive: true });
    mkdirSync(join(rootDir, ".git"), { recursive: true });
    mkdirSync(outsideDir, { recursive: true });
    writeFileSync(join(rootDir, "real", "hello.txt"), "hello");
    writeFileSync(join(rootDir, ".git", "secret.txt"), "secret");
    writeFileSync(join(outsideDir, "outside.txt"), "outside");
    writeFileSync(join(rootDir, ".env"), "TOKEN=1");
    // Junctions: linkdir -> inside-root .git ; escapedir -> outside root
    execFileSync("cmd.exe", ["/c", "mklink", "/J", join(rootDir, "linkdir"), join(rootDir, ".git")]);
    execFileSync("cmd.exe", ["/c", "mklink", "/J", join(rootDir, "escapedir"), outsideDir]);

    guard = new PathGuard();
    root = guard.registerRoot({ path: rootDir, label: "test-root", writable: true });
  });

  afterEach(() => {
    if (base && existsSync(base)) rmSync(base, { recursive: true, force: true });
  });

  test("splitRequestedPath rejects traversal and Windows tricks", () => {
    for (const bad of [
      "../outside.txt",
      "real/../../outside.txt",
      "real\\hello.txt",
      "C:\\Windows\\win.ini",
      "//server/share/file",
      "real/hello.txt.",
      "real/hello.txt ",
      "CON.txt",
      "notes.txt:hidden",
      "file~1.txt",
      "real//hello.txt",
    ]) {
      assert.throws(() => splitRequestedPath(bad), PathGuardError, bad);
    }
    assert.deepEqual(splitRequestedPath("real/hello.txt"), ["real", "hello.txt"]);
    assert.deepEqual(splitRequestedPath(""), []);
  });

  test("denylist blocks secret segments at any depth", () => {
    for (const bad of [".env", "real/.env", ".git/secret.txt", "real/id_ed25519", "x.credentials"]) {
      assert.throws(() => guard.resolveWithinRoot(root, bad), PathGuardError, bad);
    }
  });

  test("read-only roots deny .git/hooks and uppercase .ENV and withhold junction names and metadata", () => {
    mkdirSync(join(rootDir, ".git", "hooks"));
    writeFileSync(join(rootDir, ".git", "hooks", "corpus-hidden-hook.txt"), "synthetic hook");
    renameSync(join(rootDir, ".env"), join(rootDir, ".ENV"));
    writeFileSync(join(rootDir, "real", ".ENV"), "SYNTHETIC=1");
    writeFileSync(join(rootDir, "real", "corpus-visible.txt"), "visible");
    symlinkSync(join(rootDir, ".git", "hooks"), join(rootDir, "hooks-alias"), "junction");

    const readOnlyGuard = new PathGuard();
    const readOnlyRoot = readOnlyGuard.registerRoot({ path: rootDir, label: "read-only", writable: false });
    assert.equal(readOnlyRoot.writable, false);
    for (const path of [".ENV", "real/.ENV", ".git/hooks/corpus-hidden-hook.txt", "hooks-alias/corpus-hidden-hook.txt"]) {
      assert.throws(() => readOnlyGuard.openVerifiedRead(readOnlyRoot, path), {
        code: "FORBIDDEN", statusCode: 403,
      }, path);
    }
    // The alias is refused as a reparse point; this does not isolate final-path denylist enforcement.
    for (const path of [".git", ".git/hooks", "hooks-alias"]) {
      assert.throws(() => readOnlyGuard.listVerified(readOnlyRoot, path), {
        code: "FORBIDDEN", statusCode: 403,
      }, path);
    }
    assert.deepEqual(readOnlyGuard.listVerified(readOnlyRoot, "").map(e => e.name), ["real"]);
    assert.deepEqual(readOnlyGuard.listVerified(readOnlyRoot, "real"), ["corpus-visible.txt", "hello.txt"].map(name => {
      const { size, modifiedAt } = readOnlyGuard.openVerifiedRead(readOnlyRoot, `real/${name}`);
      return { name, type: "file", size, modifiedAt };
    }));
    const { size, modifiedAt } = readOnlyGuard.openVerifiedRead(readOnlyRoot, "real/corpus-visible.txt");
    const found = readOnlyGuard.searchVerified(readOnlyRoot, "corpus");
    assert.equal(found.partial, false);
    assert.deepEqual(found.results, [{ path: "real/corpus-visible.txt", size, modifiedAt }]);
    for (const query of [".ENV", "hidden-hook", "hooks-alias"]) {
      const hidden = readOnlyGuard.searchVerified(readOnlyRoot, query);
      assert.equal(hidden.partial, false);
      assert.deepEqual(hidden.results, [], query);
    }
  });

  test("read, list and search refuse an ordinary directory replacing the approved root", () => {
    assert.equal(guard.openVerifiedRead(root, "real/hello.txt").content.toString("utf8"), "hello");
    assert.deepEqual(guard.listVerified(root, "real").map(e => e.name), ["hello.txt"]);
    assert.deepEqual(guard.searchVerified(root, "hello").results.map(r => r.path), ["real/hello.txt"]);

    const originalDir = join(base, "original-root");
    renameSync(rootDir, originalDir);
    mkdirSync(join(rootDir, "real"), { recursive: true });
    writeFileSync(join(rootDir, "real", "hello.txt"), "replacement");
    writeFileSync(join(rootDir, "replacement-only.txt"), "replacement only");
    assert.equal(guard.previewRoot({ path: originalDir, label: "original" }).identity, root.identity);
    const replacement = new PathGuard().previewRoot({ path: rootDir, label: "replacement" });
    assert.equal(replacement.canonicalPath, root.canonicalPath);
    assert.notEqual(replacement.identity, root.identity);

    for (const operation of [
      () => guard.openVerifiedRead(root, "real/hello.txt"),
      () => guard.openVerifiedRead(root, "replacement-only.txt"),
      () => guard.listVerified(root, ""),
      () => guard.listVerified(root, "real"),
      () => guard.searchVerified(root, "hello"),
      () => guard.searchVerified(root, "replacement"),
    ]) {
      assert.throws(operation, { code: "FORBIDDEN", statusCode: 403 });
    }
    for (const [path, content] of [
      ["real/hello.txt", "hello"], [".git/secret.txt", "secret"], [".env", "TOKEN=1"],
    ]) {
      assert.equal(readFileSync(join(originalDir, path), "utf8"), content);
    }
    assert.equal(readFileSync(join(rootDir, "real", "hello.txt"), "utf8"), "replacement");
    assert.equal(readFileSync(join(rootDir, "replacement-only.txt"), "utf8"), "replacement only");
  });

  test("junction into an in-root denied dir is caught by final-path recheck", () => {
    assert.throws(() => guard.resolveWithinRoot(root, "linkdir/secret.txt"), PathGuardError);
  });

  test("junction escaping the root is refused", () => {
    assert.throws(() => guard.resolveWithinRoot(root, "escapedir/outside.txt"), PathGuardError);
  });

  test("openVerifiedRead reads a normal file and refuses hardlinks to outside secrets", () => {
    const read = guard.openVerifiedRead(root, "real/hello.txt");
    assert.equal(read.content.toString("utf8"), "hello");
    assert.equal(read.size, 5);

    linkSync(join(outsideDir, "outside.txt"), join(rootDir, "hard.txt"));
    assert.throws(() => guard.openVerifiedRead(root, "hard.txt"), { code: "LINK_DENIED" });
    assert.throws(() => guard.openVerifiedRead(root, "missing.txt"), { code: "NOT_FOUND" });
  });

  test("reads enforce lower-only byte caps including the exact 5 MiB boundary", () => {
    const cap = 5 * 1024 * 1024;
    const tooLarge = { code: "TOO_LARGE", statusCode: 413 };
    assert.throws(() => guard.openVerifiedRead(root, "real/hello.txt", 4), tooLarge);
    assert.equal(guard.openVerifiedRead(root, "real/hello.txt", 5).content.length, 5);
    writeFileSync(join(rootDir, "empty"), "");
    assert.equal(guard.openVerifiedRead(root, "empty", 0).size, 0);
    writeFileSync(join(rootDir, "large"), Buffer.alloc(cap, 65));
    assert.equal(guard.openVerifiedRead(root, "large").content.length, cap);
    writeFileSync(join(rootDir, "large"), Buffer.alloc(cap + 1));
    assert.throws(() => guard.openVerifiedRead(root, "large"), tooLarge);
    assert.throws(() => guard.openVerifiedRead(root, "large", cap + 1), tooLarge);
  });

  test("an in-root junction to an allowed directory is still refused", () => {
    symlinkSync(join(rootDir, "real"), join(rootDir, "alias"), "junction");
    assert.throws(() => guard.resolveWithinRoot(root, "alias/hello.txt"), { code: "FORBIDDEN" });
    assert.throws(() => guard.openVerifiedRead(root, "alias/hello.txt"), { code: "FORBIDDEN" });
    assert.throws(() => guard.listVerified(root, "alias"), { code: "FORBIDDEN" });
    assert.deepEqual(guard.searchVerified(root, "hello").results.map(r => r.path), ["real/hello.txt"]);
  });

  test("list and search filter full sequences, hardlinks, invalid names and node_modules", () => {
    mkdirSync(join(rootDir, "real", ".Config", "GH"), { recursive: true });
    mkdirSync(join(rootDir, "real", ".Docker"));
    mkdirSync(join(rootDir, "real", "NODE_MODULES"));
    for (const file of [".Config/GH/hidden.json", ".Docker/CONFIG.json", "NODE_MODULES/pkg.json", "bad~1.json"]) {
      writeFileSync(join(rootDir, "real", file), "x");
    }
    linkSync(join(outsideDir, "outside.txt"), join(rootDir, "real", "linked.json"));
    assert.deepEqual(guard.listVerified(root, "real/.Config"), []);
    assert.deepEqual(guard.listVerified(root, "real/.Docker"), []);
    assert.deepEqual(guard.listVerified(root, "real").map(e => e.name), [".Config", ".Docker", "hello.txt"]);
    assert.deepEqual(guard.searchVerified(root, "json").results, []);
    assert.throws(() => guard.listVerified(root, "real/NODE_MODULES"), { code: "FORBIDDEN" });
  });

  test("search budgets count skipped entries and cannot exceed the server ceiling", () => {
    for (let i = 0; i < 105; i++) writeFileSync(join(rootDir, `match-${i}.txt`), "x");
    const limited = guard.searchVerified(root, "match", { maxResults: 200 });
    assert.equal(limited.results.length, 100);
    assert.equal(limited.partial, true);
    const small = guard.searchVerified(root, "match", { maxVisited: 2 });
    assert.equal(small.visited, 2);
    assert.equal(small.partial, true);
    assert.deepEqual(guard.searchVerified(root, "match", { timeoutMs: 0 }), {
      results: [], partial: true, visited: 0,
    });
  });

  test("custom protected paths are canonicalized and extend the built-in exclusions", () => {
    const alias = join(base, "private");
    symlinkSync(join(rootDir, "real"), alias, "junction");
    const custom = new PathGuard({ protectedDirs: [alias] });
    for (const path of [rootDir, join(rootDir, "real"), import.meta.dirname, homedir()]) {
      assert.throws(() => custom.previewRoot({ path, label: "protected" }), { code: "FORBIDDEN" });
    }
    assert.equal(custom.previewRoot({ path: outsideDir, label: "ok" }).label, "ok");
  });

  test("listVerified skips junctions, symlinks and denied names entirely", () => {
    const entries = guard.listVerified(root, "");
    const names = entries.map((e) => e.name);
    assert.ok(names.includes("real"));
    assert.ok(!names.includes(".git"));
    assert.ok(!names.includes(".env"));
    assert.ok(!names.includes("linkdir"));
    assert.ok(!names.includes("escapedir"));
  });

  test("list budgets count filtered entries and never return an incomplete sorted list", () => {
    const budgetExceeded = { code: "TOO_LARGE", statusCode: 413 };
    const dir = join(rootDir, "real");
    writeFileSync(join(dir, ".env.notes"), "");
    writeFileSync(join(dir, "notes.txt"), "hello");
    assert.throws(() => guard.listVerified(root, "real", { maxVisited: 2 }), budgetExceeded);
    assert.throws(() => guard.listVerified(root, "real", { timeoutMs: 0 }), budgetExceeded);
    assert.deepEqual(guard.listVerified(root, "real").map(({ name }) => name), ["hello.txt", "notes.txt"]);
  });

  test("handle enumeration preserves metadata and ordering across native batches", () => {
    const dir = join(rootDir, "real");
    const names = Array.from({ length: 64 }, (_, i) =>
      `notes-${String(i).padStart(2, "0")}-${"é".repeat(135)}.txt`,
    );
    for (const name of names.toReversed()) writeFileSync(join(dir, name), "notes");
    mkdirSync(join(dir, "empty"));
    writeFileSync(join(dir, ".env.notes"), "hidden");

    const listed = guard.listVerified(root, "real");
    assert.deepEqual(listed.map(e => e.name), ["empty", "hello.txt", ...names]);
    assert.equal(listed[0].type, "dir");
    assert.deepEqual(guard.listVerified(root, "real/empty"), []);

    const found = guard.searchVerified(root, "NOTES");
    assert.equal(found.partial, false);
    assert.deepEqual(found.results.map(r => r.path), names.map(name => `real/${name}`));
    const { size, modifiedAt } = guard.openVerifiedRead(root, `real/${names.at(-1)}`);
    assert.deepEqual(listed.at(-1), { name: names.at(-1), type: "file", size, modifiedAt });
    assert.deepEqual(found.results.at(-1), { path: `real/${names.at(-1)}`, size, modifiedAt });
  });

  test("searchVerified does not descend junctions and finds in-root matches", () => {
    const found = guard.searchVerified(root, "hello");
    assert.deepEqual(found.results.map((r) => r.path), ["real/hello.txt"]);

    const escaped = guard.searchVerified(root, "outside");
    assert.equal(escaped.results.length, 0);
    const secret = guard.searchVerified(root, "secret");
    assert.equal(secret.results.length, 0);
  });

  test("registerRoot refuses overlapping and UNC roots", () => {
    assert.throws(
      () => guard.registerRoot({ path: join(rootDir, "real"), label: "nested", writable: false }),
      PathGuardError,
    );
    assert.throws(
      () => guard.registerRoot({ path: base, label: "parent", writable: false }),
      PathGuardError,
    );
    assert.throws(
      () => guard.registerRoot({ path: "\\\\server\\share\\dir", label: "unc", writable: false }),
      PathGuardError,
    );
  });
});
