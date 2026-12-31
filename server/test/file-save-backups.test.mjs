import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, mock, test } from "node:test";
import { FileSaveBackups, BackupError } from "../dist/file-save-backups.js";
import { ensurePrivateDirectory } from "../dist/windows-state-acl.js";

const hash = (value) => createHash("sha256").update(value).digest("hex");
const TARGET = "C:\\verified\\file.txt";
const KEY = hash(TARGET);
const PRUNE_HEADROOM = 1024;
let fixture;
let stateDir;
let directory;
const store = (maxBytes) => new FileSaveBackups({ stateDir, ...(maxBytes === undefined ? {} : { maxBytes }) });
const save = (value, path = TARGET, instance = store()) => instance.save(path, Buffer.from(value));
const file = (suffix = ".bak", key = KEY) => join(directory, key + suffix);
const failure = (code) => (error) => {
  assert.ok(error instanceof BackupError);
  assert.equal(error.code, code);
  assert.equal(error.message, `File-save backup refused: ${code}.`);
  assert.equal(error.cause, undefined);
  return true;
};
function valid(value, path = TARGET) {
  const key = hash(path);
  assert.deepEqual(fs.readFileSync(file(".bak", key)), Buffer.from(value));
  const metadata = JSON.parse(fs.readFileSync(file(".meta.json", key), "utf8"));
  assert.deepEqual(Object.keys(metadata).sort(), ["bytes", "contentHash", "key", "timestamp", "version"]);
  assert.equal(metadata.version, 1);
  assert.equal(metadata.key, key);
  assert.equal(metadata.contentHash, hash(Buffer.from(value)));
  assert.equal(metadata.bytes, Buffer.byteLength(value));
  assert.ok(Number.isSafeInteger(metadata.timestamp));
}
function intercept(name, callback) {
  const original = fs[name];
  mock.method(fs, name, (...args) => callback(original, ...args));
  syncBuiltinESMExports();
}
function restoreMocks() {
  mock.restoreAll();
  syncBuiltinESMExports();
}
beforeEach(() => {
  const base = join(tmpdir(), "opencode");
  fs.mkdirSync(base, { recursive: true });
  fixture = fs.mkdtempSync(join(base, "bfe-file-save-backups-"));
  stateDir = join(fixture, "private");
  directory = join(stateDir, "backups");
});
afterEach(() => {
  restoreMocks();
  fs.rmSync(fixture, { recursive: true, force: true });
});

test("rolls verified buffers, including shrinking and empty bytes, without reading the target", () => {
  intercept("openSync", (open, path, ...args) => {
    assert.notEqual(path, TARGET);
    return open(path, ...args);
  });
  for (const value of ["long original contents", "x", ""]) {
    save(value);
    valid(value);
    assert.equal(fs.readdirSync(directory).length, 2);
  }
});

test("accepts exactly 1 MiB; input remains unchanged and is snapshotted before filesystem work", () => {
  const source = Buffer.alloc(1024 * 1024, 97);
  const original = Buffer.from(source);
  store().save(TARGET, source);
  assert.deepEqual(source, original);
  assert.equal(fs.statSync(file()).size, source.length);
  let mutated = false;
  intercept("opendirSync", (open, ...args) => {
    if (!mutated) { source.fill(98); mutated = true; }
    return open(...args);
  });
  store().save(TARGET, source);
  assert.deepEqual(fs.readFileSync(file()), original);
});

for (const path of ["relative.txt", "C:file.txt", "\\\\host\\share\\x", "\\\\?\\C:\\x",
  "c:\\verified\\..\\x", "C:/verified/x", "C:\\verified\\x:ads", "C:\\verified\\x.",
  "C:\\verified\\CON", "C:\\verified\\", "C:\\verified\\a\u0000b"]) {
  test(`rejects noncanonical path ${JSON.stringify(path)} before creating state`, () => {
    assert.throws(() => store().save(path, Buffer.from("x")), failure("INVALID_INPUT"));
    assert.equal(fs.existsSync(stateDir), false);
  });
}
test("rejects oversized/non-buffer source and raised/invalid caps before state allocation", () => {
  for (const input of [Buffer.alloc(1024 * 1024 + 1), "text", new Uint8Array(1)]) {
    assert.throws(() => store().save(TARGET, input), failure("INVALID_INPUT"));
  }
  for (const maxBytes of [0, -1, 0.1, NaN, 500 * 1024 * 1024 + 1]) {
    assert.throws(() => store(maxBytes), failure("INVALID_INPUT"));
  }
  assert.equal(fs.existsSync(stateDir), false);
});

test("quota includes metadata, permits exact boundary, and refuses one byte less", () => {
  save("abc");
  const bytes = fs.readdirSync(directory).reduce((sum, name) => sum + fs.statSync(join(directory, name)).size, 0);
  fs.unlinkSync(file());
  fs.unlinkSync(file(".meta.json"));
  save("abc", TARGET, store(bytes + PRUNE_HEADROOM));
  valid("abc");
  fs.unlinkSync(file());
  fs.unlinkSync(file(".meta.json"));
  assert.throws(() => save("abc", TARGET, store(bytes + PRUNE_HEADROOM - 1)), failure("QUOTA_EXCEEDED"));
  assert.deepEqual(fs.readdirSync(directory), []);
});
test("rolling quota reserves old plus staged bytes; refuses without changing prior backup", () => {
  save("old");
  const bytes = fs.readdirSync(directory).reduce((sum, name) => sum + fs.statSync(join(directory, name)).size, 0);
  assert.throws(() => save("new", TARGET, store(bytes * 2 + PRUNE_HEADROOM - 1)), failure("QUOTA_EXCEEDED"));
  valid("old");
  save("new", TARGET, store(bytes * 2 + PRUNE_HEADROOM));
  valid("new");
});
test("prunes oldest complete pair by metadata, not mutable mtime", () => {
  mock.method(Date, "now", () => 1000);
  save("aaa", "C:\\verified\\a");
  mock.method(Date, "now", () => 2000);
  save("bbb", "C:\\verified\\b");
  const a = hash("C:\\verified\\a");
  fs.utimesSync(file(".bak", a), new Date(), new Date());
  const bytes = fs.readdirSync(directory).reduce((sum, name) => sum + fs.statSync(join(directory, name)).size, 0);
  mock.method(Date, "now", () => 3000);
  save("ccc", "C:\\verified\\c", store(bytes + PRUNE_HEADROOM));
  assert.equal(fs.existsSync(file(".bak", a)), false);
  assert.equal(fs.existsSync(file(".bak", hash("C:\\verified\\b"))), true);
});
test("already-overcap state refuses without pruning", () => {
  save("abc");
  const before = fs.readdirSync(directory);
  assert.throws(() => save("new", TARGET, store(1)), failure("QUOTA_EXCEEDED"));
  assert.deepEqual(fs.readdirSync(directory), before);
  valid("abc");
});

for (const mode of ["foreign", "directory", "hardlink", "symlink", "corrupt-meta", "wrong-hash", "extra-meta"]) {
  test(`refuses unsafe inventory: ${mode}, with static errors and no prior-byte change`, () => {
    save("old");
    if (mode === "foreign") fs.writeFileSync(join(directory, "foreign-private-name"), "private");
    if (mode === "directory") fs.mkdirSync(join(directory, "foreign-directory"));
    if (mode === "hardlink") fs.linkSync(file(), join(directory, hash("other") + ".bak"));
    if (mode === "symlink") fs.symlinkSync(directory, join(directory, hash("other") + ".bak"), "junction");
    if (mode === "corrupt-meta") fs.writeFileSync(file(".meta.json"), "private malformed content");
    if (mode === "wrong-hash") fs.writeFileSync(file(), "bad");
    if (mode === "extra-meta") {
      const meta = JSON.parse(fs.readFileSync(file(".meta.json")));
      fs.writeFileSync(file(".meta.json"), JSON.stringify({ ...meta, path: "private" }));
    }
    const before = fs.readFileSync(file());
    assert.throws(() => save("new"), failure("INVALID_STATE"));
    assert.deepEqual(fs.readFileSync(file()), before);
  });
}
test("existing state and backup ACLs are verified, not repaired", () => {
  fs.mkdirSync(stateDir); // Deliberately inherited permissions.
  assert.throws(() => save("x"), failure("PRIVATE_STATE_REQUIRED"));
  fs.rmdirSync(stateDir);
  ensurePrivateDirectory(stateDir);
  fs.mkdirSync(directory);
  assert.throws(() => save("x"), failure("PRIVATE_STATE_REQUIRED"));
});
test("mocked file-validation failure is static (not an actual file ACL fixture)", () => {
  save("old");
  intercept("lstatSync", (stat, path, ...args) => {
    if (path === file()) throw new Error("private raw ACL failure");
    return stat(path, ...args);
  });
  assert.throws(() => save("new"), failure("INVALID_STATE"));
});

for (const boundary of [1, 2, 3, 4]) {
  test(`interrupted rolling rename ${boundary}: last good bytes retained and restart recovers`, () => {
    save("old");
    let renames = 0;
    intercept("renameSync", (rename, ...args) => {
      const result = rename(...args);
      if (++renames === boundary) throw new Error("private publication failure");
      return result;
    });
    assert.throws(() => save("new"), failure("IO_FAILED"));
    const contents = fs.readdirSync(directory).filter((name) => name.endsWith(".bak"))
      .map((name) => fs.readFileSync(join(directory, name)).toString());
    assert.ok(contents.includes("old") || contents.includes("new"));
    restoreMocks();
    store().recover();
    valid(boundary <= 2 ? "old" : "new");
    assert.equal(fs.readdirSync(directory).length, 2);
  });
}
for (const boundary of [1, 2]) {
  test(`interrupted first publication rename ${boundary} recovers verified new pair`, () => {
    let count = 0;
    intercept("renameSync", (rename, ...args) => {
      const result = rename(...args);
      if (++count === boundary) throw new Error("private");
      return result;
    });
    assert.throws(() => save("new"), failure("IO_FAILED"));
    restoreMocks();
    store().recover();
    valid("new");
  });
}
test("partial staged write preserves prior backup; recover discards bounded orphan data", () => {
  save("old");
  intercept("writeFileSync", (write, fd, data, ...args) => {
    write(fd, Buffer.from(data).subarray(0, 1), ...args);
    throw new Error("private partial write");
  });
  assert.throws(() => save("new"), failure("IO_FAILED"));
  valid("old");
  restoreMocks();
  store().recover();
  valid("old");
});
test("flush failure and readback corruption never publish or damage prior bytes", () => {
  save("old");
  intercept("fsyncSync", () => { throw new Error("private"); });
  assert.throws(() => save("new"), failure("IO_FAILED"));
  valid("old");
  restoreMocks();
  store().recover();
  intercept("readFileSync", (read, path, ...args) => {
    const result = read(path, ...args);
    return typeof path === "string" && path.endsWith(".stage.bak") ? Buffer.from("bad") : result;
  });
  assert.throws(() => save("new"), failure("INVALID_STATE"));
  valid("old");
});
test("exclusive staging refuses collisions without truncation", () => {
  save("old");
  const originalOpen = fs.openSync;
  intercept("openSync", (open, path, flags, ...args) => {
    if (typeof path === "string" && path.endsWith(".stage.bak")) {
      assert.equal(flags, "wx");
      const fd = originalOpen(path, "wx");
      try { fs.writeFileSync(fd, "collision"); } finally { fs.closeSync(fd); }
    }
    return open(path, flags, ...args);
  });
  assert.throws(() => save("new"), failure("IO_FAILED"));
  assert.equal(fs.readFileSync(file(".stage.bak"), "utf8"), "collision");
  valid("old");
});
test("process-global lock rejects reentrant publication from another helper instance", () => {
  save("old");
  let checked = false;
  intercept("opendirSync", (open, ...args) => {
    if (!checked) {
      checked = true;
      assert.throws(() => save("nested", "C:\\verified\\other"), failure("BUSY"));
    }
    return open(...args);
  });
  save("new");
  valid("new");
  assert.ok(checked);
});
test("bounded inventory stops at 4096 entries without creating staging", () => {
  save("old");
  intercept("opendirSync", () => {
    let count = 0;
    return {
      readSync: () => count++ < 4097 ? { name: `${count.toString(16).padStart(64, "0")}.bak` } : null,
      closeSync() {},
    };
  });
  assert.throws(() => save("new"), failure("ENTRY_LIMIT"));
  assert.equal(fs.existsSync(file(".stage.bak")), false);
});

for (const operation of ["openSync", "writeFileSync", "fsyncSync", "closeSync"]) {
  for (const boundary of [1, 2]) {
    for (const timing of ["before", "after"]) {
      test(`staging ${operation} ${boundary} ${timing}: verified old pair or static recovery refusal`, () => {
        save("old");
        let count = 0;
        const stageHandles = new Set();
        if (operation !== "openSync") {
          intercept("openSync", (open, path, ...args) => {
            const fd = open(path, ...args);
            if (typeof path === "string" && /\.stage\.(bak|meta\.json)$/.test(path) && args[0] === "wx") stageHandles.add(fd);
            else stageHandles.delete(fd);
            return fd;
          });
        }
        intercept(operation, (original, ...args) => {
          if (operation === "openSync" ? args[1] !== "wx" : !stageHandles.has(args[0])) return original(...args);
          const fault = ++count === boundary;
          // A simulated close error still closes its real fixture descriptor.
          if (fault && timing === "before" && operation !== "closeSync") throw new Error("private");
          const result = original(...args);
          if (fault && operation === "openSync") fs.closeSync(result);
          if (fault) throw new Error("private");
          return result;
        });
        assert.throws(() => save("new"), failure("IO_FAILED"));
        valid("old");
        restoreMocks();
        try { store().recover(); }
        catch (error) { failure("INVALID_STATE")(error); }
        valid("old");
      });
    }
  }
}
for (const operation of ["renameSync", "unlinkSync"]) {
  for (const boundary of operation === "renameSync" ? [1, 2, 3, 4] : [1, 2]) {
    test(`${operation} ${boundary} fails before mutation: restart never accepts a mismatched pair`, () => {
      save("old");
      let count = 0;
      intercept(operation, (original, ...args) => {
        if (++count === boundary) throw new Error("private");
        return original(...args);
      });
      assert.throws(() => save("new"), failure("IO_FAILED"));
      restoreMocks();
      store().recover();
      valid(operation === "unlinkSync" || boundary === 4 ? "new" : "old");
    });
  }
}
for (const boundary of [1, 2]) {
  test(`cleanup ${boundary} fails after deletion: new pair survives`, () => {
    save("old");
    let count = 0;
    intercept("unlinkSync", (unlink, ...args) => {
      const result = unlink(...args);
      if (++count === boundary) throw new Error("private");
      return result;
    });
    assert.throws(() => save("new"), failure("IO_FAILED"));
    restoreMocks();
    store().recover();
    valid("new");
  });
}
test("recovery rollback can itself be interrupted and resumed", () => {
  save("old");
  let count = 0;
  intercept("renameSync", (rename, ...args) => {
    const result = rename(...args);
    if (++count === 2) throw new Error("private");
    return result;
  });
  assert.throws(() => save("new"), failure("IO_FAILED"));
  restoreMocks();
  intercept("renameSync", (rename, ...args) => {
    const result = rename(...args);
    throw new Error("private");
  });
  assert.throws(() => store().recover(), failure("IO_FAILED"));
  restoreMocks();
  store().recover();
  valid("old");
});
test("incomplete first stage and malformed stage metadata refuse, never claim a valid pair", () => {
  ensurePrivateDirectory(stateDir);
  ensurePrivateDirectory(directory);
  fs.writeFileSync(file(".stage.bak"), "partial");
  assert.throws(() => store().recover(), failure("INVALID_STATE"));
  assert.equal(fs.existsSync(file()), false);
  fs.writeFileSync(file(".stage.meta.json"), '{"version":');
  assert.throws(() => store().recover(), failure("INVALID_STATE"));
  assert.equal(fs.readFileSync(file(".stage.bak"), "utf8"), "partial");
});
test("shared-memory source is refused before filesystem work", () => {
  const source = Buffer.from(new SharedArrayBuffer(1));
  assert.throws(() => store().save(TARGET, source), failure("INVALID_INPUT"));
  assert.equal(fs.existsSync(stateDir), false);
});
for (const replacement of [
  { version: 2 }, { key: "0".repeat(64) }, { contentHash: "invalid" }, { bytes: -1 },
  { bytes: 1024 * 1024 + 1 }, { timestamp: -1 }, { timestamp: 0.1 },
]) {
  test(`invalid metadata schema ${JSON.stringify(replacement)} refuses before allocation`, () => {
    save("old");
    const metadata = JSON.parse(fs.readFileSync(file(".meta.json")));
    fs.writeFileSync(file(".meta.json"), JSON.stringify({ ...metadata, ...replacement }));
    assert.throws(() => save("new"), failure("INVALID_STATE"));
    assert.equal(fs.readFileSync(file(), "utf8"), "old");
    assert.equal(fs.existsSync(file(".stage.bak")), false);
  });
}
test("corrupted staged pair is refused before moving the last good pair", () => {
  save("old");
  intercept("fsyncSync", (flush, fd) => {
    const result = flush(fd);
    if (fs.existsSync(file(".stage.meta.json"))) fs.writeFileSync(file(".stage.bak"), "bad");
    return result;
  });
  assert.throws(() => save("new"), failure("INVALID_STATE"));
  valid("old");
  restoreMocks();
  assert.throws(() => store().recover(), failure("INVALID_STATE"));
  valid("old");
});
const PRUNED_PATH = "C:\\verified\\other";
const KEPT_PATH = "C:\\verified\\keep";
const intentPath = () => join(directory, ".prune.json");
const stagedIntentPath = () => join(directory, ".prune.stage.json");
function pruningFixture() {
  mock.method(Date, "now", () => 1000);
  save("aaa", PRUNED_PATH);
  mock.method(Date, "now", () => 2000);
  save("old");
  mock.method(Date, "now", () => 3000);
  save("kkk", KEPT_PATH);
  const bytes = fs.readdirSync(directory).reduce((sum, name) => sum + fs.statSync(join(directory, name)).size, 0);
  return bytes + PRUNE_HEADROOM;
}
for (const timing of ["before", "after"]) {
  for (const boundary of [1, 2, 3]) {
    test(`pruning deletion ${boundary} fails ${timing}: recorded deletion resumes, other pairs survive`, () => {
      const cap = pruningFixture();
      let calls = 0;
      intercept("unlinkSync", (unlink, ...args) => {
        const fault = ++calls === boundary;
        if (fault && timing === "before") throw new Error("private");
        const result = unlink(...args);
        if (fault) throw new Error("private");
        return result;
      });
      assert.throws(() => save("new", TARGET, store(cap)), failure("IO_FAILED"));
      valid("old");
      valid("kkk", KEPT_PATH);
      assert.equal(fs.existsSync(file(".stage.bak")), false);
      restoreMocks();
      store(cap).recover();
      store(cap).recover();
      valid("old");
      valid("kkk", KEPT_PATH);
      assert.equal(fs.existsSync(file(".bak", hash(PRUNED_PATH))), false);
      assert.equal(fs.existsSync(file(".meta.json", hash(PRUNED_PATH))), false);
      assert.equal(fs.existsSync(intentPath()), false);
      save("unrelated", "C:\\verified\\after-prune");
      valid("unrelated", "C:\\verified\\after-prune");
    });
  }
}
for (const operation of ["openSync", "writeFileSync", "fsyncSync"]) {
  for (const timing of ["before", "after"]) {
    test(`prune intent ${operation} fails ${timing}: no pair member deleted`, () => {
      const cap = pruningFixture();
      const stageHandles = new Set();
      if (operation !== "openSync") {
        intercept("openSync", (open, path, ...args) => {
          const fd = open(path, ...args);
          if (path === stagedIntentPath() && args[0] === "wx") stageHandles.add(fd);
          else stageHandles.delete(fd);
          return fd;
        });
      }
      intercept(operation, (original, ...args) => {
        const selected = operation === "openSync"
          ? args[0] === stagedIntentPath() && args[1] === "wx" : stageHandles.has(args[0]);
        if (selected && timing === "before") throw new Error("private");
        const result = original(...args);
        if (selected) {
          if (operation === "openSync") fs.closeSync(result);
          throw new Error("private");
        }
        return result;
      });
      assert.throws(() => save("new", TARGET, store(cap)), failure("IO_FAILED"));
      valid("old");
      valid("aaa", PRUNED_PATH);
      valid("kkk", KEPT_PATH);
      assert.equal(fs.existsSync(intentPath()), false);
      restoreMocks();
      try { store(cap).recover(); }
      catch (error) { failure("INVALID_STATE")(error); }
      valid("old");
      valid("aaa", PRUNED_PATH);
      valid("kkk", KEPT_PATH);
    });
  }
}
for (const timing of ["before", "after"]) {
  test(`prune intent publication fails ${timing}: only a published intent may delete`, () => {
    const cap = pruningFixture();
    intercept("renameSync", (rename, ...args) => {
      assert.equal(args[0], stagedIntentPath());
      assert.equal(args[1], intentPath());
      if (timing === "before") throw new Error("private");
      rename(...args);
      throw new Error("private");
    });
    assert.throws(() => save("new", TARGET, store(cap)), failure("IO_FAILED"));
    valid("aaa", PRUNED_PATH);
    restoreMocks();
    store(cap).recover();
    store(cap).recover();
    valid("old");
    valid("kkk", KEPT_PATH);
    if (timing === "before") valid("aaa", PRUNED_PATH);
    else assert.equal(fs.existsSync(file(".bak", hash(PRUNED_PATH))), false);
  });
}
test("no headroom at the cap: refuse before allocating an intent or pruning", () => {
  pruningFixture();
  const bytes = fs.readdirSync(directory).reduce((sum, name) => sum + fs.statSync(join(directory, name)).size, 0);
  assert.throws(() => save("new", TARGET, store(bytes)), failure("QUOTA_EXCEEDED"));
  valid("old");
  valid("aaa", PRUNED_PATH);
  valid("kkk", KEPT_PATH);
  assert.equal(fs.existsSync(stagedIntentPath()), false);
  assert.equal(fs.existsSync(intentPath()), false);
});
test("partial intent write refuses recovery without deleting prior pairs", () => {
  const cap = pruningFixture();
  const handles = new Set();
  intercept("openSync", (open, path, ...args) => {
    const fd = open(path, ...args);
    if (path === stagedIntentPath() && args[0] === "wx") handles.add(fd);
    else handles.delete(fd);
    return fd;
  });
  intercept("writeFileSync", (write, fd, bytes, ...args) => {
    if (!handles.has(fd)) return write(fd, bytes, ...args);
    write(fd, Buffer.from(bytes).subarray(0, 7), ...args);
    throw new Error("private");
  });
  assert.throws(() => save("new", TARGET, store(cap)), failure("IO_FAILED"));
  restoreMocks();
  assert.throws(() => store(cap).recover(), failure("INVALID_STATE"));
  valid("old");
  valid("aaa", PRUNED_PATH);
  valid("kkk", KEPT_PATH);
  assert.equal(fs.existsSync(intentPath()), false);
  assert.equal(fs.statSync(stagedIntentPath()).size, 7);
});
test("prune intent is flushed before deletion and removed last after both absences", () => {
  const cap = pruningFixture();
  const handles = new Set();
  let flushed = false;
  let deletes = 0;
  intercept("openSync", (open, path, ...args) => {
    const fd = open(path, ...args);
    if (path === stagedIntentPath() && args[0] === "wx") handles.add(fd);
    else handles.delete(fd);
    return fd;
  });
  intercept("fsyncSync", (flush, fd) => {
    const result = flush(fd);
    if (handles.has(fd)) flushed = true;
    return result;
  });
  intercept("unlinkSync", (unlink, path) => {
    assert.ok(flushed);
    if (path === intentPath()) {
      assert.equal(fs.existsSync(file(".bak", hash(PRUNED_PATH))), false);
      assert.equal(fs.existsSync(file(".meta.json", hash(PRUNED_PATH))), false);
    } else assert.equal(fs.existsSync(intentPath()), true);
    deletes++;
    return unlink(path);
  });
  // Keep the first-publication path free of rolling-cleanup unlink operations.
  save("abc", "C:\\verified\\fresh", store(cap));
  assert.equal(deletes, 3);
  valid("old");
  valid("kkk", KEPT_PATH);
  valid("abc", "C:\\verified\\fresh");
});

function interruptedPrune(boundary = 1) {
  const cap = pruningFixture();
  let count = 0;
  intercept("unlinkSync", (unlink, ...args) => {
    if (++count === boundary) throw new Error("private");
    return unlink(...args);
  });
  assert.throws(() => save("new", TARGET, store(cap)), failure("IO_FAILED"));
  restoreMocks();
  return cap;
}
test("recovery deletion can itself be interrupted and repeatedly resumed", () => {
  const cap = interruptedPrune();
  let interrupted = false;
  intercept("unlinkSync", (unlink, path) => {
    const result = unlink(path);
    if (!interrupted) {
      interrupted = true;
      throw new Error("private");
    }
    return result;
  });
  assert.throws(() => store(cap).recover(), failure("IO_FAILED"));
  restoreMocks();
  store(cap).recover();
  store(cap).recover();
  valid("old");
  valid("kkk", KEPT_PATH);
  save("after", "C:\\verified\\after-recovery");
  valid("after", "C:\\verified\\after-recovery");
});
for (const suffix of [".bak", ".meta.json"]) {
  for (const mode of ["different-bytes", "same-bytes-new-identity", "hardlink"]) {
    test(`recorded prune ${suffix} ${mode}: recovery refuses without deleting either remaining member`, () => {
      const cap = interruptedPrune();
      const path = file(suffix, hash(PRUNED_PATH));
      const before = fs.readFileSync(path);
      if (mode === "different-bytes") {
        if (suffix === ".bak") fs.writeFileSync(path, "xxx");
        else {
          const meta = JSON.parse(before);
          fs.writeFileSync(path, JSON.stringify({ ...meta, timestamp: meta.timestamp + 1 }));
        }
      } else if (mode === "same-bytes-new-identity") {
        const replacement = join(stateDir, "replacement.fixture");
        fs.writeFileSync(replacement, before, { flag: "wx" });
        fs.renameSync(replacement, path);
      } else {
        fs.linkSync(path, join(stateDir, "hardlink.fixture"));
      }
      const data = fs.readFileSync(file(".bak", hash(PRUNED_PATH)));
      const meta = fs.readFileSync(file(".meta.json", hash(PRUNED_PATH)));
      assert.throws(() => store(cap).recover(), failure("INVALID_STATE"));
      assert.deepEqual(fs.readFileSync(file(".bak", hash(PRUNED_PATH))), data);
      assert.deepEqual(fs.readFileSync(file(".meta.json", hash(PRUNED_PATH))), meta);
      assert.equal(fs.existsSync(intentPath()), true);
      valid("old");
      valid("kkk", KEPT_PATH);
    });
  }
}
test("changed remaining metadata after data deletion is not silently discarded", () => {
  const cap = interruptedPrune(2);
  const path = file(".meta.json", hash(PRUNED_PATH));
  const meta = JSON.parse(fs.readFileSync(path));
  fs.writeFileSync(path, JSON.stringify({ ...meta, timestamp: meta.timestamp + 1 }));
  const changed = fs.readFileSync(path);
  assert.throws(() => store(cap).recover(), failure("INVALID_STATE"));
  assert.deepEqual(fs.readFileSync(path), changed);
  assert.equal(fs.existsSync(intentPath()), true);
  valid("old");
});
test("an unrecorded orphan metadata file remains a refusal, not general prune recovery", () => {
  pruningFixture();
  fs.unlinkSync(file(".bak", hash(PRUNED_PATH)));
  const meta = fs.readFileSync(file(".meta.json", hash(PRUNED_PATH)));
  assert.throws(() => store().recover(), failure("INVALID_STATE"));
  assert.deepEqual(fs.readFileSync(file(".meta.json", hash(PRUNED_PATH))), meta);
  valid("old");
});
for (const mutation of [
  (value) => ({ ...value, key: "..\\private" }),
  (value) => ({ ...value, key: hash(KEPT_PATH) }),
  (value) => ({ ...value, version: 2 }),
  (value) => ({ ...value, path: TARGET }),
  (value) => ({ ...value, files: [] }),
  (value) => ({ ...value, files: [{ ...value.files[0], ino: "../x" }, value.files[1]] }),
  (value) => ({ ...value, files: [{ ...value.files[0], bytes: -1 }, value.files[1]] }),
]) {
  test(`invalid or retargeted prune intent is refused (${mutation.toString()})`, () => {
    const cap = interruptedPrune();
    const value = JSON.parse(fs.readFileSync(intentPath()));
    fs.writeFileSync(intentPath(), JSON.stringify(mutation(value)));
    assert.throws(() => store(cap).recover(), failure("INVALID_STATE"));
    valid("aaa", PRUNED_PATH);
    valid("old");
    valid("kkk", KEPT_PATH);
  });
}
test("oversized or dual prune intents refuse without pair deletion", () => {
  const cap = interruptedPrune();
  const original = fs.readFileSync(intentPath());
  fs.writeFileSync(stagedIntentPath(), original);
  assert.throws(() => store(cap).recover(), failure("INVALID_STATE"));
  fs.unlinkSync(stagedIntentPath());
  fs.writeFileSync(intentPath(), " ".repeat(PRUNE_HEADROOM + 1));
  assert.throws(() => store(cap).recover(), failure("INVALID_STATE"));
  valid("aaa", PRUNED_PATH);
  valid("old");
});
test("intent bytes and reserved slot count within quota throughout pruning and staging", () => {
  const cap = pruningFixture();
  let sawIntent = false;
  intercept("writeFileSync", (write, ...args) => {
    const result = write(...args);
    const names = fs.readdirSync(directory);
    const total = names.reduce((sum, name) => sum + fs.statSync(join(directory, name)).size, 0);
    assert.ok(total <= cap);
    assert.ok(names.length <= 4096);
    if (fs.existsSync(stagedIntentPath())) {
      const bytes = fs.readFileSync(stagedIntentPath());
      assert.ok(bytes.length > 0 && bytes.length <= PRUNE_HEADROOM);
      const value = JSON.parse(bytes);
      assert.deepEqual(Object.keys(value).sort(), ["files", "key", "version"]);
      assert.equal(value.key, hash(PRUNED_PATH));
      sawIntent = true;
    }
    return result;
  });
  save("new", TARGET, store(cap));
  valid("new");
  valid("kkk", KEPT_PATH);
  assert.ok(sawIntent);
  assert.equal(fs.existsSync(intentPath()), false);
  assert.equal(fs.existsSync(stagedIntentPath()), false);
});
test("4096-entry inventory refuses without intent headroom; 4094 can prune within the bound", () => {
  save("old");
  for (let index = 0; index < 2047; index++) {
    const key = hash(`C:\\bounded\\entry-${index}`);
    fs.writeFileSync(file(".bak", key), "");
    fs.writeFileSync(file(".meta.json", key), JSON.stringify({
      version: 1, key, contentHash: hash(""), bytes: 0, timestamp: index,
    }));
  }
  assert.equal(fs.readdirSync(directory).length, 4096);
  assert.throws(() => save("new"), failure("ENTRY_LIMIT"));
  assert.equal(fs.existsSync(stagedIntentPath()), false);
  valid("old");
  const last = hash("C:\\bounded\\entry-2046");
  fs.unlinkSync(file(".bak", last));
  fs.unlinkSync(file(".meta.json", last));
  intercept("writeFileSync", (write, ...args) => {
    const result = write(...args);
    assert.ok(fs.readdirSync(directory).length <= 4096);
    return result;
  });
  save("new");
  valid("new");
  assert.equal(fs.existsSync(file(".bak", hash("C:\\bounded\\entry-0"))), false);
  assert.equal(fs.existsSync(intentPath()), false);
});
