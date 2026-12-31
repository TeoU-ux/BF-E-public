import assert from "node:assert/strict";
import { linkSync, mkdirSync, mkdtempSync, renameSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { PathGuard, PathGuardError } from "../server/dist/pathguard.js";
import { collectNames, folderSnapshot, openReader, serveReader } from "./android-names.mjs";
import { PassThrough, Readable } from "node:stream";
import { buffer } from "node:stream/consumers";

test("only a selected approved row opens a verified UTF-8 file; no body enters the snapshot", t => {
  const dir = mkdtempSync(join(tmpdir(), "bfe-reader-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const path = join(dir, "root");
  mkdirSync(path);
  mkdirSync(join(path, "src"));
  for (const [name, data] of Object.entries({
    "src/main.rs": "fn main() {}", "Cargo.toml": "\uFEFF[package]\r\n", "Cargo.lock": "version = 4",
    "notes.MD": "résumé", "app.tsx": "const a = 1", "empty.txt": "",
    "secret.json": "blocked", "a.db": "blocked", "private_key.txt": "blocked",
    "bad.txt": Buffer.concat([Buffer.alloc(9000, 65), Buffer.from([255])]),
    "zero.txt": "abc\0def", "big.rs": Buffer.alloc(1048577, 65),
    "lines.rs": "\n".repeat(20000), "long.rs": "a".repeat(16385),
  })) writeFileSync(join(path, name), data);
  const guard = new PathGuard();
  const root = { ...guard.previewRoot({ path, label: "fixture" }), id: crypto.randomUUID(), writable: false };
  const reads = t.mock.method(guard, "openVerifiedRead");
  const { snapshot, read } = openReader(guard, root);
  assert.equal(reads.mock.callCount(), 0);
  assert.doesNotMatch(JSON.stringify(snapshot), /fn main|package|version =|C:|E:|résumé/);
  const id = name => snapshot.rows.findIndex(row => row[1] === name) + 1;
  for (const key of [0, -1, 1.5, "1", "../Cargo.toml", 20000, id("src"), id("secret.json"), id("a.db"), id("private_key.txt")]) {
    assert.equal(read(key), null);
  }
  assert.equal(reads.mock.callCount(), 0);
  for (const [name, text] of [["Cargo.toml", "\uFEFF[package]\r\n"], ["main.rs", "fn main() {}"],
    ["Cargo.lock", "version = 4"], ["notes.MD", "résumé"], ["app.tsx", "const a = 1"], ["empty.txt", ""]]) {
    assert.equal(read(id(name)).toString(), text);
  }
  for (const name of ["bad.txt", "zero.txt", "big.rs", "lines.rs", "long.rs"]) assert.ok(read(id(name)) === null, name);
  rmSync(join(path, "src/main.rs"));
  writeFileSync(join(dir, "outside"), "blocked");
  linkSync(join(dir, "outside"), join(path, "src/main.rs"));
  assert.equal(read(id("main.rs")), null);
  renameSync(path, join(dir, "old"));
  mkdirSync(path);
  writeFileSync(join(path, "Cargo.toml"), "different root");
  assert.equal(read(id("Cargo.toml")), null);
});

test("the private reader requires the handshake, handles split frames and correlates replies", async () => {
  const output = new PassThrough();
  const request = Buffer.from("BFE200020003000a001a");
  const input = Readable.from([request.subarray(0, 3), request.subarray(3)]);
  const calls = [];
  await serveReader(input, output, id => {
    calls.push(id);
    if (id === 10) return Buffer.from("\uFEFFfn example() {}\r\n// mixed\n");
    if (id === 26) return Buffer.alloc(0);
    return id === 2 ? Buffer.from("ok") : null;
  });
  assert.deepEqual(calls, [2, 3, 10, 26]);
  output.end();
  const wire = (await buffer(output)).toString("latin1");
  assert.equal(wire, "BFE2000200000002b2s=0003ffffffff000a0000001d" +
    Buffer.from("\uFEFFfn example() {}\r\n// mixed\n").toString("base64") + "001a00000000");
  assert.doesNotMatch(wire, /[^ -~]/);
  for (const bad of ["BFE1", "BFE20000", "BFE22711", "BFE201", "BFE2000g", "BFE2000\n"]) {
    await assert.rejects(serveReader(Readable.from([Buffer.from(bad)]), new PassThrough(), () => assert.fail()));
  }
});

test("read limits apply before opening and the original row map stays authoritative", () => {
  let count = 0;
  const { snapshot, read } = openReader({
    listVerified: () => [{ name: "original.rs", type: "file" }],
    openVerifiedRead(_, path) {
      assert.equal(path, "original.rs");
      count++;
      return { content: Buffer.from("file") };
    },
  }, {});
  snapshot.rows[0][1] = "changed";
  for (let i = 0; i < 120; i++) assert.equal(read(1).length, 4);
  assert.equal(read(1), null);
  assert.equal(count, 120);
});

test("the printable emulator stream preserves UTF-8 bytes at the file and line limits", async () => {
  for (const text of ["\n".repeat(19999), "X".repeat(16384), "\uFEFF[package]\r\n", "fn main() { /* りす 🦀 */ }\n",
    "", "a\rb\r", "a\r\nb\nc\r", ("a".repeat(126) + "\r\n").repeat(8192)]) {
    const content = Buffer.from(text);
    const { read } = openReader({
      listVerified: () => [{ name: "fixture.rs", type: "file" }],
      openVerifiedRead: () => ({ content }),
    }, {});
    const output = new PassThrough();
    const result = buffer(output);
    await serveReader(Readable.from([Buffer.from("BFE20001")]), output, read);
    output.end();
    const wire = (await result).toString("latin1");
    assert.equal(wire.slice(0, 8), "BFE20001");
    assert.equal(Number.parseInt(wire.slice(8, 16), 16), content.length);
    assert.ok(!/[^ -~]/.test(wire));
    assert.ok(Buffer.from(wire.slice(16), "base64").equals(content));
  }
});

test("the snapshot contains only approved names, parent indexes and kinds", t => {
  const dir = mkdtempSync(join(tmpdir(), "bfe-names-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const path = join(dir, "root");
  mkdirSync(path);
  mkdirSync(join(path, "Résumé"));
  mkdirSync(join(path, "node_modules"));
  mkdirSync(join(path, "project_backup"));
  mkdirSync(join(path, "target"));
  writeFileSync(join(path, "target", "generated"), "excluded");
  writeFileSync(join(dir, "outside"), "private");
  linkSync(join(dir, "outside"), join(path, "alias"));
  symlinkSync(dir, join(path, "junction"), "junction");
  for (const name of ["Résumé/hello.txt", ".ENV", "a.key", ".hidden", "a\u202eb", "ok.txt"]) {
    writeFileSync(join(path, name), "never send contents");
  }
  const guard = new PathGuard();
  const candidate = guard.previewRoot({ path, label: "fixture" });
  const root = { ...candidate, id: crypto.randomUUID(), writable: false };
  assert.deepEqual(collectNames(guard, root), {
    rows: [[0, "Résumé", "dir"], [0, "target", "excluded"], [0, "ok.txt", "file"], [1, "hello.txt", "file"]],
    partial: false,
  });
  assert.equal(guard.listRoots().length, 0);
});

test("budget limits leave omitted directories distinct from empty ones", () => {
  const listVerified = () => Array.from({ length: 10_001 }, (_, i) => ({ name: `Folder${i}`, type: "dir" }));
  const result = collectNames({ listVerified }, {});
  assert.equal(result.partial, true);
  assert.equal(result.rows.length, 10_000);
  assert.equal(result.rows[0][2], "omitted");
  assert.ok(Buffer.byteLength(JSON.stringify(result)) <= 1_048_576);
});

test("a folder whose first item crosses the limit does not look empty", () => {
  const listVerified = (_, path) => path ? [{ name: "child", type: "file" }] :
    [{ name: "Folder", type: "dir" }, ...Array.from({ length: 9999 }, (_, i) => ({ name: `File${i}`, type: "file" }))];
  const result = collectNames({ listVerified }, {});
  assert.equal(result.partial, true);
  assert.equal(result.rows[0][2], "omitted");
});

test("root listing failures abort without exporting a fallback", () => {
  assert.throws(() => collectNames({ listVerified() { throw new Error("blocked"); } }, {}), /blocked/);
});

test("inaccessible subdirectories remain marked as omitted", () => {
  const guard = { listVerified(_, path) {
    if (path) throw new PathGuardError("Forbidden", "FORBIDDEN", 403);
    return [{ name: "blocked", type: "dir" }];
  }};
  assert.deepEqual(collectNames(guard, {}), { rows: [[0, "blocked", "omitted"]], partial: true });
});

test("only the chosen canonical folder with an unchanged identity is accepted", t => {
  const candidate = { canonicalPath: "C:\\DemoFolder", identity: "fixture" };
  const preview = t.mock.method(PathGuard.prototype, "previewRoot", ({ path }) => {
    assert.equal(path, "C:\\DemoFolder");
    return candidate;
  });
  t.mock.method(PathGuard.prototype, "listVerified", root => {
    assert.equal(root.writable, false);
    return [];
  });
  const keys = ["BFE_STATE_DIR", "BFE_KEYSTORE", "BFE_DEMO_FOLDER"];
  const saved = keys.map(key => process.env[key]);
  t.after(() => keys.forEach((key, i) => {
    if (saved[i] === undefined) delete process.env[key];
    else process.env[key] = saved[i];
  }));
  process.env.BFE_STATE_DIR = "custom";
  assert.throws(folderSnapshot, /custom state/);
  delete process.env.BFE_STATE_DIR;
  delete process.env.BFE_KEYSTORE;
  delete process.env.BFE_DEMO_FOLDER;
  assert.throws(folderSnapshot, /BFE_DEMO_FOLDER/);
  for (const invalid of ["C:\\", "relative", "\\\\host\\share"]) {
    process.env.BFE_DEMO_FOLDER = invalid;
    assert.throws(folderSnapshot, /BFE_DEMO_FOLDER/);
  }
  process.env.BFE_DEMO_FOLDER = candidate.canonicalPath;
  assert.deepEqual(folderSnapshot().snapshot, { rows: [], partial: false, reader: true });
  preview.mock.mockImplementationOnce(() => ({ ...candidate, canonicalPath: "E:\\" }));
  assert.throws(folderSnapshot, /Unexpected/);
  preview.mock.mockImplementationOnce(() => ({ ...candidate, identity: "changed" }));
  assert.throws(folderSnapshot, /identity changed/);
});
