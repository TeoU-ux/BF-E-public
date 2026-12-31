import assert from "node:assert/strict";
import { createHash, randomUUID } from "node:crypto";
import {
  chmodSync, closeSync, linkSync, mkdirSync, mkdtempSync, openSync, readdirSync, readFileSync, renameSync, rmSync,
  symlinkSync, writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { PathGuardError } from "../dist/pathguard.js";
import { RootsStore } from "../dist/roots-store.js";
import { backupReviewedUpdate, preflightSave } from "../dist/save-preflight.js";

const windows = { skip: process.platform !== "win32" };
const cap = 1_048_576;
const hash = (bytes) => createHash("sha256").update(bytes).digest("hex");
const denied = { name: "PathGuardError", code: "FORBIDDEN", statusCode: 403, message: "Forbidden" };
const invalid = { code: "VALIDATION", statusCode: 400 };
const tooLarge = { code: "TOO_LARGE", statusCode: 413 };
const conflict = { code: "CONFLICT", statusCode: 409 };

function inputs(rootId = randomUUID()) {
  return {
    device: { deviceId: randomUUID(), tokenClass: "apk", rights: { [rootId]: { read: true, edit: true } } },
    body: { rootId, path: "note.txt", content: "new", bomPresent: false, baseHash: hash("old") },
  };
}

test("APK class and own read + edit grants precede registry lookup; root policy precedes file access", () => {
  const { device, body } = inputs();
  const roots = {
    getById: () => assert.fail("unexpected root lookup"),
    get guard() { assert.fail("unexpected path access"); },
  };
  for (const actor of [
    { ...device, tokenClass: "browser" },
    { ...device, rights: {} },
    { ...device, rights: Object.create(device.rights) },
    { ...device, rights: { [body.rootId]: { read: true, edit: false } } },
    { ...device, rights: { [body.rootId]: { read: false, edit: true } } },
  ]) assert.throws(() => preflightSave(roots, actor, body), denied);
  for (const root of [undefined, { id: body.rootId, writable: false }]) {
    roots.getById = () => root;
    assert.throws(() => preflightSave(roots, device, body), denied);
  }
});

test("only an exact update body and a valid lower-only cap reach the registry", () => {
  const { device, body } = inputs();
  const roots = { getById: () => assert.fail("unexpected root lookup") };
  const { content, ...missing } = body;
  for (const request of [
    null, [], {}, missing, Object.assign(Object.create({ content }), missing, { other: true }),
    ...[
      { writable: true }, { rootId: 1 }, { path: "" }, { path: null }, { path: "\ud800" },
      { content: 3 }, { bomPresent: 0 }, { baseHash: null }, { baseHash: "a".repeat(63) },
      { baseHash: "z".repeat(64) },
    ].map((patch) => ({ ...body, ...patch })),
  ]) assert.throws(() => preflightSave(roots, device, request), invalid);
  for (const limit of [0, -1, 0.5, NaN, cap + 1]) {
    assert.throws(() => preflightSave(roots, device, body, limit), /edit cap/i);
  }
});

test("the verified read gets the edit cap, preserves lock refusals and checks the final path", () => {
  const { device, body } = inputs();
  const root = { id: body.rootId, writable: true, canonicalPath: "C:\\fixture" };
  const locked = new PathGuardError("Locked", "LOCKED", 409);
  const roots = {
    getById: () => root,
    guard: {
      withVerifiedUpdateSource(target, path, limit) {
        assert.equal(target, root);
        assert.equal(path, body.path);
        assert.equal(limit, 3);
        throw locked;
      },
    },
  };
  assert.throws(() => preflightSave(roots, device, body, 3), (error) => error === locked);
  roots.guard.withVerifiedUpdateSource = (_root, _path, _limit, inspect) =>
    inspect({ canonicalPath: "C:\\fixture\\Startup\\note.txt", content: Buffer.from("old") });
  assert.throws(() => preflightSave(roots, device, body), denied);
});

function fixture(t, original = "old", name = "shared") {
  const parent = join(tmpdir(), "opencode");
  mkdirSync(parent, { recursive: true });
  const base = mkdtempSync(join(parent, "bfe-preflight-"));
  t.after(() => rmSync(base, { recursive: true, force: true }));
  const dir = join(base, name);
  mkdirSync(dir);
  const roots = new RootsStore({ stateDir: join(base, "unused") });
  const root = roots.guard.registerRoot({ path: dir, label: "fixture", writable: true });
  const { device, body } = inputs(root.id);
  const file = join(dir, body.path);
  writeFileSync(file, original);
  body.baseHash = hash(original);
  body.bomPresent = typeof original === "string" && original.startsWith("\uFEFF");
  const prepare = (patch, limit) => preflightSave(roots, device, { ...body, ...patch }, limit);
  return { base, dir, file, roots, device, body, prepare };
}

test("the prepared bytes stay bound to the exact APK update while the source stays unchanged", windows, (t) => {
  const source = "\uFEFFold\r\n";
  const { roots, device, body, file, dir } = fixture(t, source);
  const content = "📝 e\u0301\r\nnext\r\n";
  const expected = Buffer.from(`\uFEFF${content}`);
  const request = { ...body, content };
  const result = preflightSave(roots, device, request);
  Object.assign(request, { content: "different", path: "other", baseHash: hash("other") });
  assert.equal(result.deviceId, device.deviceId);
  assert.equal(result.rootId, body.rootId);
  assert.equal(result.path, body.path);
  assert.equal(result.baseHash, hash(source));
  assert.equal(result.hash, hash(expected));
  assert.ok(Object.isFrozen(result));
  result.bytes.fill(0);
  assert.deepEqual(result.bytes, expected);
  assert.deepEqual(readFileSync(file), Buffer.from(source));
  assert.deepEqual(readdirSync(dir), [body.path]);
});

test("empty, BOM-only, LF and CRLF no-op updates are byte exact", windows, (t) => {
  for (const source of ["", "\uFEFF", "one\ntwo", "one\r\ntwo", "\uFEFFone\n"]) {
    const { prepare } = fixture(t, source);
    const result = prepare({ content: source.replace(/^\uFEFF/, "") });
    assert.deepEqual(result.bytes, Buffer.from(source));
    assert.equal(result.hash, hash(source));
  }
});

test("missing and stale targets conflict without creating or replacing files", windows, (t) => {
  const { prepare, dir, file } = fixture(t, "\uFEFFold");
  assert.throws(() => prepare({ path: "missing.txt" }), conflict);
  assert.throws(() => prepare({ baseHash: hash("old") }), conflict);
  writeFileSync(file, "PC edit");
  assert.throws(() => prepare(), conflict);
  assert.deepEqual(readdirSync(dir), ["note.txt"]);
  assert.equal(readFileSync(file, "utf8"), "PC edit");
});

test("read-only attributes and competing writers refuse updates but allow the regular preview", windows, (t) => {
  const { roots, body, file, prepare } = fixture(t);
  const preview = () => roots.guard.openVerifiedRead(roots.getById(body.rootId), body.path);
  chmodSync(file, 0o444);
  try {
    assert.throws(() => prepare(), { code: "READ_ONLY", statusCode: 403 });
    assert.equal(preview().content.toString(), "old");
  } finally { chmodSync(file, 0o666); }
  const writer = openSync(file, "r+");
  try {
    assert.throws(() => prepare(), { code: "LOCKED", statusCode: 409 });
    assert.equal(preview().content.toString(), "old");
  } finally { closeSync(writer); }
  assert.equal(prepare().hash, hash("new"));
});

test("a standalone preflight without the live authority can never permit a backup", windows, (t) => {
  const { roots, device, body, prepare } = fixture(t);
  assert.throws(() => backupReviewedUpdate(roots, device, body, prepare(), {
    save() { assert.fail("unverified authority reached backup"); },
  }), denied);
});

test("preflight refuses protected paths, links and a replacement root", windows, (t) => {
  const { base, dir, file, prepare } = fixture(t);
  for (const path of ["../note.txt", "note.txt:stream", ".ENV", ".git/hooks/run", "folder/STARTUP/note.txt"]) {
    assert.throws(() => prepare({ path }), denied);
  }
  assert.throws(() => fixture(t, "old", "Startup").prepare(), denied);
  const outside = join(base, "outside");
  mkdirSync(outside);
  writeFileSync(join(outside, "note.txt"), "old");
  symlinkSync(outside, join(dir, "redirect"), "junction");
  assert.throws(() => prepare({ path: "redirect/note.txt" }), denied);
  linkSync(join(outside, "note.txt"), join(dir, "linked.txt"));
  assert.throws(() => prepare({ path: "linked.txt" }), { code: "LINK_DENIED", statusCode: 403 });
  renameSync(dir, join(base, "parked"));
  mkdirSync(dir);
  writeFileSync(file, "old");
  assert.throws(() => prepare(), denied);
});

test("existing binary, invalid UTF-8 and read-only line endings cannot be replaced with plain text", windows, (t) => {
  for (const [source, code, statusCode] of [
    [Buffer.from([0xff, 0xfe, 65, 0]), "UNSUPPORTED_ENCODING", 415],
    [Buffer.concat([Buffer.alloc(8192, 65), Buffer.from([0xc3])]), "UNSUPPORTED_ENCODING", 415],
    ["a".repeat(8192) + "\0", "BINARY", 415],
    ["one\rtwo", "READ_ONLY", 403], ["one\nmixed\r\n", "READ_ONLY", 403],
    ["one\r\nmixed\r", "READ_ONLY", 403], ["\uFEFF\uFEFFambiguous", "READ_ONLY", 403],
  ]) {
    const { prepare, file } = fixture(t, source);
    assert.throws(() => prepare(), { code, statusCode });
    assert.deepEqual(readFileSync(file), Buffer.from(source));
  }
});

test("no BOM changes, newline conversion, lossy surrogate encoding or binary proposals", windows, (t) => {
  const { prepare } = fixture(t, "one\r\n");
  for (const content of ["\uFEFFnew", "one\n", "one\r", "one\r\nmixed\n"]) {
    assert.throws(() => prepare({ content }), invalid);
  }
  assert.throws(() => prepare({ bomPresent: true }), invalid);
  assert.throws(() => fixture(t, "\uFEFFone\n").prepare({ bomPresent: false }), invalid);
  assert.throws(() => fixture(t, "one\n").prepare({ content: "two\r\n" }), invalid);
  for (const content of ["a\ud800b", "\udfff"]) {
    assert.throws(() => prepare({ content }), { code: "UNSUPPORTED_ENCODING", statusCode: 415 });
  }
  assert.throws(() => prepare({ content: "a\0b" }), { code: "BINARY", statusCode: 415 });
});

test("edit limits apply to both exact byte lengths, including BOM and multibyte content", windows, (t) => {
  const { prepare } = fixture(t, "\uFEFFé");
  assert.equal(prepare({ content: "é" }, 5).bytes.length, 5);
  assert.throws(() => prepare({ content: "é!" }, 5), tooLarge);
  assert.throws(() => prepare({ content: "" }, 4), tooLarge);
  const exact = "📝".repeat(cap / 4);
  const atLimit = fixture(t, exact);
  assert.equal(atLimit.prepare({ content: exact }).bytes.length, cap);
  assert.throws(() => atLimit.prepare({ content: exact + "!" }), tooLarge);
  assert.throws(() => fixture(t, Buffer.alloc(cap + 1)).prepare({ content: "" }), tooLarge);
});
