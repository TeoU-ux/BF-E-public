import assert from "node:assert/strict";
import { test, describe, beforeEach, afterEach } from "node:test";
import { mkdtempSync, rmSync, existsSync, writeFileSync, mkdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { PathGuard } from "../dist/pathguard.js";
import { RootsStore } from "../dist/roots-store.js";

describe("RootsStore", () => {
  let tempDir;
  let rootDir;

  beforeEach(() => {
    tempDir = mkdtempSync(join(tmpdir(), "bfe-roots-"));
    rootDir = join(tempDir, "data");
    mkdirSync(rootDir, { recursive: true });
    writeFileSync(join(rootDir, "hello.txt"), "hi");
  });

  afterEach(() => {
    if (tempDir && existsSync(tempDir)) rmSync(tempDir, { recursive: true, force: true });
  });

  test("preview then register persists to config.json and reloads", () => {
    const store = new RootsStore({ stateDir: tempDir, guard: new PathGuard() });
    store.load();
    const preview = store.preview({ path: rootDir, label: "Data", writable: true });
    assert.ok(preview.previewToken.length >= 32);
    assert.ok(preview.canonicalPath.length > 0);

    const root = store.register(preview.previewToken);
    assert.equal(root.label, "Data");
    assert.equal(root.writable, true);
    assert.equal(store.list().length, 1);
    assert.match(root.identity, /^[\da-f-]{36}:[\da-f]{48}$/);

    const reloaded = new RootsStore({ stateDir: tempDir, guard: new PathGuard() });
    assert.equal(reloaded.load(), 0);
    assert.deepEqual(reloaded.list(), [root]);
  });

  test("legacy and mismatched grants stay closed while verified roots load", () => {
    const store = new RootsStore({ stateDir: tempDir });
    const root = store.register(store.preview({ path: rootDir, label: "Data" }).previewToken);
    const other = join(tempDir, "other");
    const legacy = join(tempDir, "legacy");
    mkdirSync(other);
    mkdirSync(legacy);
    const configPath = join(tempDir, "config.json");
    writeFileSync(configPath, JSON.stringify({
      viewCapBytes: 123,
      roots: [
        { ...root, id: "legacy", canonicalPath: legacy, identity: undefined },
        { ...root, id: "unverified", canonicalPath: other },
        root,
      ],
    }));

    const reloaded = new RootsStore({ stateDir: tempDir });
    assert.equal(reloaded.load(), 2);
    assert.deepEqual(reloaded.list(), [root]);
    const approved = reloaded.register(reloaded.preview({ path: legacy, label: "Legacy" }).previewToken);
    assert.notEqual(approved.id, "legacy");
    assert.equal(reloaded.getById("legacy"), undefined);
    const persisted = JSON.parse(readFileSync(configPath, "utf8"));
    assert.equal(persisted.viewCapBytes, 123);
    assert.deepEqual(persisted.roots.map(({ id }) => id), ["unverified", root.id, approved.id]);
  });

  test("failed persistence publishes no root and consumes its preview", () => {
    const unavailableState = join(tempDir, "unavailable");
    const store = new RootsStore({ stateDir: unavailableState });
    const preview = store.preview({ path: rootDir, label: "Data" });
    assert.throws(() => store.register(preview.previewToken), { code: "ENOENT" });
    assert.deepEqual(store.list(), []);
    assert.throws(() => store.register(preview.previewToken), { code: "VALIDATION" });

    mkdirSync(unavailableState);
    const configPath = join(unavailableState, "config.json");
    writeFileSync(configPath, "{");
    const retry = store.preview({ path: rootDir, label: "Data" });
    assert.throws(() => store.register(retry.previewToken), { code: "INTERNAL" });
    assert.equal(readFileSync(configPath, "utf8"), "{");
    assert.deepEqual(store.list(), []);
  });

  test("preview tokens are single-use", () => {
    const store = new RootsStore({ stateDir: tempDir, guard: new PathGuard() });
    store.load();
    const preview = store.preview({ path: rootDir, label: "Data", writable: false });
    store.register(preview.previewToken);
    assert.throws(() => store.register(preview.previewToken));
  });

  test("overlapping registration is rejected at preview time", () => {
    const store = new RootsStore({ stateDir: tempDir, guard: new PathGuard() });
    store.load();
    store.register(store.preview({ path: rootDir, label: "Data", writable: true }).previewToken);
    assert.throws(() => store.preview({ path: rootDir, label: "Again", writable: false }));
  });
});
