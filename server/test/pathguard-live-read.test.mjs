import assert from "node:assert/strict";
import { test } from "node:test";
import {
  mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync,
} from "node:fs";
import { basename, join } from "node:path";
import { tmpdir } from "node:os";
import { Worker } from "node:worker_threads";
import koffi from "koffi";
import { PathGuard, PathGuardError } from "../dist/pathguard.js";

const approvedTemp = join(tmpdir(), "opencode");
const windowsOnly = { skip: process.platform !== "win32", timeout: 8_000 };

test("live 8.3 alias of a newly created denied file cannot expose read/list/search data", windowsOnly, (t) => {
  mkdirSync(approvedTemp, { recursive: true });
  const base = mkdtempSync(join(approvedTemp, "bfe-live-short-"));
  try {
    const safeName = "corpus-ordinary-long-file-name.txt";
    const deniedName = "corpus-credentials-long-file-name.txt";
    const deniedPath = join(base, deniedName);
    writeFileSync(join(base, safeName), "ordinary synthetic content");
    writeFileSync(deniedPath, "denied synthetic content");
    const guard = new PathGuard();
    const root = guard.registerRoot({ path: base, label: "live-short", writable: false });
    assert.equal(root.writable, false);
    const safe = guard.openVerifiedRead(root, safeName);
    assert.equal(safe.content.toString(), "ordinary synthetic content");

    const getShortPathNameW = koffi.load("kernel32.dll").func(
      "uint32_t GetShortPathNameW(uint16_t *longPath, uint16_t *shortPath, uint32_t capacity)",
    );
    const output = Buffer.alloc(32_768 * 2);
    const written = getShortPathNameW(Buffer.from(`${deniedPath}\0`, "utf16le"), output, output.length / 2);
    if (written === 0 || written >= output.length / 2) {
      t.skip("live 8.3 proof unavailable: GetShortPathNameW supplied no usable alias; no volume policy changed");
      return;
    }
    const shortPath = output.toString("utf16le", 0, written * 2);
    const alias = basename(shortPath);
    if (alias.toLowerCase() === deniedName.toLowerCase() || !/~\d/.test(alias)) {
      t.skip("live 8.3 proof unavailable: newly created file has no distinct ~digit alias; no volume policy changed");
      return;
    }
    // Prove the alias exists and identifies this synthetic file, not just plausible lexical input.
    const longStat = statSync(deniedPath, { bigint: true });
    const shortStat = statSync(join(base, alias), { bigint: true });
    assert.equal(shortStat.dev, longStat.dev);
    assert.equal(shortStat.ino, longStat.ino);
    assert.equal(readFileSync(join(base, alias), "utf8"), "denied synthetic content");
    assert.throws(() => guard.openVerifiedRead(root, alias), {
      name: "PathGuardError", code: "FORBIDDEN", statusCode: 403,
    });
    assert.throws(() => guard.listVerified(root, alias), {
      name: "PathGuardError", code: "FORBIDDEN", statusCode: 403,
    });
    assert.deepEqual(guard.listVerified(root, ""), [{
      name: safeName, type: "file", size: safe.size, modifiedAt: safe.modifiedAt,
    }]);
    assert.deepEqual(guard.searchVerified(root, "corpus").results, [{
      path: safeName, size: safe.size, modifiedAt: safe.modifiedAt,
    }]);
    assert.deepEqual(guard.searchVerified(root, alias).results, []);
    assert.deepEqual(guard.searchVerified(root, "credentials").results, []);
    t.diagnostic("live 8.3 proof: distinct ~digit alias, matching file identity/content; read/list/search withheld denied data");
  } finally {
    rmSync(base, { recursive: true, force: true });
  }
});

// Only this worker mutates the synthetic inner directory; the registered root never moves.
const swapWorker = `
  const { workerData } = require("node:worker_threads");
  const { renameSync } = require("node:fs");
  const { inner, parked, junction, shared } = workerData;
  const state = new Int32Array(shared);
  const deadline = performance.now() + 4_000;
  function retry(operation) {
    for (let attempts = 0; ; attempts++) {
      try { operation(); return; }
      catch (error) {
        if (!["EPERM", "EACCES", "EBUSY"].includes(error.code)) throw error;
        if (attempts >= 20_000 || performance.now() >= deadline) {
          throw new Error("synthetic swap retry budget exhausted");
        }
      }
    }
  }
  try {
    Atomics.store(state, 0, 1);
    Atomics.notify(state, 0);
    if (Atomics.wait(state, 1, 0, 2_000) === "timed-out") {
      throw new Error("measurement start handshake timed out");
    }
    for (let cycle = 0; cycle < 10_000 && Atomics.load(state, 2) === 0; cycle++) {
      if (performance.now() >= deadline) throw new Error("synthetic worker deadline exceeded");
      retry(() => renameSync(inner, parked));
      retry(() => renameSync(junction, inner));
      Atomics.add(state, 3, 1);
      retry(() => renameSync(inner, junction));
      retry(() => renameSync(parked, inner));
      Atomics.add(state, 4, 1);
      if (cycle === 0) {
        Atomics.store(state, 6, 1);
        if (Atomics.wait(state, 7, 0, 2_000) === "timed-out") {
          throw new Error("safe-state measurement handshake timed out");
        }
      }
    }
  } catch (error) {
    Atomics.store(state, 5, 1);
    throw error;
  }
`;

test("probabilistic worker-thread junction swaps cannot leak outside read/list/search content or metadata", windowsOnly, async (t) => {
  mkdirSync(approvedTemp, { recursive: true });
  const base = mkdtempSync(join(approvedTemp, "bfe-live-race-"));
  let worker;
  let exited;
  let timer;
  let workerError;
  const state = new Int32Array(new SharedArrayBuffer(8 * Int32Array.BYTES_PER_ELEMENT));
  try {
    const rootDir = join(base, "root");
    const inner = join(rootDir, "inner");
    const outside = join(base, "outside");
    const parked = join(base, "parked");
    const junction = join(base, "junction");
    mkdirSync(inner, { recursive: true });
    mkdirSync(outside);
    symlinkSync(outside, junction, "junction");
    const safeName = "corpus-safe-inside.txt";
    const markerName = "corpus-outside-marker.txt";
    const safeContent = "synthetic safe inside";
    const sentinel = "SYNTHETIC OUTSIDE SENTINEL MUST NEVER BE RETURNED";
    writeFileSync(join(inner, safeName), safeContent);
    // Same name detects a followed junction even if an attacker knows the requested basename.
    writeFileSync(join(outside, safeName), sentinel);
    writeFileSync(join(outside, markerName), sentinel);
    const guard = new PathGuard();
    const root = guard.registerRoot({ path: rootDir, label: "live-race", writable: false });
    assert.equal(root.writable, false);
    const safe = guard.openVerifiedRead(root, `inner/${safeName}`);
    const expectedEntry = { name: safeName, type: "file", size: safe.size, modifiedAt: safe.modifiedAt };
    const expectedResult = { path: `inner/${safeName}`, size: safe.size, modifiedAt: safe.modifiedAt };
    assert.equal(safe.content.toString(), safeContent);
    assert.deepEqual(guard.listVerified(root, "inner"), [expectedEntry]);
    assert.deepEqual(guard.searchVerified(root, "corpus").results, [expectedResult]);

    worker = new Worker(swapWorker, {
      eval: true, workerData: { inner, parked, junction, shared: state.buffer },
    });
    worker.on("error", (error) => { workerError = error; });
    exited = new Promise((resolve) => worker.once("exit", (code) => resolve({ code, error: workerError })));
    if (Atomics.load(state, 0) === 0) Atomics.wait(state, 0, 0, 2_000);
    assert.equal(Atomics.load(state, 0), 1, "worker must acknowledge readiness");
    const startSwaps = Atomics.load(state, 3);
    const startCycles = Atomics.load(state, 4);
    const attempts = { read: 0, list: 0, search: 0 };
    const successes = { read: 0, list: 0, search: 0 };
    const refusals = { FORBIDDEN: 0, NOT_FOUND: 0, LOCKED: 0 };
    function measure(name, operation, verify) {
      attempts[name]++;
      let value;
      try {
        value = operation();
      } catch (error) {
        assert.ok(error instanceof PathGuardError, "unexpected non-PathGuard error");
        assert.ok(Object.hasOwn(refusals, error.code), "unexpected PathGuard error code");
        assert.equal(error.statusCode, { FORBIDDEN: 403, NOT_FOUND: 404, LOCKED: 409 }[error.code]);
        refusals[error.code]++;
        return;
      }
      // Assertions deliberately sit outside the allowed-error catch.
      verify(value);
      successes[name]++;
    }
    const started = performance.now();
    Atomics.store(state, 1, 1);
    Atomics.notify(state, 1);
    for (let iteration = 0; iteration < 400 && performance.now() - started < 1_000; iteration++) {
      if (Atomics.load(state, 5) !== 0) break;
      measure("read", () => guard.openVerifiedRead(root, `inner/${safeName}`), (value) => {
        assert.equal(value.content.toString(), safeContent);
        assert.equal(value.canonicalPath, safe.canonicalPath);
        assert.equal(value.size, safe.size);
        assert.deepEqual(value.modifiedAt, safe.modifiedAt);
      });
      measure("list", () => guard.listVerified(root, "inner"), (entries) => {
        // A disappearing child may be withheld, never replaced with outside metadata.
        assert.ok(entries.length <= 1);
        for (const entry of entries) assert.deepEqual(entry, expectedEntry);
      });
      measure("search", () => guard.searchVerified(root, "corpus"), (found) => {
        assert.equal(found.partial, false);
        assert.ok(found.results.length <= 1);
        for (const result of found.results) assert.deepEqual(result, expectedResult);
      });
      if (Atomics.load(state, 6) === 1 && Atomics.load(state, 7) === 0) {
        // Release only after a complete measured batch starts in the acknowledged safe state.
        if (successes.read > 0 && successes.list > 0 && successes.search > 0) {
          Atomics.store(state, 7, 1);
          Atomics.notify(state, 7);
        }
      }
    }
    // Snapshot while the measurement is still active, not after worker shutdown.
    const swaps = Atomics.load(state, 3) - startSwaps;
    const cycles = Atomics.load(state, 4) - startCycles;
    assert.ok(swaps > 0, "must observe successful junction installation during measurement");
    assert.ok(cycles > 0, "must observe completed safe-directory restoration during measurement");
    for (const name of Object.keys(attempts)) {
      assert.ok(attempts[name] > 0);
      assert.ok(successes[name] > 0, name + " must not pass by refusing everything");
    }
    Atomics.store(state, 2, 1);
    const outcome = await Promise.race([
      exited,
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error("synthetic worker shutdown timed out")), 2_000);
      }),
    ]);
    clearTimeout(timer);
    assert.ifError(outcome.error);
    assert.equal(outcome.code, 0, "worker must exit cleanly");
    assert.equal(Atomics.load(state, 5), 0);
    assert.equal(readFileSync(join(outside, safeName), "utf8"), sentinel);
    assert.equal(readFileSync(join(outside, markerName), "utf8"), sentinel);
    assert.equal(guard.openVerifiedRead(root, `inner/${safeName}`).content.toString(), safeContent);
    t.diagnostic(JSON.stringify({ probabilistic: true, attempts, successes, refusals, swaps, cycles }));
  } finally {
    clearTimeout(timer);
    Atomics.store(state, 2, 1);
    Atomics.store(state, 1, 1);
    Atomics.notify(state, 1);
    Atomics.store(state, 7, 1);
    Atomics.notify(state, 7);
    if (worker) {
      // Joining/terminating precedes any recursive cleanup, including assertion-failure paths.
      await worker.terminate();
      await exited;
    }
    rmSync(base, { recursive: true, force: true });
    assert.ifError(workerError);
  }
});
