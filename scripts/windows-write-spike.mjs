// Isolated mechanism evidence only. No production imports, CLI or caller-selected paths.
import assert from "node:assert/strict";
import {
  existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, renameSync, rmSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import koffi from "koffi";

// SDK WinBase.h _FILE_RENAME_INFO (RS1 union, not the duplicated BOOLEAN in Learn).
// https://github.com/microsoft/win32metadata/blob/main/generation/WinSDK/RecompiledIdlHeaders/um/WinBase.h
// https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-file_rename_info
const RenameInfo = koffi.struct({
  Replace: koffi.union({ ReplaceIfExists: "uint8_t", Flags: "uint32_t" }),
  RootDirectory: "void *",
  FileNameLength: "uint32_t",
  FileName: koffi.array("uint16_t", 1),
});
export const renameLayout = Object.freeze({
  replace: koffi.offsetof(RenameInfo, "Replace"),
  root: koffi.offsetof(RenameInfo, "RootDirectory"),
  length: koffi.offsetof(RenameInfo, "FileNameLength"),
  name: koffi.offsetof(RenameInfo, "FileName"),
  size: koffi.sizeof(RenameInfo),
  pointerSize: koffi.sizeof("void *"),
});
const READ = 0x80000000;
const WRITE = 0x40000000;
const DELETE = 0x10000;
const FLAGS = 0x02000000 | 0x00200000; // BACKUP_SEMANTICS | OPEN_REPARSE_POINT
const wide = (value) => Buffer.from(`${value}\0`, "utf16le");
const normalized = (value) => value.replace(/^\\\\\?\\/, "").toLowerCase();

export function runWindowsWriteSpike() {
  assert.equal(arguments.length, 0, "SPIKE_NO_ARGUMENTS");
  assert.equal(process.platform, "win32", "SPIKE_WINDOWS_REQUIRED");
  assert.equal(process.arch, "x64", "SPIKE_X64_REQUIRED");
  assert.equal(koffi.version, "3.5.1", "SPIKE_KOFFI_VERSION");
  assert.deepEqual(renameLayout, {
    replace: 0, root: 8, length: 16, name: 20, size: 24, pointerSize: 8,
  });
  const lib = koffi.load("kernel32.dll");
  const create = lib.func("void *CreateFileW(uint16_t *, uint32_t, uint32_t, void *, uint32_t, uint32_t, void *)");
  const info = lib.func("int GetFileInformationByHandle(void *, void *)");
  const finalPath = lib.func("uint32_t GetFinalPathNameByHandleW(void *, uint16_t *, uint32_t, uint32_t)");
  const set = lib.func("int SetFileInformationByHandle(void *, int, void *, uint32_t)");
  const closeNative = lib.func("int CloseHandle(void *)");
  const lastError = lib.func("uint32_t GetLastError()");
  const write = lib.func("int WriteFile(void *, void *, uint32_t, uint32_t *, void *)");
  const handles = new Set();
  const outcome = (ok) => ({ error: ok ? 0 : lastError() });
  function close(handle) {
    assert(handles.has(handle), "SPIKE_HANDLE_NOT_OWNED");
    const closed = outcome(closeNative(handle));
    assert.equal(closed.error, 0, `SPIKE_CLOSE_${closed.error}`);
    handles.delete(handle);
  }
  function open(path, access, share, creation = 3) {
    const handle = create(wide(path), access >>> 0, share, null, creation, FLAGS, null);
    const error = lastError();
    if (handle === null || BigInt.asIntN(64, koffi.address(handle)) === -1n) {
      return { handle: null, error };
    }
    handles.add(handle);
    return { handle, error: 0 };
  }
  function requiredOpen(path, access, share, creation = 3) {
    const opened = open(path, access, share, creation);
    assert.equal(opened.error, 0, `SPIKE_OPEN_${opened.error}`);
    return opened.handle;
  }
  function inspect(handle, expected, directory = false) {
    const buffer = Buffer.alloc(52);
    assert.equal(outcome(info(handle, buffer)).error, 0, "SPIKE_INFO");
    const attrs = buffer.readUInt32LE(0);
    assert.equal(attrs & 0x400, 0, "SPIKE_REPARSE");
    assert.equal(Boolean(attrs & 0x10), directory, "SPIKE_KIND");
    if (!directory) assert.equal(buffer.readUInt32LE(40), 1, "SPIKE_LINKS");
    const path = Buffer.alloc(4096 * 2);
    const length = finalPath(handle, path, 4096, 0);
    assert(length > 0 && length < 4096, "SPIKE_FINAL_PATH_BOUNDS");
    assert.equal(normalized(path.toString("utf16le", 0, length * 2)),
      normalized(realpathSync(expected)), "SPIKE_FINAL_PATH");
    return buffer.subarray(28, 32).toString("hex") + buffer.subarray(44, 52).toString("hex");
  }
  function identity(handle) {
    const buffer = Buffer.alloc(52);
    assert.equal(outcome(info(handle, buffer)).error, 0, "SPIKE_INFO");
    return buffer.subarray(28, 32).toString("hex") + buffer.subarray(44, 52).toString("hex");
  }
  function createText(path, text) {
    const handle = requiredOpen(path, (READ | WRITE | DELETE) >>> 0, 7, 1);
    const bytes = Buffer.from(text);
    const count = Buffer.alloc(4);
    assert.equal(outcome(write(handle, bytes, bytes.length, count, null)).error, 0, "SPIKE_WRITE");
    assert.equal(count.readUInt32LE(), bytes.length, "SPIKE_SHORT_WRITE");
    inspect(handle, path);
    return handle;
  }
  function rename(source, parent, leaf, replace = false, absoluteControlPath = null) {
    assert.match(leaf, /^[a-z][a-z0-9.-]{0,63}$/, "SPIKE_LEAF");
    const name = Buffer.from(absoluteControlPath ? join(absoluteControlPath, leaf) : leaf, "utf16le");
    const root = absoluteControlPath ? null : parent;
    const buffer = Buffer.alloc(Math.max(renameLayout.size, 20 + name.length + 2));
    buffer[0] = Number(replace);
    // Encode an actual native HANDLE as a pointer, never via Number or guessed addresses.
    koffi.encode(buffer, 8, "void *", root);
    const decoded = koffi.decode(buffer, 8, "void *");
    if (root) assert.equal(koffi.address(decoded), koffi.address(root));
    else assert.equal(decoded, null);
    buffer.writeUInt32LE(name.length, 16);
    name.copy(buffer, 20);
    assert.equal(buffer.readUInt32LE(16), name.length);
    assert.deepEqual(buffer.subarray(20, 20 + name.length), name);
    assert.equal(buffer.readUInt16LE(20 + name.length), 0);
    assert.equal(buffer.subarray(1, 8).every((byte) => byte === 0), true);
    return outcome(set(source, 3, buffer, buffer.length));
  }
  const base = join(tmpdir(), "opencode");
  mkdirSync(base, { recursive: true });
  const fixture = mkdtempSync(join(base, "bfe-win32-write-spike-"));
  const results = { abiNativePointerRoundtrip: false, koffiVersion: koffi.version, platform: "win32-x64" };
  try {
    function scenario(name, parentShare, callback) {
      const root = join(fixture, name);
      const parentPath = join(root, "parent");
      const outside = join(root, "outside");
      mkdirSync(parentPath, { recursive: true });
      mkdirSync(outside);
      const sentinel = createText(join(outside, "sentinel.txt"), "SENTINEL");
      close(sentinel);
      const chain = [fixture, root, parentPath].map((path) => {
        const handle = requiredOpen(path, 0x01 | 0x20 | 0x80, parentShare);
        inspect(handle, path, true);
        return handle;
      });
      try {
        return callback({ root, parentPath, outside, parent: chain[2] });
      } finally {
        for (const handle of chain.reverse()) close(handle);
      }
    }
    for (const [key, share] of [["parentReadWrite", 3], ["parentReadOnly", 1]]) {
      results[key] = scenario(key.toLowerCase(), share, ({ root, parentPath, outside, parent }) => {
        const before = identity(parent);
        const temp = createText(join(parentPath, "temp.txt"), "TEMP");
        try {
          // A real directory DELETE-open is required before a name swap is possible.
          const swap = open(parentPath, DELETE, 7);
          if (swap.handle) close(swap.handle);
          let directorySwapBlocked = false;
          try { renameSync(parentPath, join(root, "parent-moved")); }
          catch (error) {
            assert(["EPERM", "EBUSY", "EACCES"].includes(error.code), "SPIKE_SWAP_UNEXPECTED_ERROR");
            directorySwapBlocked = true;
          }
          assert(directorySwapBlocked, "SPIKE_DIRECTORY_SWAP_NOT_BLOCKED");
          const renamed = rename(temp, parent, "saved.txt");
          results.abiNativePointerRoundtrip = true;
          const absoluteControl = rename(temp, parent, "saved.txt", false, parentPath);
          if (!absoluteControl.error) assert.equal(readFileSync(join(parentPath, "saved.txt"), "utf8"), "TEMP");
          return {
            rename: renamed, absoluteControl, swap: { error: swap.error }, directorySwapBlocked,
            sentinelUnchanged: readFileSync(join(outside, "sentinel.txt"), "utf8") === "SENTINEL",
            identityUnchanged: before === inspect(parent, parentPath, true),
          };
        } finally { close(temp); }
      });
    }
    results.targetExclusive = scenario("exclusive", 3, ({ parentPath, parent }) => {
      const targetPath = join(parentPath, "target.txt");
      close(createText(targetPath, "ORIGINAL"));
      const target = requiredOpen(targetPath, READ, 1);
      const temp = createText(join(parentPath, "temp.txt"), "NEW");
      try {
        inspect(target, targetPath);
        const external = open(targetPath, DELETE, 7);
        if (external.handle) close(external.handle);
        const externalWrite = open(targetPath, WRITE, 7);
        if (externalWrite.handle) close(externalWrite.handle);
        const renamed = rename(temp, parent, "target.txt", true);
        const absoluteControl = rename(temp, parent, "target.txt", true, parentPath);
        return {
          rename: renamed, absoluteControl, externalOpen: { error: external.error },
          externalWriteOpen: { error: externalWrite.error },
          targetUnchanged: readFileSync(targetPath, "utf8") === "ORIGINAL",
        };
      } finally { close(temp); close(target); }
    });
    results.targetDeleteShared = scenario("shared-delete", 3, ({ parentPath, parent }) => {
      const targetPath = join(parentPath, "target.txt");
      close(createText(targetPath, "ORIGINAL"));
      const target = requiredOpen(targetPath, READ, 1 | 4);
      const before = inspect(target, targetPath);
      const temp = createText(join(parentPath, "temp.txt"), "NEW");
      try {
        const externalWrite = open(targetPath, WRITE, 7);
        if (externalWrite.handle) close(externalWrite.handle);
        // Deterministic barrier: original remains held while an external actor swaps its name.
        const external = requiredOpen(targetPath, DELETE, 7);
        let externalSwap;
        try { externalSwap = rename(external, parent, "original-held.txt", false, parentPath); }
        finally { close(external); }
        assert.equal(externalSwap.error, 0, `SPIKE_EXTERNAL_SWAP_${externalSwap.error}`);
        const unknown = createText(targetPath, "UNKNOWN");
        const unknownId = inspect(unknown, targetPath);
        close(unknown);
        const unchanged = identity(target) === before;
        const renamed = rename(temp, parent, "target.txt", true);
        const absoluteControl = rename(temp, parent, "target.txt", true, parentPath);
        assert.equal(readFileSync(join(parentPath, "original-held.txt"), "utf8"), "ORIGINAL");
        return {
          externalSwap, boundIdentityUnchanged: unchanged,
          externalWriteOpen: { error: externalWrite.error },
          nameIdentityChanged: unknownId !== before, rename: renamed, absoluteControl,
          unknownTargetOverwritten: !absoluteControl.error && readFileSync(targetPath, "utf8") === "NEW",
        };
      } finally { close(temp); close(target); }
    });
    const disposablePath = join(fixture, "disposable.txt");
    const disposable = createText(disposablePath, "DISPOSABLE");
    const disposition = outcome(set(disposable, 4, Buffer.from([1]), 1));
    close(disposable);
    results.disposition = { ...disposition, removedAfterClose: !existsSync(disposablePath) };
    results.decision = "BLOCKED_ROOTDIRECTORY_AND_TARGET_EXCLUSION";
  } finally {
    const errors = [];
    for (const handle of [...handles].reverse()) {
      try { close(handle); } catch { errors.push("SPIKE_CLEANUP_CLOSE"); }
    }
    // Never delete a fixture while native handles may still be live.
    if (!handles.size) rmSync(fixture, { recursive: true });
    assert.equal(errors.length, 0, "SPIKE_CLEANUP_FAILED");
  }
  results.openHandlesAfterCleanup = handles.size;
  results.fixtureRemoved = !existsSync(fixture);
  return results;
}
