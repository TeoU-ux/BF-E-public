// EXPERIMENT ONLY: generated synthetic fixture, no production/path/options API.
import assert from "node:assert/strict";
import { createHash, randomUUID } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, parse } from "node:path";
import { Worker } from "node:worker_threads";
import koffi from "koffi";
import { FileSaveBackups } from "../server/dist/file-save-backups.js";
import { ensurePrivateDirectory } from "../server/dist/windows-state-acl.js";

const READ = 0x80000000;
const ALL_FILE = 0xc00f0000;
const digest = (bytes) => createHash("sha256").update(bytes).digest("hex");
const normalize = (path) => path.replace(/^\\\\\?\\/, "").toLowerCase();
const NEW = Buffer.from([0xef, 0xbb, 0xbf, 65, 13, 10, 0, 66, 10]);
const ORIGINAL = Buffer.from("ORIGINAL\r\n");

// No exports for native primitives or barrier hooks. Workers receive only fixture paths.
const workerSource = `
  const { workerData: d } = require("node:worker_threads");
  const fs = require("node:fs");
  const a = new Int32Array(d.shared);
  Atomics.store(a, 0, 1); Atomics.notify(a, 0);
  if (Atomics.wait(a, 1, 0, 30000) === "timed-out") process.exit(2);
  let error = 0;
  if (d.kind === "parent") {
    const koffi = require("koffi"), kernel = koffi.load("kernel32.dll");
    const open = kernel.func("void *CreateFileW(str16, uint32_t, uint32_t, void *, uint32_t, uint32_t, void *)");
    const last = kernel.func("uint32_t GetLastError()");
    const close = kernel.func("int CloseHandle(void *)");
    const handle = open(d.source, 0x10000, 7, null, 3, 0x02200000, null);
    const code = last();
    const valid = handle && BigInt.asIntN(64, koffi.address(handle)) !== -1n;
    Atomics.store(a, 4, valid ? 0 : code);
    if (valid && !close(handle)) Atomics.store(a, 5, last());
  }
  try {
    fs.renameSync(d.source, d.moved);
    if (d.kind === "target") fs.writeFileSync(d.source, "EXCHANGED", { flag: "wx" });
  } catch (e) { error = Math.abs(e.errno || 1); }
  Atomics.store(a, 3, error);
  Atomics.store(a, 2, 1); Atomics.notify(a, 2);
`;

export async function runWindowsReplaceFileSpike() {
  assert.equal(arguments.length, 0, "SPIKE_NO_ARGUMENTS");
  assert.equal(process.platform, "win32", "SPIKE_WINDOWS_REQUIRED");
  assert.equal(process.arch, "x64", "SPIKE_X64_REQUIRED");
  assert.equal(koffi.version, "3.5.1", "SPIKE_KOFFI_VERSION");
  assert.equal(koffi.sizeof("void *"), 8, "SPIKE_POINTER_ABI");
  const kernel = koffi.load("kernel32.dll"), advapi = koffi.load("advapi32.dll");
  const api = {
    open: kernel.func("void *CreateFileW(str16, uint32_t, uint32_t, void *, uint32_t, uint32_t, void *)"),
    close: kernel.func("int CloseHandle(void *)"),
    error: kernel.func("uint32_t GetLastError()"),
    info: kernel.func("int GetFileInformationByHandle(void *, void *)"),
    final: kernel.func("uint32_t GetFinalPathNameByHandleW(void *, void *, uint32_t, uint32_t)"),
    read: kernel.func("int ReadFile(void *, void *, uint32_t, _Out_ uint32_t *, void *)"),
    write: kernel.func("int WriteFile(void *, void *, uint32_t, _Out_ uint32_t *, void *)"),
    seek: kernel.func("int SetFilePointerEx(void *, int64_t, void *, uint32_t)"),
    flush: kernel.func("int FlushFileBuffers(void *)"),
    rename: kernel.func("int SetFileInformationByHandle(void *, int, void *, uint32_t)"),
    // BOOL, not DWORD; flags=0 (no IGNORE_* and no unsupported WRITE_THROUGH).
    replace: kernel.func("int ReplaceFileW(str16, str16, str16, uint32_t, void *, void *)"),
    attr: kernel.func("int SetFileAttributesW(str16, uint32_t)"),
    ioctl: kernel.func("int DeviceIoControl(void *, uint32_t, void *, uint32_t, void *, uint32_t, _Out_ uint32_t *, void *)"),
    encrypt: advapi.func("int EncryptFileW(str16)"),
    free: kernel.func("void *LocalFree(void *)"),
    size: kernel.func("size_t LocalSize(void *)"),
    get: advapi.func("uint32_t GetSecurityInfo(void *, uint32_t, uint32_t, void *, void *, void *, void *, _Out_ void **)"),
    set: advapi.func("uint32_t SetSecurityInfo(void *, uint32_t, uint32_t, void *, void *, void *, void *)"),
    from: advapi.func("int ConvertStringSecurityDescriptorToSecurityDescriptorW(str16, uint32_t, _Out_ void **, void *)"),
    to: advapi.func("int ConvertSecurityDescriptorToStringSecurityDescriptorW(void *, uint32_t, uint32_t, _Out_ void **, void *)"),
    control: advapi.func("int GetSecurityDescriptorControl(void *, _Out_ uint16_t *, _Out_ uint32_t *)"),
    dacl: advapi.func("int GetSecurityDescriptorDacl(void *, _Out_ int *, _Out_ void **, _Out_ int *)"),
    sacl: advapi.func("int GetSecurityDescriptorSacl(void *, _Out_ int *, _Out_ void **, _Out_ int *)"),
    owner: advapi.func("int GetSecurityDescriptorOwner(void *, _Out_ void **, _Out_ int *)"),
    group: advapi.func("int GetSecurityDescriptorGroup(void *, _Out_ void **, _Out_ int *)"),
    sidLength: advapi.func("uint32_t GetLengthSid(void *)"),
    sdLength: advapi.func("uint32_t GetSecurityDescriptorLength(void *)"),
  };
  const handles = new Map(), allocations = new Set(), workers = [];
  let freed = 0, openedCount = 0, outer, fixture, fixtureId;
  let pathLocked = false;
  const result = {
    platform: "win32-x64", koffiVersion: koffi.version, externalCompareAndSwap: false,
    decision: "BLOCKED_REPLACEFILE_PREINSTALLED_TEMP_APPEND_DENY",
    completeSecurityDescriptorPreservation: false, differingOwnershipTransferProven: false,
    fullSacl: { status: "OPEN" }, attributes: {}, partialFailures: [],
    limitations: [
      "Existing norm fixture only; not production integration or Phase 1 acceptance.",
      "Preinstalling the restrictive DACL on the temporary file blocks this ReplaceFileW sequence; this does not establish that ReplaceFileW cannot preserve a target DACL.",
      "Immediate reverify then close-and-ReplaceFileW has an observed external target-exchange window.",
      "Closed temporary names also lack external CAS protection; temp exchange was not separately exercised.",
      "Matching default owner/group only; different-owner/group transfer is not proved.",
      "Only observed ordered DACL/control and integrity label; full SACL remains OPEN.",
      "Ordinary fixture uses explicitly auto-inherited DACL control; legacy non-AI inheritance control is unqualified.",
      "1176/1177 state handling is mocked, not actual native partial-fault evidence.",
      "No cross-volume, power-loss, global pathGuard, or full production lock proof.",
      "Synthetic uncertain artifacts retained until fixture teardown, never blindly rolled back.",
    ],
  };
  const errorOf = (ok) => ok ? 0 : api.error();
  function required(ok, operation) {
    const error = errorOf(ok);
    assert.equal(error, 0, `SPIKE_${operation}_${error}`);
  }
  function local(invoke, work) {
    const out = [null];
    try {
      const error = invoke(out);
      if (out[0]) {
        const address = koffi.address(out[0]);
        assert(!allocations.has(address), "SPIKE_ALLOCATION_DUPLICATE");
        allocations.add(address);
      }
      return work(error, out[0]);
    } finally {
      if (out[0]) {
        assert.equal(api.free(out[0]), null, "SPIKE_LOCAL_FREE");
        allocations.delete(koffi.address(out[0]));
        freed++;
      }
    }
  }
  function security(handle, mask, work) {
    return local((out) => api.get(handle, 1, mask, null, null, null, null, out), (error, ptr) => {
      assert.equal(error, 0, `SPIKE_SECURITY_${error}`);
      assert(ptr && api.sdLength(ptr) >= 20 && api.sdLength(ptr) <= 262144, "SPIKE_SD_BOUND");
      return work(ptr);
    });
  }
  function from(text, work) {
    return local((out) => errorOf(api.from(text, 1, out, null)), (error, ptr) => {
      assert.equal(error, 0, `SPIKE_SDDL_${error}`);
      return work(ptr);
    });
  }
  function sddl(ptr, mask) {
    return local((out) => errorOf(api.to(ptr, 1, mask, out, null)), (error, text) => {
      assert.equal(error, 0, `SPIKE_SDDL_TEXT_${error}`);
      const size = Number(api.size(text));
      assert(size >= 2 && size <= 65536 && size % 2 === 0, "SPIKE_TEXT_BOUND");
      const bytes = Buffer.from(koffi.view(text, size));
      let end = 0;
      while (end < bytes.length && bytes.readUInt16LE(end)) end += 2;
      assert(end < bytes.length, "SPIKE_TEXT_TERMINATOR");
      return bytes.toString("utf16le", 0, end);
    });
  }
  function part(ptr, kind) {
    const pointer = [null], present = [0], defaulted = [0];
    if (kind === "owner" || kind === "group") required(api[kind](ptr, pointer, defaulted), "SID_PART");
    else {
      required(api[kind](ptr, present, pointer, defaulted), "ACL_PART");
      assert(present[0] && pointer[0], "SPIKE_NON_NULL_ACL");
    }
    return pointer[0];
  }
  function control(ptr) {
    const flags = [0], revision = [0];
    required(api.control(ptr, flags, revision), "SD_CONTROL");
    return flags[0];
  }
  function metadata(handle) {
    return security(handle, 7, (ptr) => ({ text: sddl(ptr, 7), control: control(ptr) }));
  }
  function label(handle) { return security(handle, 16, (ptr) => sddl(ptr, 16)); }
  function copyMetadata(source, temp) {
    security(source, 7, (ptr) => {
      const flags = (7 | (control(ptr) & 0x1000 ? 0x80000000 : 0x20000000)) >>> 0;
      assert.equal(api.set(temp, 1, flags, part(ptr, "owner"), part(ptr, "group"), part(ptr, "dacl"), null), 0);
    });
    security(source, 16, (ptr) => {
      assert.equal(api.set(temp, 1, 16, null, null, null, part(ptr, "sacl")), 0);
    });
  }
  function open(path, access, share = 7, creation = 3, directory = false) {
    assert(path.startsWith(fixture) || directory, "SPIKE_OPEN_SCOPE");
    const handle = api.open(path, access >>> 0, share, null, creation,
      0x00200000 | (directory ? 0x02000000 : 0), null);
    const error = api.error(); // immediately, before any other native call
    if (!handle || BigInt.asIntN(64, koffi.address(handle)) === -1n) return { error, handle: null };
    handles.set(handle, { path, id: null });
    openedCount++;
    return { error: 0, handle };
  }
  function mustOpen(...args) {
    const value = open(...args);
    assert.equal(value.error, 0, `SPIKE_OPEN_${value.error}`);
    return value.handle;
  }
  function close(handle) {
    assert(handles.has(handle), "SPIKE_HANDLE_OWNER");
    required(api.close(handle), "CLOSE");
    handles.delete(handle);
  }
  function inspect(handle, path, directory = false) {
    const bytes = Buffer.alloc(52), final = Buffer.alloc(8192);
    required(api.info(handle, bytes), "FILE_INFO");
    const attrs = bytes.readUInt32LE(0);
    assert.equal(attrs & 0x400, 0, "SPIKE_REPARSE");
    assert.equal(!!(attrs & 0x10), directory, "SPIKE_KIND");
    if (!directory) {
      assert.equal(bytes.readUInt32LE(40), 1, "SPIKE_LINKS");
      assert.equal(bytes.readUInt32LE(32), 0, "SPIKE_SIZE_HIGH");
      assert(bytes.readUInt32LE(36) <= 1024 * 1024, "SPIKE_SIZE_BOUND");
    }
    const length = api.final(handle, final, 4096, 0);
    assert(length > 0 && length < 4096, "SPIKE_FINAL_BOUND");
    assert.equal(normalize(final.toString("utf16le", 0, length * 2)), normalize(path), "SPIKE_FINAL_PATH");
    const id = bytes.subarray(28, 32).toString("hex") + bytes.subarray(44, 52).toString("hex");
    const record = handles.get(handle);
    if (record.id) assert.equal(record.id, id, "SPIKE_HANDLE_IDENTITY");
    record.id = id;
    return { id, attrs };
  }
  function read(handle) {
    required(api.seek(handle, 0n, null, 0), "SEEK");
    const bytes = Buffer.alloc(1024 * 1024 + 1), count = [0];
    required(api.read(handle, bytes, bytes.length, count, null), "READ");
    assert(count[0] <= 1024 * 1024, "SPIKE_READ_CAP");
    return Buffer.from(bytes.subarray(0, count[0]));
  }
  function create(path, bytes = ORIGINAL, share = 7) {
    const handle = mustOpen(path, ALL_FILE, share, 1);
    const count = [0];
    try {
      required(api.write(handle, bytes, bytes.length, count, null), "WRITE");
      assert.equal(count[0], bytes.length, "SPIKE_SHORT_WRITE");
      inspect(handle, path);
      return handle;
    } catch (error) { close(handle); throw error; }
  }
  function barrier(kind, source, moved) {
    const shared = new SharedArrayBuffer(24), a = new Int32Array(shared);
    const worker = new Worker(workerSource, { eval: true, workerData: { kind, source, moved, shared } });
    const finished = new Promise((resolve, reject) => {
      worker.once("error", reject);
      worker.once("exit", (code) => code === 0 ? resolve() : reject(new Error("SPIKE_WORKER_EXIT")));
    });
    // Register the rejection owner now, even if a later assertion aborts.
    finished.catch(() => {});
    workers.push({ worker, finished, a });
    if (!Atomics.load(a, 0)) Atomics.wait(a, 0, 0, 30000);
    assert.equal(Atomics.load(a, 0), 1, "SPIKE_WORKER_READY");
    return () => {
      Atomics.store(a, 1, 1); Atomics.notify(a, 1);
      if (!Atomics.load(a, 2)) Atomics.wait(a, 2, 0, 30000);
      assert.equal(Atomics.load(a, 2), 1, "SPIKE_WORKER_DONE");
      assert.equal(Atomics.load(a, 5), 0, "SPIKE_WORKER_HANDLE_CLOSE");
      return Atomics.load(a, 3);
    };
  }
  function chainFor(parent) {
    const paths = [];
    for (let path = parent; ; path = dirname(path)) {
      paths.unshift(path);
      if (path === parse(path).root) break;
    }
    const chain = [];
    try {
      for (const path of paths) {
        // Attribute-only handles do not establish delete-sharing exclusion.
        const handle = mustOpen(path, 0x01 | 0x20 | 0x80, 3, 3, true);
        chain.push({ handle, path, id: inspect(handle, path, true).id });
      }
      return chain;
    } catch (error) { for (const item of chain.reverse()) close(item.handle); throw error; }
  }
  function renameNew(handle, path) {
    const name = Buffer.from(path, "utf16le");
    assert(name.length > 0 && name.length <= 8192, "SPIKE_RENAME_BOUND");
    // Proven x64 FILE_RENAME_INFO class3: replace=false, RootDirectory=null.
    const buffer = Buffer.alloc(Math.max(24, 20 + name.length + 2));
    buffer.writeUInt32LE(name.length, 16);
    name.copy(buffer, 20);
    assert.equal(koffi.decode(buffer, 8, "void *"), null);
    return errorOf(api.rename(handle, 3, buffer, buffer.length));
  }
  function classify(error) {
    if (!error) return "REPLACED";
    if (error === 32 || error === 33) return "LOCKED";
    // FALSE never establishes no commit: preserve all artifacts for assessment.
    return "UNCERTAIN_PRESERVE";
  }
  function scenario(name, options = {}) {
    const directory = join(fixture, name);
    mkdirSync(directory);
    const targetPath = join(directory, "target.txt"), tempPath = join(directory, `.replace-${randomUUID()}.tmp`);
    const mockOriginalPath = join(directory, "mock-original.txt");
    let setup = create(targetPath);
    {
      from(options.deny === "protected"
        ? `D:P(D;;0x4;;;WD)(A;;FA;;;${sid})`
        : options.deny ? `D:AI(D;;0x4;;;WD)(A;ID;FA;;;${sid})`
          : `D:AI(A;ID;FA;;;${sid})`, (ptr) => {
        const flags = (4 | (control(ptr) & 0x1000 ? 0x80000000 : 0x20000000)) >>> 0;
        assert.equal(api.set(setup, 1, flags, null, null, part(ptr, "dacl"), null), 0);
      });
    }
    from("S:(ML;;NW;;;ME)", (ptr) => {
      assert.equal(api.set(setup, 1, 16, null, null, null, part(ptr, "sacl")), 0);
    });
    const initial = inspect(setup, targetPath);
    if (options.attribute === "readonly") required(api.attr(targetPath, 1), "READONLY");
    if (options.attribute === "sparse" || options.attribute === "compressed") {
      const input = options.attribute === "compressed" ? Buffer.from([1, 0]) : null;
      const code = options.attribute === "compressed" ? 0x9c040 : 0x900c4;
      const error = errorOf(api.ioctl(setup, code, input, input?.length ?? 0, null, 0, [0], null));
      if (error) { close(setup); return { supported: false, error }; }
    }
    close(setup); setup = null;
    if (options.attribute === "encrypted") {
      const error = errorOf(api.encrypt(targetPath));
      if (error) return { supported: false, error };
    }
    const chain = chainFor(directory);
    let source, temp, external;
    const item = {};
    const sentinel = join(directory, "sentinel.txt");
    writeFileSync(sentinel, "SENTINEL", { flag: "wx" });
    const trigger = options.race ? barrier(options.race === "parent" ? "parent" : "target",
      options.race === "parent" ? directory : targetPath,
      options.race === "parent" ? join(fixture, `${name}-moved`) : join(directory, "moved.txt")) : null;
    assert.equal(pathLocked, false, "SPIKE_PATH_LOCK_BUSY");
    pathLocked = true;
    try {
      if (options.locked) {
        external = mustOpen(targetPath, READ, 1);
        assert.equal(inspect(external, targetPath).id, initial.id, "SPIKE_EXTERNAL_IDENTITY");
      }
      const opened = open(targetPath, READ, 1);
      if (opened.error) return { status: classify(opened.error), error: opened.error, originalUnchanged: readFileSync(targetPath).equals(ORIGINAL) };
      source = opened.handle;
      const checked = inspect(source, targetPath);
      assert.equal(checked.id, initial.id, "SPIKE_INITIAL_IDENTITY");
      const original = read(source), expectedHash = digest(original);
      if (options.attribute) {
        const bit = { readonly: 1, sparse: 0x200, compressed: 0x800, encrypted: 0x4000 }[options.attribute];
        assert(checked.attrs & bit, "SPIKE_ACTUAL_ATTRIBUTE_REQUIRED");
        return { supported: true, attributeObserved: true,
          status: options.attribute === "encrypted" ? "ENCRYPTED_FILE" : "UNSUPPORTED_CHMOD",
          originalUnchanged: checked.id === initial.id && original.equals(ORIGINAL), tempCreated: existsSync(tempPath) };
      }
      const before = metadata(source), labelBefore = label(source);
      if (!result.fullSacl.readDWORD) {
        result.fullSacl.readDWORD = local((out) => api.get(source, 1, 8, null, null, null, null, out), (error) => error);
      }
      backups.save(targetPath, original);
      const backupPath = join(state, "backups", `${digest(targetPath)}.bak`);
      item.backupVerified = readFileSync(backupPath).equals(original);
      temp = create(tempPath, NEW, 1);
      const tempId = inspect(temp, tempPath).id;
      const defaults = metadata(temp).text;
      item.matchingDefaultOwnerGroupOnly = defaults.split("D:")[0] === before.text.split("D:")[0];
      assert(item.matchingDefaultOwnerGroupOnly, "SPIKE_DEFAULT_OWNERSHIP_MISMATCH");
      copyMetadata(source, temp);
      assert(JSON.stringify(metadata(temp)) === JSON.stringify(before), "SPIKE_COPY_METADATA");
      assert(label(temp) === labelBefore, "SPIKE_COPY_LABEL");
      assert.equal(inspect(temp, tempPath).id, tempId, "SPIKE_TEMP_IDENTITY");
      required(api.flush(temp), "FLUSH");
      item.flushed = true;
      if (options.race === "parent") item.workerError = trigger();
      if (options.race === "before") {
        close(source); source = null;
        item.workerError = trigger();
        source = mustOpen(targetPath, READ, 1);
      }
      // Final parent/target identity, path, attributes and content checks under the lock.
      for (const parent of chain) assert.equal(inspect(parent.handle, parent.path, true).id, parent.id);
      const final = inspect(source, targetPath);
      if (final.id !== initial.id || digest(read(source)) !== expectedHash) {
        return { status: "IDENTITY_MISMATCH", workerError: item.workerError,
          exchangedUnchanged: read(source).equals(Buffer.from("EXCHANGED")) };
      }
      assert.equal(final.attrs & (1 | 0x200 | 0x800 | 0x4000), 0, "SPIKE_FINAL_ATTRIBUTES");
      assert.equal(inspect(temp, tempPath).id, tempId, "SPIKE_FINAL_TEMP_IDENTITY");
      assert(read(temp).equals(NEW), "SPIKE_FINAL_TEMP_BYTES");
      // All verification/writing is done. Close exclusion handles then call immediately.
      close(temp); temp = null;
      close(source); source = null;
      // EXPERIMENT ONLY barrier widens precisely the unavoidable external name window.
      if (options.race === "after") item.workerError = trigger();
      let error;
      if (options.mockError) {
        // Mock namespace outcomes, NOT claimed to reproduce a particular native fault.
        renameSync(targetPath, mockOriginalPath);
        if (options.mockError === 1177) renameSync(tempPath, targetPath);
        error = options.mockError;
      } else {
        error = errorOf(api.replace(targetPath, tempPath, null, 0, null, null));
      }
      item.error = error;
      item.status = classify(error);
      if (options.mockError) {
        return { status: item.status, error, mockOnly: true, backupVerified: item.backupVerified,
          simulatedState: options.mockError === 1176 ? "TARGET_MOVED" : "REPLACEMENT_INSTALLED",
          artifactsPreserved: readFileSync(mockOriginalPath).equals(original) &&
            readFileSync(options.mockError === 1176 ? tempPath : targetPath).equals(NEW) &&
            readFileSync(backupPath).equals(original) };
      }
      if (error) {
        if (options.locked) return { status: item.status, error, originalUnchanged: readFileSync(targetPath).equals(ORIGINAL) };
        if (options.deny && error === 5) {
          const observed = mustOpen(targetPath, READ, 1);
          try {
            const append = open(targetPath, 4);
            if (append.handle) close(append.handle);
            return { status: "BLOCKED_PREINSTALLED_TEMP_APPEND_DENY", error, backupVerified: item.backupVerified,
              originalUnchanged: inspect(observed, targetPath).id === initial.id && read(observed).equals(ORIGINAL),
              originalMetadataUnchanged: JSON.stringify(metadata(observed)) === JSON.stringify(before),
              labelUnchanged: label(observed) === labelBefore,
              tempPreserved: existsSync(tempPath), appendError: append.error,
              flushed: item.flushed, matchingDefaultOwnerGroupOnly: item.matchingDefaultOwnerGroupOnly };
          } finally { close(observed); }
        }
        assert.fail(`SPIKE_REPLACE_${error}`);
      }
      const after = mustOpen(targetPath, READ, 1);
      try {
        const observed = inspect(after, targetPath);
        item.identityChanged = observed.id !== initial.id;
        item.identityIsTemp = observed.id === tempId;
        item.exactBytes = read(after).equals(NEW);
        item.metadataEqual = JSON.stringify(metadata(after)) === JSON.stringify(before);
        item.labelEqual = label(after) === labelBefore;
      } finally { close(after); }
      if (options.deny) {
        const append = open(targetPath, 4);
        item.appendError = append.error;
        if (append.handle) close(append.handle);
      }
      if (options.race === "parent") {
        item.workerAttempted = true;
        item.parentDeleteOpenError = Atomics.load(workers.at(-1).a, 4);
        item.sentinelUnchanged = readFileSync(sentinel, "utf8") === "SENTINEL";
      }
      if (options.race === "after") {
        item.status = "OBSERVED_RESIDUAL_OVERWRITE";
        item.originalRetained = readFileSync(join(directory, "moved.txt")).equals(ORIGINAL);
      }
      return item;
    } finally {
      for (const handle of [temp, source, external]) if (handle && handles.has(handle)) close(handle);
      for (const parent of chain.reverse()) close(parent.handle);
      pathLocked = false;
      if (options.attribute === "readonly") required(api.attr(targetPath, 0x80), "RESET_OWNED_READONLY");
    }
  }
  let sid, backups, state;
  try {
    const base = join(tmpdir(), "opencode");
    mkdirSync(base, { recursive: true });
    outer = mkdtempSync(join(base, "bfe-replacefile-spike-"));
    fixture = join(outer, `private-${randomUUID()}`);
    assert(!existsSync(fixture), "SPIKE_FIXTURE_COLLISION");
    ensurePrivateDirectory(fixture);
    const fixtureHandle = mustOpen(fixture, 0x20080, 3, 3, true);
    try {
      fixtureId = inspect(fixtureHandle, fixture, true).id;
      sid = security(fixtureHandle, 7, (ptr) => {
        const pointer = part(ptr, "owner"), length = api.sidLength(pointer);
        assert(length >= 8 && length <= 68, "SPIKE_SID_BOUND");
        const bytes = Buffer.from(koffi.view(pointer, length));
        assert.equal(length, 8 + bytes[1] * 4, "SPIKE_SID_SIZE");
        let authority = 0n;
        for (const byte of bytes.subarray(2, 8)) authority = (authority << 8n) | BigInt(byte);
        return `S-1-${authority}-${Array.from({ length: bytes[1] }, (_, i) => bytes.readUInt32LE(8 + i * 4)).join("-")}`;
      });
    } finally { close(fixtureHandle); }
    state = join(fixture, "state");
    ensurePrivateDirectory(state);
    backups = new FileSaveBackups({ stateDir: state });
    result.ordinary = scenario("ordinary");
    result.protectedDeny = scenario("protected-deny", { deny: "protected" });
    result.inheritedDeny = scenario("inherited-deny", { deny: "inherited" });
    for (const attribute of ["readonly", "sparse", "compressed", "encrypted"]) {
      result.attributes[attribute] = scenario(attribute, { attribute });
    }
    result.locked = scenario("locked", { locked: true });
    result.parentRace = scenario("parent-race", { race: "parent" });
    result.beforeCheck = scenario("before-check", { race: "before" });
    result.afterCheck = scenario("after-check", { race: "after" });
    for (const error of [1176, 1177]) result.partialFailures.push(scenario(`mock-${error}`, { mockError: error }));
    const directory = join(fixture, "create");
    mkdirSync(directory);
    const chain = chainFor(directory);
    const targetPath = join(directory, "new.txt");
    let temp;
    assert.equal(pathLocked, false, "SPIKE_CREATE_LOCK_BUSY");
    pathLocked = true;
    try {
      temp = create(join(directory, `.create-${randomUUID()}.tmp`), NEW, 1);
      required(api.flush(temp), "CREATE_FLUSH");
      const tempId = handles.get(temp).id;
      for (const parent of chain) assert.equal(inspect(parent.handle, parent.path, true).id, parent.id);
      const error = renameNew(temp, targetPath);
      close(temp); temp = null;
      const saved = mustOpen(targetPath, READ, 1);
      let savedId;
      try { savedId = inspect(saved, targetPath).id; }
      finally { close(saved); }
      temp = create(join(directory, `.collision-${randomUUID()}.tmp`), ORIGINAL, 1);
      required(api.flush(temp), "COLLISION_FLUSH");
      const collisionError = renameNew(temp, targetPath);
      const collisionTarget = mustOpen(targetPath, READ, 1);
      try {
        result.create = { error, collisionError, identityIsTemp: savedId === tempId,
          exactBytes: read(collisionTarget).equals(NEW),
          collisionUnchanged: read(collisionTarget).equals(NEW),
          collisionIdentityUnchanged: inspect(collisionTarget, targetPath).id === savedId };
      } finally { close(collisionTarget); }
    } finally {
      if (temp && handles.has(temp)) close(temp);
      for (const parent of chain.reverse()) close(parent.handle);
      pathLocked = false;
    }
  } finally {
    // Join/terminate workers before handles and synthetic-only teardown, even on failure.
    const failures = [];
    for (const record of workers) {
      try {
        if (!Atomics.load(record.a, 1)) await record.worker.terminate();
        else await record.finished;
      } catch {
        await record.worker.terminate();
        failures.push("WORKER");
      }
    }
    for (const handle of [...handles.keys()].reverse()) {
      try { close(handle); } catch { failures.push("CLOSE"); }
    }
    if (fixture && fixtureId && !handles.size && !allocations.size) {
      const handle = mustOpen(fixture, 0x80, 3, 3, true);
      try { assert.equal(inspect(handle, fixture, true).id, fixtureId, "SPIKE_CLEANUP_IDENTITY"); }
      finally { close(handle); }
      // Every descendant is synthetic, including exchanged/uncertain artifacts.
      for (const name of readdirSync(fixture)) {
        const path = join(fixture, name, "target.txt");
        if (name === "readonly" && existsSync(path)) required(api.attr(path, 0x80), "CLEANUP_READONLY");
      }
      rmSync(outer, { recursive: true });
    }
    assert.equal(failures.length, 0, "SPIKE_CLEANUP_FAILURE");
  }
  result.openHandlesAfterCleanup = handles.size;
  result.allocationsAfterCleanup = allocations.size;
  result.allocationsFreed = freed;
  result.identityTrackedNativeOpens = openedCount;
  result.workersAfterCleanup = 0;
  result.fixtureRemoved = !existsSync(outer);
  return result;
}
