// TEST ONLY: owns fresh private fixtures; no CLI, caller paths or recovery admission.
import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import {
  existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, renameSync,
  rmSync, statSync, writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, parse } from "node:path";
import koffi from "koffi";
import { AuditLog, AUDIT_FILES } from "../server/dist/audit-log.js";
import { SecurityStore, SECURITY_STORE_FILE } from "../server/dist/security-store.js";
import { ensurePrivateDirectory } from "../server/dist/windows-state-acl.js";

const digest = (bytes) => createHash("sha256").update(bytes).digest("hex");
const normalize = (path) => path.replace(/^\\\\\?\\/, "").replace(/\\$/, "").toLowerCase();

export function runAuditCoveragePreflightSpike() {
  assert.equal(arguments.length, 0, "SPIKE_NO_ARGUMENTS");
  assert.equal(process.platform, "win32", "SPIKE_WINDOWS_REQUIRED");
  assert.equal(process.arch, "x64", "SPIKE_X64_REQUIRED");
  assert.equal(koffi.version, "3.5.1", "SPIKE_KOFFI_VERSION");
  assert.equal(koffi.sizeof("void *"), 8, "SPIKE_POINTER_ABI");
  const kernel = koffi.load("kernel32.dll");
  const api = {
    open: kernel.func("void *CreateFileW(str16, uint32_t, uint32_t, void *, uint32_t, uint32_t, void *)"),
    error: kernel.func("uint32_t GetLastError()"),
    close: kernel.func("int CloseHandle(void *)"),
    info: kernel.func("int GetFileInformationByHandle(void *, void *)"),
    final: kernel.func("uint32_t GetFinalPathNameByHandleW(void *, void *, uint32_t, uint32_t)"),
    move: kernel.func("int MoveFileExW(str16, str16, uint32_t)"),
    remove: kernel.func("int DeleteFileW(str16)"),
    seek: kernel.func("int SetFilePointerEx(void *, int64_t, void *, uint32_t)"),
    read: kernel.func("int ReadFile(void *, void *, uint32_t, _Out_ uint32_t *, void *)"),
  };
  const handles = new Set(), pins = [], directoryPins = [];
  const result = {
    fileShareMode: 1, directoryShareMode: 3, handlesOpened: 0, handlesClosed: 0,
    fileFaults: [], directoryRenameErrors: [], sidecarsRefused: [],
    externalIdentityBinding: "NOT_IMPLEMENTED", writableOpenAttempted: false,
    prunedStartupAccepted: false, crashOrPowerLossQualified: false,
    limitations: [
      "Identity fixture is not authenticated external coverage proof; metadata equality only.",
      "JSONL fixture uses synthetic segment splitting, not threshold rotation or pruning.",
      "No pruned history, writable reopen, production integration or recovery bypass.",
      "Directory handles deny deletion, not creation of new directory entries.",
      "A journal can appear after the final check; repeated checks are not atomic admission.",
      "No preexisting hostile handles, mappings, crash or power-loss qualification.",
    ],
  };
  const base = join(tmpdir(), "opencode");
  mkdirSync(base, { recursive: true });
  const scratch = mkdtempSync(join(base, "bfe-coverage-preflight-"));
  const fixture = join(scratch, "private");
  const pepper = randomBytes(32);
  let liveStore;
  function required(ok, operation) {
    const error = ok ? 0 : api.error();
    assert.equal(error, 0, `SPIKE_${operation}_${error}`);
  }
  function open(path, access, share, directory = false) {
    const handle = api.open(path, access >>> 0, share, null, 3,
      0x00200000 | (directory ? 0x02000000 : 0), null);
    const error = api.error(); // Capture immediately, including failed opens.
    if (!handle || BigInt.asIntN(64, koffi.address(handle)) === -1n) return { error };
    handles.add(handle);
    result.handlesOpened++;
    return { handle, error: 0 };
  }
  function close(handle) {
    required(api.close(handle), "CLOSE");
    handles.delete(handle);
    result.handlesClosed++;
  }
  function inspect(handle, path, directory) {
    const info = Buffer.alloc(52), final = Buffer.alloc(8192);
    required(api.info(handle, info), "INFO");
    const attrs = info.readUInt32LE(0);
    assert.equal(attrs & 0x400, 0, "SPIKE_REPARSE");
    assert.equal(!!(attrs & 0x10), directory, "SPIKE_KIND");
    const length = api.final(handle, final, 4096, 0);
    const error = length ? 0 : api.error();
    assert.equal(error, 0, `SPIKE_FINAL_${error}`);
    assert(length > 0 && length < 4096, "SPIKE_FINAL_BOUND");
    assert.equal(normalize(final.toString("utf16le", 0, length * 2)), normalize(path), "SPIKE_FINAL_PATH");
    if (!directory) {
      assert.equal(info.readUInt32LE(40), 1, "SPIKE_HARDLINK");
      assert.equal(info.readUInt32LE(32), 0, "SPIKE_SIZE_HIGH");
      assert(info.readUInt32LE(36) <= 1024 * 1024, "SPIKE_SIZE_BOUND");
    }
    return {
      id: Buffer.concat([info.subarray(28, 32), info.subarray(44, 52)]).toString("hex"),
      size: info.readUInt32LE(36),
    };
  }
  function pin(path, directory = false) {
    const opened = open(path, directory ? 0x80 : 0x80000000, directory ? 3 : 1, directory);
    assert.equal(opened.error, 0, `SPIKE_PIN_${opened.error}`);
    const metadata = inspect(opened.handle, path, directory);
    const stat = statSync(path, { bigint: true });
    const record = { handle: opened.handle, path, directory, ...metadata, dev: stat.dev, ino: stat.ino };
    (directory ? directoryPins : pins).push(record);
  }
  function verifyPin(record) {
    const metadata = inspect(record.handle, record.path, record.directory);
    assert.equal(metadata.id, record.id, "SPIKE_RETAINED_ID");
    assert.equal(metadata.size, record.size, "SPIKE_RETAINED_SIZE");
    const stat = statSync(record.path, { bigint: true });
    assert(stat.dev === record.dev && stat.ino === record.ino, "SPIKE_STAT_ID");
    const reopened = open(record.path, record.directory ? 0x80 : 0x80000000,
      record.directory ? 3 : 1, record.directory);
    assert.equal(reopened.error, 0, `SPIKE_REOPEN_${reopened.error}`);
    try {
      assert.equal(inspect(reopened.handle, record.path, record.directory).id, record.id, "SPIKE_PATH_ID");
    } finally { close(reopened.handle); }
    if (!record.directory) {
      required(api.seek(record.handle, 0n, null, 0), "SEEK");
      const bytes = Buffer.alloc(record.size), count = [0];
      required(api.read(record.handle, bytes, bytes.length, count, null), "READ");
      assert.equal(count[0], record.size, "SPIKE_READ_SIZE");
      assert.equal(digest(bytes), digest(readFileSync(record.path)), "SPIKE_READ_MATCH");
    }
  }
  function inventory(path = fixture, prefix = "") {
    return readdirSync(path, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name)).flatMap((entry) => {
      const child = join(path, entry.name), name = `${prefix}${entry.name}`;
      if (entry.isDirectory()) return [[`${name}/`], ...inventory(child, `${name}/`)];
      assert(entry.isFile(), "SPIKE_INVENTORY_KIND");
      const stat = statSync(child, { bigint: true });
      return [[name, stat.dev, stat.ino, stat.size, stat.mtimeNs, stat.ctimeNs, digest(readFileSync(child))]];
    });
  }
  try {
    ensurePrivateDirectory(fixture);
    const stateDir = join(fixture, "state");
    ensurePrivateDirectory(stateDir);
    const opts = { stateDir, pepper };
    liveStore = SecurityStore.createFresh(opts);
    liveStore.execute({ type: "rights.advance" });
    const expectedMetadata = liveStore.snapshot().metadata;
    liveStore.close(); liveStore = undefined;
    const authority = join(stateDir, "authority"), dbPath = join(authority, SECURITY_STORE_FILE);
    const identityPath = join(fixture, "identity-fixture.json");
    // Not external proof: intentionally no new signing scheme or recovery authority.
    writeFileSync(identityPath, JSON.stringify(expectedMetadata), { flag: "wx" });
    const log = new AuditLog(opts);
    log.append({ type: "file.read", outcome: "ok" });
    log.recordExchangeDenial("direct", "credentials", 0);
    for (const name of ["audit.jsonl", "audit-unauth.jsonl"]) {
      renameSync(join(stateDir, name), join(stateDir, `${name}.1`));
    }
    log.append({ type: "file.read", outcome: "ok" });
    log.recordExchangeDenial("direct", "credentials", 60_000);
    const expectedNames = readdirSync(stateDir).sort();
    let exportCalls = 0;
    function noSidecars() {
      assert.deepEqual(readdirSync(authority).sort(), [SECURITY_STORE_FILE], "SPIKE_AUTHORITY_ENTRIES");
      assert.deepEqual(readdirSync(stateDir).sort(), expectedNames, "SPIKE_STATE_ENTRIES");
    }
    function verifiedReadOnlyExport() {
      noSidecars(); // Every entry check precedes the first SQLite API in this stage.
      for (const record of [...directoryPins, ...pins]) verifyPin(record);
      noSidecars();
      exportCalls++;
      const snapshot = SecurityStore.exportOfflineSnapshot(opts);
      try {
        const decoded = JSON.parse(Buffer.from(snapshot).toString("utf8"));
        const metadata = decoded.segments.at(-1).state.metadata;
        // The core authenticated all rows before this private-format fixture decode.
        assert(JSON.stringify(metadata) === JSON.stringify(expectedMetadata), "SPIKE_AUTHENTICATED_METADATA");
        assert(JSON.stringify(metadata) === readFileSync(identityPath, "utf8"), "SPIKE_IDENTITY_FIXTURE_MATCH");
        return true;
      } finally { snapshot.fill(0); }
    }
    for (const suffix of ["-journal", "-wal", "-shm"]) {
      const sidecar = `${dbPath}${suffix}`;
      writeFileSync(sidecar, "synthetic-sidecar", { flag: "wx" });
      const before = inventory();
      assert.throws(verifiedReadOnlyExport, /SPIKE_AUTHORITY_ENTRIES/);
      assert.deepEqual(inventory(), before, "SPIKE_SIDECAR_UNCHANGED");
      result.sidecarsRefused.push(suffix);
      rmSync(sidecar);
    }
    result.preexistingSidecarExportCalls = exportCalls;
    const parents = new Set();
    for (const start of [authority, dirname(identityPath)]) {
      for (let path = start; ; path = dirname(path)) {
        parents.add(path);
        if (path === parse(path).root) break;
      }
    }
    // Ancestor handles are read-only and deny DELETE, not WRITE/new entries.
    for (const path of [...parents].sort((a, b) => a.length - b.length)) pin(path, true);
    for (const path of [dbPath, ...AUDIT_FILES.filter((name) => existsSync(join(stateDir, name)))
      .map((name) => join(stateDir, name)), identityPath]) pin(path);
    result.pinnedFiles = pins.length;
    result.pinnedDirectories = directoryPins.length;
    const before = inventory();
    result.authenticatedMetadataMatches = verifiedReadOnlyExport();
    result.coreExport = "PASS";
    const chain = new AuditLog(opts).verifyChain();
    assert.equal(chain.ok, true, "SPIKE_AUDIT_VERIFY");
    result.auditCount = chain.count;
    assert.deepEqual(inventory(), before, "SPIKE_EXPORT_WROTE_FILES");
    result.noFileChanges = true;
    result.identityAndReadsStable = true;
    // Deterministic barrier: all faults below occur after strict/core verification,
    // while the same native pins remain held. Same process = ordinary same SID.
    for (const [index, record] of pins.entries()) {
      for (const [operation, access] of [["write", 0x40000000], ["growth", 4], ["delete-open", 0x10000]]) {
        const attempt = open(record.path, access, 7);
        if (attempt.handle) close(attempt.handle);
        result.fileFaults.push({ file: index, operation, error: attempt.error });
        assert([5, 32].includes(attempt.error), "SPIKE_MUTATION_OPEN_NOT_BLOCKED");
      }
      for (const operation of ["rename", "delete"]) {
        const ok = operation === "rename"
          ? api.move(record.path, `${record.path}.moved`, 0) : api.remove(record.path);
        const error = ok ? 0 : api.error();
        result.fileFaults.push({ file: index, operation, error });
        assert([5, 32].includes(error), "SPIKE_MUTATION_NOT_BLOCKED");
      }
      verifyPin(record);
    }
    // Only owned fixture directories are mutation targets, never ancestor paths.
    for (const path of [authority, stateDir, fixture]) {
      const ok = api.move(path, `${path}.moved`, 0);
      const error = ok ? 0 : api.error();
      result.directoryRenameErrors.push(error);
      assert([5, 32].includes(error), "SPIKE_DIRECTORY_RENAME_NOT_BLOCKED");
    }
    assert.deepEqual(inventory(), before, "SPIKE_FAULTS_WROTE_FILES");
    const lateJournal = `${dbPath}-journal`;
    writeFileSync(lateJournal, "synthetic-late-journal", { flag: "wx" });
    result.journalCreatedWhilePinned = existsSync(lateJournal);
    const lateBefore = inventory(), callsBefore = exportCalls;
    assert.throws(verifiedReadOnlyExport, /SPIKE_AUTHORITY_ENTRIES/);
    result.lateJournalRefused = true;
    result.lateJournalExportCalls = exportCalls - callsBefore;
    assert.deepEqual(inventory(), lateBefore, "SPIKE_LATE_JOURNAL_CHANGED");
    result.lateJournalUnchanged = true;
  } finally {
    let closeFailed = false;
    try { liveStore?.close(); } catch { closeFailed = true; }
    for (const handle of [...handles].reverse()) {
      try { close(handle); } catch { closeFailed = true; }
    }
    pepper.fill(0);
    assert.equal(closeFailed, false, "SPIKE_CLOSE_FAILED_FIXTURE_RETAINED");
    rmSync(scratch, { recursive: true, force: true });
    result.fixtureRemoved = !existsSync(scratch);
  }
  return result;
}
