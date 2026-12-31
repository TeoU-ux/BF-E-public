// Scratch-only metadata qualification, not a save implementation or arbitrary-path API.
import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import koffi from "koffi";

const OWNER_GROUP_DACL = 7;
const LABEL = 16;
const PROTECTED_DACL = 0x80000000;
const UNPROTECTED_DACL = 0x20000000;

/** Decode copied ACL bytes only; fuzz input never crosses the FFI boundary. */
export function decodeSpikeAcl(buffer) {
  assert(Buffer.isBuffer(buffer) && buffer.length >= 8 && buffer.length <= 65535, "SPIKE_ACL_SIZE");
  assert([2, 4].includes(buffer[0]), "SPIKE_ACL_REVISION");
  assert.equal(buffer.readUInt16LE(2), buffer.length, "SPIKE_ACL_DECLARED_SIZE");
  const count = buffer.readUInt16LE(4);
  const aces = [];
  let offset = 8;
  for (let i = 0; i < count; i++) {
    assert(offset + 8 <= buffer.length, "SPIKE_ACL_ACE_HEADER");
    const type = buffer[offset];
    const size = buffer.readUInt16LE(offset + 2);
    // This bounded experiment supports ordinary Allow/Deny ACEs, not arbitrary ACLs.
    assert(type === 0 || type === 1, "SPIKE_ACL_ACE_TYPE");
    assert(size >= 16 && size % 4 === 0 && offset + size <= buffer.length, "SPIKE_ACL_ACE_SIZE");
    const sid = buffer.subarray(offset + 8, offset + size);
    assert(sid[0] === 1 && sid[1] <= 15 && sid.length === 8 + sid[1] * 4, "SPIKE_ACL_SID");
    aces.push({
      type, flags: buffer[offset + 1], mask: buffer.readUInt32LE(offset + 4), sid: sid.toString("hex"),
    });
    offset += size;
  }
  // ACL capacity may include unused bytes; they are not ACEs or semantic evidence.
  return aces;
}

export function runWindowsSaveSecuritySpike() {
  assert.equal(arguments.length, 0, "SPIKE_NO_ARGUMENTS");
  assert.equal(process.platform, "win32", "SPIKE_WINDOWS_REQUIRED");
  assert.equal(process.arch, "x64", "SPIKE_X64_REQUIRED");
  assert.equal(koffi.version, "3.5.1", "SPIKE_KOFFI_VERSION");
  assert.equal(koffi.sizeof("void *"), 8, "SPIKE_POINTER_ABI");
  const kernel = koffi.load("kernel32.dll");
  const advapi = koffi.load("advapi32.dll");
  const api = {
    create: kernel.func("void *CreateFileW(str16, uint32_t, uint32_t, void *, uint32_t, uint32_t, void *)"),
    close: kernel.func("int CloseHandle(void *)"),
    free: kernel.func("void *LocalFree(void *)"),
    localSize: kernel.func("size_t LocalSize(void *)"),
    error: kernel.func("uint32_t GetLastError()"),
    info: kernel.func("int GetFileInformationByHandle(void *, void *)"),
    write: kernel.func("int WriteFile(void *, void *, uint32_t, _Out_ uint32_t *, void *)"),
    read: kernel.func("int ReadFile(void *, void *, uint32_t, _Out_ uint32_t *, void *)"),
    seek: kernel.func("int SetFilePointerEx(void *, int64_t, void *, uint32_t)"),
    flush: kernel.func("int FlushFileBuffers(void *)"),
    rename: kernel.func("int SetFileInformationByHandle(void *, int, void *, uint32_t)"),
    process: kernel.func("void *GetCurrentProcess()"),
    token: advapi.func("int OpenProcessToken(void *, uint32_t, _Out_ void **)"),
    tokenInfo: advapi.func("int GetTokenInformation(void *, uint32_t, void *, uint32_t, _Out_ uint32_t *)"),
    sidString: advapi.func("int ConvertSidToStringSidW(void *, _Out_ void **)"),
    sidLength: advapi.func("uint32_t GetLengthSid(void *)"),
    get: advapi.func("uint32_t GetSecurityInfo(void *, uint32_t, uint32_t, void *, void *, void *, void *, _Out_ void **)"),
    set: advapi.func("uint32_t SetSecurityInfo(void *, uint32_t, uint32_t, void *, void *, void *, void *)"),
    fromSddl: advapi.func("int ConvertStringSecurityDescriptorToSecurityDescriptorW(str16, uint32_t, _Out_ void **, void *)"),
    toSddl: advapi.func("int ConvertSecurityDescriptorToStringSecurityDescriptorW(void *, uint32_t, uint32_t, _Out_ void **, _Out_ uint32_t *)"),
    length: advapi.func("uint32_t GetSecurityDescriptorLength(void *)"),
    control: advapi.func("int GetSecurityDescriptorControl(void *, _Out_ uint16_t *, _Out_ uint32_t *)"),
    dacl: advapi.func("int GetSecurityDescriptorDacl(void *, _Out_ int *, _Out_ void **, _Out_ int *)"),
    sacl: advapi.func("int GetSecurityDescriptorSacl(void *, _Out_ int *, _Out_ void **, _Out_ int *)"),
    owner: advapi.func("int GetSecurityDescriptorOwner(void *, _Out_ void **, _Out_ int *)"),
    group: advapi.func("int GetSecurityDescriptorGroup(void *, _Out_ void **, _Out_ int *)"),
  };
  const handles = new Set();
  const allocations = new Set();
  let allocationsFreed = 0;
  let fixture;
  const result = {
    platform: "win32-x64", koffiVersion: koffi.version,
    completeSecurityDescriptorPreservation: false,
    writeCommitSafetyProven: false,
    decision: "DACL_LABEL_FIXTURES_DEFAULT_OWNERSHIP_ONLY",
    limitations: [
      "Matching default owner/group remained unchanged; transfer between differing owners/groups was not tested.",
      "No privilege enabling/elevation; full SACL, resource attributes and other SD policy are unqualified.",
      "Only ordinary Allow/Deny DACLs with the observed controls and explicit medium integrity label were compared.",
      "Absolute same-parent replacement is a diagnostic control, not a path-lock/race or power-loss proof.",
      "Observed held-target rename error 5 required closing the source handle for the diagnostic replacement.",
      "No EFS, sparse, compression, read-only or production write qualification.",
    ],
  };
  function boolError(ok) { return ok ? 0 : api.error(); }
  function requireBool(ok, operation) {
    const error = boolError(ok);
    assert.equal(error, 0, `SPIKE_${operation}_${error}`);
  }
  function close(handle) {
    assert(handles.has(handle), "SPIKE_HANDLE_NOT_OWNED");
    requireBool(api.close(handle), "CLOSE");
    handles.delete(handle);
  }
  // Each LocalAlloc output has one lexical owner, including partial-failure outputs.
  function output(invoke, callback) {
    const pointer = [null];
    try {
      const code = invoke(pointer);
      if (pointer[0]) {
        const address = koffi.address(pointer[0]);
        assert(!allocations.has(address), "SPIKE_ALLOCATION_ALREADY_OWNED");
        allocations.add(address);
      }
      return callback(code, pointer[0]);
    } finally {
      if (pointer[0]) {
        assert(allocations.has(koffi.address(pointer[0])), "SPIKE_ALLOCATION_NOT_OWNED");
        assert.equal(api.free(pointer[0]), null, "SPIKE_LOCAL_FREE");
        allocations.delete(koffi.address(pointer[0]));
        allocationsFreed++;
      }
    }
  }
  function withSddl(text, callback) {
    assert(text.length <= 32768, "SPIKE_SDDL_INPUT_BOUND");
    return output((ptr) => boolError(api.fromSddl(text, 1, ptr, null)), (error, ptr) => {
      assert.equal(error, 0, `SPIKE_FROM_SDDL_${error}`);
      return callback(ptr);
    });
  }
  function sddl(ptr, mask) {
    const length = [0];
    return output((text) => boolError(api.toSddl(ptr, 1, mask, text, length)), (error, text) => {
      assert.equal(error, 0, `SPIKE_TO_SDDL_${error}`);
      assert(text && length[0] <= 32768, "SPIKE_SDDL_OUTPUT_BOUND");
      const capacity = Number(api.localSize(text));
      assert(capacity >= 2 && capacity <= 65536 && capacity % 2 === 0, "SPIKE_SDDL_ALLOCATION_BOUND");
      const bytes = Buffer.from(koffi.view(text, capacity));
      // Bound the terminator scan by the actual LocalAlloc allocation, not -1.
      let end = 0;
      while (end < bytes.length && bytes.readUInt16LE(end) !== 0) end += 2;
      assert(end < bytes.length, "SPIKE_SDDL_TERMINATOR");
      return bytes.toString("utf16le", 0, end);
    });
  }
  function withSecurity(handle, mask, callback) {
    return output((ptr) => api.get(handle, 1, mask, null, null, null, null, ptr), (code, ptr) => {
      // Get/SetSecurityInfo return DWORD errors directly, never BOOL/GetLastError.
      if (code !== 0) return { readDWORD: code, supported: false };
      assert(ptr && api.length(ptr) >= 20 && api.length(ptr) <= 262144, "SPIKE_DESCRIPTOR_BOUND");
      return { readDWORD: code, supported: true, value: callback(ptr) };
    });
  }
  function requiredSecurity(handle, mask, callback) {
    const value = withSecurity(handle, mask, callback);
    assert.equal(value.readDWORD, 0, `SPIKE_GET_SECURITY_${value.readDWORD}`);
    return value.value;
  }
  function aclParts(ptr, kind = "dacl") {
    const present = [0], acl = [null], defaulted = [0];
    requireBool(api[kind](ptr, present, acl, defaulted), `INSPECT_${kind}`);
    return { present: !!present[0], pointer: acl[0], defaulted: !!defaulted[0] };
  }
  function sidPart(ptr, kind) {
    const sid = [null], defaulted = [0];
    requireBool(api[kind](ptr, sid, defaulted), `INSPECT_${kind}`);
    return { pointer: sid[0], defaulted: !!defaulted[0] };
  }
  function sidBytes(ptr) {
    assert(ptr, "SPIKE_SID_REQUIRED");
    const length = api.sidLength(ptr);
    assert(length >= 8 && length <= 68, "SPIKE_SID_BOUND");
    return Buffer.from(koffi.view(ptr, length)).toString("hex");
  }
  function inspect(ptr) {
    const flags = [0], revision = [0];
    requireBool(api.control(ptr, flags, revision), "CONTROL");
    const owner = sidPart(ptr, "owner"), group = sidPart(ptr, "group");
    const dacl = aclParts(ptr);
    let aces = null;
    if (dacl.present && dacl.pointer) {
      const header = Buffer.from(koffi.view(dacl.pointer, 8));
      const size = header.readUInt16LE(2);
      assert(size >= 8 && size <= 65535, "SPIKE_ACL_NATIVE_BOUND");
      aces = decodeSpikeAcl(Buffer.from(koffi.view(dacl.pointer, size)));
    }
    return {
      sddl: sddl(ptr, OWNER_GROUP_DACL), control: flags[0], revision: revision[0],
      protected: !!(flags[0] & 0x1000),
      owner: owner.pointer ? sidBytes(owner.pointer) : null, ownerDefaulted: owner.defaulted,
      group: group.pointer ? sidBytes(group.pointer) : null, groupDefaulted: group.defaulted,
      dacl: {
        present: dacl.present, nullAcl: dacl.present && !dacl.pointer,
        defaulted: dacl.defaulted, aceCount: aces?.length ?? null, aces,
      },
    };
  }
  function setDacl(handle, ptr) {
    const dacl = aclParts(ptr);
    assert(dacl.present && dacl.pointer, "SPIKE_COPY_REQUIRES_NON_NULL_DACL");
    const flags = [0], revision = [0];
    requireBool(api.control(ptr, flags, revision), "SET_CONTROL");
    return api.set(handle, 1, (4 | (flags[0] & 0x1000 ? PROTECTED_DACL : UNPROTECTED_DACL)) >>> 0,
      null, null, dacl.pointer, null);
  }
  function applyDacl(handle, text) {
    const code = withSddl(text, (ptr) => setDacl(handle, ptr));
    assert.equal(code, 0, `SPIKE_FIXTURE_DACL_${code}`);
  }
  function open(path, access, creation = 3, directory = false, share = 7) {
    const handle = api.create(path, access >>> 0, share, null, creation,
      0x00200000 | (directory ? 0x02000000 : 0), null);
    const error = api.error();
    if (!handle || BigInt.asIntN(64, koffi.address(handle)) === -1n) return { error, handle: null };
    handles.add(handle);
    return { error: 0, handle };
  }
  function requiredOpen(path, access, creation = 3, directory = false, share = 7) {
    const opened = open(path, access, creation, directory, share);
    assert.equal(opened.error, 0, `SPIKE_OPEN_${opened.error}`);
    return opened.handle;
  }
  function identity(handle) {
    const info = Buffer.alloc(52);
    requireBool(api.info(handle, info), "FILE_INFO");
    assert.equal(info.readUInt32LE(0) & 0x400, 0, "SPIKE_REPARSE");
    if (!(info.readUInt32LE(0) & 0x10)) assert.equal(info.readUInt32LE(40), 1, "SPIKE_LINKS");
    return info.subarray(28, 32).toString("hex") + info.subarray(44, 52).toString("hex");
  }
  function textFile(path, text) {
    // Setup handle is acquired before the Deny; later opens exercise its enforcement.
    const handle = requiredOpen(path, 0xc00f0000, 1);
    const bytes = Buffer.from(text), written = [0];
    requireBool(api.write(handle, bytes, bytes.length, written, null), "WRITE");
    assert.equal(written[0], bytes.length, "SPIKE_SHORT_WRITE");
    identity(handle);
    return handle;
  }
  function readHandle(handle) {
    requireBool(api.seek(handle, 0n, null, 0), "SEEK");
    const bytes = Buffer.alloc(32), count = [0];
    requireBool(api.read(handle, bytes, bytes.length, count, null), "READ");
    assert(count[0] <= bytes.length, "SPIKE_READ_BOUND");
    return bytes.toString("utf8", 0, count[0]);
  }
  try {
    const token = [null];
    requireBool(api.token(api.process(), 8, token), "TOKEN_QUERY");
    handles.add(token[0]);
    let sid;
    try {
      const needed = [0];
      api.tokenInfo(token[0], 1, null, 0, needed);
      assert(needed[0] > 0 && needed[0] <= 65536, "SPIKE_TOKEN_BOUND");
      const bytes = Buffer.alloc(needed[0]);
      requireBool(api.tokenInfo(token[0], 1, bytes, bytes.length, needed), "TOKEN_INFO");
      const pointer = koffi.decode(bytes, "void *");
      // SID text has a fixed format and a native-SID-derived bounded length.
      const sidLength = api.sidLength(pointer);
      assert(sidLength >= 8 && sidLength <= 68, "SPIKE_TOKEN_SID_BOUND");
      sid = output((out) => boolError(api.sidString(pointer, out)), (error, out) => {
        assert.equal(error, 0, `SPIKE_SID_STRING_${error}`);
        const count = (sidLength - 8) / 4;
        // Derive exact length from trusted SID bytes, avoiding an unbounded native string scan.
        const raw = Buffer.from(koffi.view(pointer, sidLength));
        let authority = 0n;
        for (const byte of raw.subarray(2, 8)) authority = (authority << 8n) | BigInt(byte);
        const parts = Array.from({ length: count }, (_, i) => raw.readUInt32LE(8 + i * 4));
        const expected = `S-1-${authority}-${parts.join("-")}`;
        assert(expected.length <= 184, "SPIKE_SID_TEXT_BOUND");
        const text = Buffer.from(koffi.view(out, (expected.length + 1) * 2)).toString("utf16le");
        assert.equal(text, `${expected}\0`, "SPIKE_SID_TEXT");
        return expected;
      });
    } finally { close(token[0]); }
    const base = join(tmpdir(), "opencode");
    mkdirSync(base, { recursive: true });
    fixture = mkdtempSync(join(base, "bfe-save-security-spike-"));
    const parent = requiredOpen(fixture, 0x60000, 3, true);
    applyDacl(parent, `D:P(A;OICI;FA;;;${sid})`);
    result.privateParent = requiredSecurity(parent, 7, inspect).protected;
    close(parent);
    result.descriptorKinds = {};
    for (const [name, text] of [
      ["absent", ""], ["null", "D:NO_ACCESS_CONTROL"], ["empty", "D:P"],
    ]) {
      result.descriptorKinds[name] = withSddl(`O:${sid}G:${sid}${text}`, (ptr) => {
        const value = inspect(ptr).dacl;
        return { present: value.present, nullAcl: value.nullAcl, aceCount: value.aceCount };
      });
    }
    for (const name of ["protected", "inherited"]) {
      const path = join(fixture, `${name}.txt`), tempPath = join(fixture, `${name}-temp.txt`);
      let original = textFile(path, "ORIGINAL");
      const temp = textFile(tempPath, "REPLACEMENT");
      try {
        applyDacl(original, name === "protected"
          ? `D:P(D;;0x4;;;WD)(A;;FA;;;${sid})`
          : `D:AI(D;;0x4;;;WD)(A;ID;FA;;;${sid})`);
        // Explicit readable non-default policy fixture; no SeSecurityPrivilege is enabled.
        const labelSet = withSddl("S:(ML;;NW;;;ME)", (ptr) =>
          api.set(original, 1, LABEL, null, null, null, aclParts(ptr, "sacl").pointer));
        assert.equal(labelSet, 0, `SPIKE_FIXTURE_LABEL_${labelSet}`);
        // Finish fixture setup before taking the read-only, delete-shared source handle.
        close(original);
        original = requiredOpen(path, 0x80000000, 3, false, 5);
        const sourceId = identity(original), tempId = identity(temp);
        const item = {};
        item.source = requiredSecurity(original, 7, inspect);
        item.fullSacl = withSecurity(original, 8, (ptr) => sddl(ptr, 8));
        // Embedded owner/group/ACL pointers stay live inside this descriptor's owner scope.
        item.copyDWORD = requiredSecurity(original, 7, (ptr) => {
          const owner = sidPart(ptr, "owner"), group = sidPart(ptr, "group"), dacl = aclParts(ptr);
          assert(dacl.present && dacl.pointer, "SPIKE_COPY_REQUIRES_NON_NULL_DACL");
          const protection = item.source.protected ? PROTECTED_DACL : UNPROTECTED_DACL;
          return api.set(temp, 1, (7 | protection) >>> 0, owner.pointer, group.pointer, dacl.pointer, null);
        });
        assert.equal(item.copyDWORD, 0, `SPIKE_COPY_${item.copyDWORD}`);
        const label = withSecurity(original, LABEL, (ptr) => ({
          sddl: sddl(ptr, LABEL),
          copyDWORD: api.set(temp, 1, LABEL, null, null, null, aclParts(ptr, "sacl").pointer),
        }));
        assert.equal(label.readDWORD, 0, `SPIKE_LABEL_READ_${label.readDWORD}`);
        item.label = { readDWORD: label.readDWORD, ...label.value };
        assert.equal(item.label.copyDWORD, 0, `SPIKE_LABEL_COPY_${item.label.copyDWORD}`);
        item.flushError = boolError(api.flush(temp));
        assert.equal(item.flushError, 0, `SPIKE_FLUSH_${item.flushError}`);
        item.afterFlush = requiredSecurity(temp, 7, inspect);
        item.label.afterFlush = requiredSecurity(temp, LABEL, (ptr) => sddl(ptr, LABEL));
        // Diagnostic absolute-name control only: no RootDirectory or race-safety claim.
        const target = Buffer.from(path, "utf16le");
        assert(target.length <= 8192, "SPIKE_RENAME_BOUND");
        const rename = Buffer.alloc(Math.max(24, 20 + target.length + 2));
        rename[0] = 1;
        rename.writeUInt32LE(target.length, 16);
        target.copy(rename, 20);
        item.originalAfterCopy = requiredSecurity(original, 7, inspect);
        item.sourceIdentityUnchanged = identity(original) === sourceId;
        item.originalHandleBytes = readHandle(original);
        item.heldTargetRenameError = boolError(api.rename(temp, 3, rename, rename.length));
        item.renameError = item.heldTargetRenameError;
        if (item.renameError === 5) {
          // Diagnostic only: this loses target exclusion; never use as a production fallback.
          close(original);
          original = null;
          item.renameError = boolError(api.rename(temp, 3, rename, rename.length));
        }
        assert.equal(item.renameError, 0, `SPIKE_RENAME_${name}_${item.renameError}`);
        const replacement = requiredOpen(path, 0x20000 | 1);
        try {
          item.afterRename = requiredSecurity(replacement, 7, inspect);
          item.label.afterRename = requiredSecurity(replacement, LABEL, (ptr) => sddl(ptr, LABEL));
          item.replacementIdentityIsTemp = identity(replacement) === tempId;
        } finally { close(replacement); }
        item.replacementBytes = readFileSync(path, "utf8");
        for (const [key, access] of [["denyAppendError", 4], ["readDataError", 1]]) {
          const check = open(path, access);
          item[key] = check.error;
          if (check.handle) close(check.handle);
        }
        result[name] = item;
      } finally {
        close(temp);
        if (original && handles.has(original)) close(original);
      }
    }
  } finally {
    const errors = [];
    for (const handle of [...handles].reverse()) {
      try { close(handle); } catch { errors.push("SPIKE_CLEANUP_CLOSE"); }
    }
    // A Deny for append only never denies READ_CONTROL, WRITE_DAC or DELETE.
    if (fixture && !handles.size && !allocations.size) rmSync(fixture, { recursive: true });
    assert.equal(errors.length, 0, "SPIKE_CLEANUP_FAILED");
  }
  result.openHandlesAfterCleanup = handles.size;
  result.allocationsAfterCleanup = allocations.size;
  result.allocationsFreed = allocationsFreed;
  result.fixtureRemoved = !existsSync(fixture);
  return result;
}
