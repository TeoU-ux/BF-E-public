import { lstatSync } from "node:fs";
import { dirname, parse, resolve } from "node:path";
import koffi from "koffi";

const OWNER_AND_DACL = 5; // OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION
const FILE_OBJECT = 1;
const SDDL_REVISION = 1;
const DIRECTORY = 0x10;
const REPARSE_POINT = 0x400;
const INVALID_ATTRIBUTES = 0xffff_ffff;

function aclError(): Error {
  return new Error("BF&E state requires a verified current-user-only Windows ACL.");
}

function loadAclApi() {
  if (process.platform !== "win32") throw aclError();
  const kernel = koffi.load("kernel32.dll");
  const advapi = koffi.load("advapi32.dll");
  const attributes = koffi.struct("BfeSecurityAttributes", {
    length: "uint32_t", descriptor: "void *", inheritHandle: "int",
  });
  return {
    getAttributes: kernel.func("uint32_t GetFileAttributesW(str16 path)"),
    getDriveType: kernel.func("uint32_t GetDriveTypeW(str16 root)"),
    createDirectory: kernel.func("int CreateDirectoryW(str16 path, BfeSecurityAttributes *attributes)"),
    attributesSize: koffi.sizeof(attributes),
    currentProcess: kernel.func("void *GetCurrentProcess()"),
    close: kernel.func("int CloseHandle(void *handle)"),
    free: kernel.func("void *LocalFree(void *memory)"),
    openToken: advapi.func("int OpenProcessToken(void *handle, uint32_t rights, _Out_ void **token)"),
    tokenInfo: advapi.func("int GetTokenInformation(void *token, uint32_t kind, void *buffer, uint32_t length, _Out_ uint32_t *needed)"),
    sidToString: advapi.func("int ConvertSidToStringSidW(void *sid, _Out_ void **text)"),
    readSecurity: advapi.func("uint32_t GetNamedSecurityInfoW(str16 path, uint32_t type, uint32_t info, void *owner, void *group, void *dacl, void *sacl, _Out_ void **descriptor)"),
    toSddl: advapi.func("int ConvertSecurityDescriptorToStringSecurityDescriptorW(void *descriptor, uint32_t revision, uint32_t info, _Out_ void **text, void *length)"),
    fromSddl: advapi.func("int ConvertStringSecurityDescriptorToSecurityDescriptorW(str16 text, uint32_t revision, _Out_ void **descriptor, void *size)"),
  };
}

let api: ReturnType<typeof loadAclApi> | undefined;
let userSid: string | undefined;

function currentSid(win: ReturnType<typeof loadAclApi>): string {
  if (userSid) return userSid;
  const token = [null];
  if (!win.openToken(win.currentProcess(), 8, token)) throw aclError(); // TOKEN_QUERY
  const text = [null];
  try {
    const needed = [0];
    win.tokenInfo(token[0], 1, null, 0, needed); // TokenUser
    if (needed[0] <= 0 || needed[0] > 1024) throw aclError();
    const info = Buffer.alloc(needed[0]);
    // TOKEN_USER starts with the SID pointer of its SID_AND_ATTRIBUTES member.
    if (!win.tokenInfo(token[0], 1, info, info.length, needed) ||
        !win.sidToString(koffi.decode(info, "void *"), text)) throw aclError();
    const sid = koffi.decode(text[0], "char16_t", -1) as string;
    if (!/^S-(?:\d+-)+\d+$/.test(sid)) throw aclError();
    userSid = sid;
    return sid;
  } finally {
    if (text[0]) win.free(text[0]);
    win.close(token[0]);
  }
}

function checkedPath(win: ReturnType<typeof loadAclApi>, input: string): string {
  const path = resolve(input);
  const root = parse(path).root;
  const segments = path.slice(root.length).split("\\");
  if (!/^[a-z]:\\$/i.test(root) || win.getDriveType(root) !== 3 || // DRIVE_FIXED
      segments.some((segment) => !segment || /[<>:"|?*\x00-\x1f]|[ .]$/.test(segment))) {
    throw aclError();
  }
  for (let parent = dirname(path); parent !== root; parent = dirname(parent)) {
    const attrs = win.getAttributes(parent);
    if (attrs === INVALID_ATTRIBUTES || !(attrs & DIRECTORY) || (attrs & REPARSE_POINT)) throw aclError();
  }
  return path;
}

function assertAcl(win: ReturnType<typeof loadAclApi>, path: string, directory: boolean): void {
  const attrs = win.getAttributes(path);
  if (attrs === INVALID_ATTRIBUTES || (attrs & REPARSE_POINT) || !!(attrs & DIRECTORY) !== directory) throw aclError();
  const descriptor = [null];
  const text = [null];
  try {
    if (win.readSecurity(path, FILE_OBJECT, OWNER_AND_DACL, null, null, null, null, descriptor) !== 0 ||
        !win.toSddl(descriptor[0], SDDL_REVISION, OWNER_AND_DACL, text, null)) throw aclError();
    const sddl = koffi.decode(text[0], "char16_t", -1);
    const sid = currentSid(win);
    // Compare canonical Windows SDDL: current owner, exactly one ordinary
    // Full Control ACE, protected directory ACL with inheritance for children.
    const accepted = directory
      ? ["P", "PAI"].map((flags) => `O:${sid}D:${flags}(A;OICI;FA;;;${sid})`)
      : ["", "AI", "P", "PAI"].flatMap((flags) =>
        ["", "ID"].map((inheritance) => `O:${sid}D:${flags}(A;${inheritance};FA;;;${sid})`));
    if (!accepted.includes(sddl)) throw aclError();
  } finally {
    if (text[0]) win.free(text[0]);
    if (descriptor[0]) win.free(descriptor[0]);
  }
}

/** Create a protected directory or verify it without altering existing permissions. */
export function ensurePrivateDirectory(input: string): void {
  const win = api ??= loadAclApi();
  const path = checkedPath(win, input);
  if (win.getAttributes(path) === INVALID_ATTRIBUTES) {
    const descriptor = [null];
    const sid = currentSid(win);
    if (!win.fromSddl(`O:${sid}D:P(A;OICI;FA;;;${sid})`, SDDL_REVISION, descriptor, null)) throw aclError();
    try {
      // Create with the protected DACL already in place, even under a shared parent.
      // Re-read the result below, including when another process created it first.
      win.createDirectory(path, { length: win.attributesSize, descriptor: descriptor[0], inheritHandle: 0 });
    } finally {
      win.free(descriptor[0]);
    }
  }
  assertAcl(win, path, true);
}

/** Verify ordinary, already-present files before loading secrets from them. */
export function assertPrivateFiles(paths: string[]): void {
  for (const input of paths) {
    const win = api ??= loadAclApi();
    const path = checkedPath(win, input);
    const entry = lstatSync(path);
    if (!entry.isFile() || entry.nlink !== 1) throw aclError();
    assertAcl(win, path, false);
  }
}
