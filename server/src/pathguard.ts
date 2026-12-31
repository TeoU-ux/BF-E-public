import { existsSync, realpathSync, unlinkSync } from "node:fs";
import { basename, dirname, join, relative, resolve, sep } from "node:path";
import { homedir } from "node:os";
import { fileURLToPath } from "node:url";
import { createHash, randomUUID } from "node:crypto";
import koffi from "koffi";

/**
 * PathGuard — the filesystem security pipeline (docs/SECURITY.md §4).
 *
 * Validate requested and final segments; read and enumerate by verified handle.
 */
export class PathGuardError extends Error {
  constructor(
    message: string,
    public readonly code: string,
    public readonly statusCode: number = 403,
  ) {
    super(message);
    this.name = "PathGuardError";
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

export interface RootConfig {
  id: string;
  label: string;
  canonicalPath: string;
  writable: boolean;
  identity: string;
}

type RootCandidate = Pick<RootConfig, "canonicalPath" | "label" | "identity">;

export interface ResolvedPath {
  segments: string[];
  absolutePath: string;
  canonicalPath: string;
}

const RESERVED_NAMES = new Set([
  "CON", "PRN", "AUX", "NUL",
  "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
  "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
]);

const DENIED_SEGMENTS = new Set([
  ".git", ".ssh", ".gnupg", ".aws", ".azure", ".kube", "node_modules",
  ".npmrc", ".netrc", "_netrc", ".pypirc", "authorized_keys",
]);

const DENIED_PREFIXES = [".env"];
const DENIED_SUBSTRINGS = ["id_rsa", "id_ed25519", "id_ecdsa", "id_dsa", "credentials"];
const DENIED_SUFFIXES = [".pem", ".key", ".ppk", ".p12", ".pfx", ".kdbx", ".env"];
const DENIED_SEQUENCES: string[][] = [
  [".config", "gh"],
  [".docker", "config.json"],
  [".git", "hooks"],
  ["chrome", "user data"],
  ["edge", "user data"],
  ["firefox", "profiles"],
];

function isDeniedSegment(segment: string): boolean {
  const lower = segment.toLowerCase();
  if (DENIED_SEGMENTS.has(lower)) return true;
  if (DENIED_PREFIXES.some((p) => lower.startsWith(p))) return true;
  if (DENIED_SUBSTRINGS.some((s) => lower.includes(s))) return true;
  if (DENIED_SUFFIXES.some((s) => lower.endsWith(s))) return true;
  return false;
}

function assertNotDenied(segments: string[]): void {
  for (const segment of segments) {
    if (isDeniedSegment(segment)) {
      throw new PathGuardError("Forbidden", "FORBIDDEN", 403);
    }
  }
  const lowered = segments.map((s) => s.toLowerCase());
  for (const sequence of DENIED_SEQUENCES) {
    for (let i = 0; i + sequence.length <= lowered.length; i++) {
      if (sequence.every((seg, j) => lowered[i + j] === seg)) {
        throw new PathGuardError("Forbidden", "FORBIDDEN", 403);
      }
    }
  }
}

/** Split + schema-validate a client-supplied relative path. Throws PathGuardError. */
export function splitRequestedPath(rel: string): string[] {
  if (typeof rel !== "string") {
    throw new PathGuardError("path must be a string", "VALIDATION", 400);
  }
  if (rel === "") return [];
  if (rel.includes("\\") || rel.includes("\0") || /[\u0000-\u001f\u007f]/.test(rel)) {
    throw new PathGuardError("Forbidden", "FORBIDDEN", 403);
  }
  if (rel.startsWith("/") || /^[a-zA-Z]:/.test(rel)) {
    throw new PathGuardError("Forbidden", "FORBIDDEN", 403);
  }
  const segments = rel.split("/");
  for (const segment of segments) {
    if (
      segment === "" ||
      segment === "." ||
      segment === ".." ||
      segment !== segment.trim() ||
      segment.endsWith(".") ||
      segment.includes(":") ||
      /~\d/.test(segment) ||
      RESERVED_NAMES.has(segment.split(".")[0]!.toUpperCase())
    ) {
      throw new PathGuardError("Forbidden", "FORBIDDEN", 403);
    }
  }
  return segments;
}

function canonicalize(p: string): string {
  try {
    return realpathSync.native(p);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
    const parent = dirname(p);
    if (parent === p) throw new PathGuardError("Forbidden", "FORBIDDEN", 403);
    return join(canonicalize(parent), basename(p));
  }
}

function isWithin(child: string, parent: string): boolean {
  const c = resolve(child).toLowerCase();
  const par = resolve(parent).toLowerCase();
  return c === par || c.startsWith(par.endsWith(sep) ? par : par + sep);
}

function overlaps(a: string, b: string): boolean {
  return isWithin(a, b) || isWithin(b, a);
}

function sanitizeLabel(label: string): string {
  return label
    .replace(/[\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069\ufeff]/g, "")
    .slice(0, 64)
    .trim();
}

function defaultProtectedDirs(): string[] {
  const home = homedir();
  const local = process.env.LOCALAPPDATA || join(home, "AppData", "Local");
  const roaming = process.env.APPDATA || join(home, "AppData", "Roaming");
  return [
    realpathSync.native(fileURLToPath(new URL("../../", import.meta.url))),
    join(home, ".bfe"),
    join(local, "BF&E"),
    join(home, ".ssh"),
    join(home, ".gnupg"),
    join(roaming, "gnupg"),
    join(home, ".aws"),
    join(home, ".azure"),
    join(home, ".kube"),
    join(home, ".docker"),
    join(home, ".config", "gh"),
    join(local, "Google", "Chrome", "User Data"),
    join(local, "Microsoft", "Edge", "User Data"),
    join(roaming, "Mozilla", "Firefox", "Profiles"),
    join(local, "Mozilla", "Firefox", "Profiles"),
  ];
}

/**
 * Win32 handle verification (Step 4 spike proven 2026-12-18 via koffi
 * CreateFileW by path — no CRT fd conversion): open by handle, inspect
 * BY_HANDLE_FILE_INFORMATION (link count, attributes, size), resolve
 * GetFinalPathNameByHandleW, and ReadFile through the same handle.
 * Fails closed if koffi/Win32 is unavailable.
 */
interface Win32Api {
  createFileW: (...args: unknown[]) => unknown;
  getFinalPathNameByHandleW: (...args: unknown[]) => number;
  getFileInformationByHandle: (...args: unknown[]) => number;
  getFileInformationByHandleEx: (...args: unknown[]) => number;
  getDriveTypeW: (...args: unknown[]) => number;
  queryDosDeviceW: (...args: unknown[]) => number;
  readFile: (...args: unknown[]) => number;
  writeFile: (...args: unknown[]) => number;
  flushFileBuffers: (...args: unknown[]) => number;
  setEndOfFile: (...args: unknown[]) => number;
  setFilePointerEx: (...args: unknown[]) => number;
  moveFileExW: (...args: unknown[]) => number;
  closeHandle: (...args: unknown[]) => number;
  getLastError: () => number;
}

let cachedWin32: Win32Api | null = null;

function loadWin32(): Win32Api {
  if (cachedWin32) return cachedWin32;
  if (process.platform !== "win32") {
    throw new PathGuardError("handle verification unavailable", "INTERNAL", 500);
  }
  let kernel32: ReturnType<typeof koffi.load>;
  try {
    kernel32 = koffi.load("kernel32.dll");
  } catch {
    throw new PathGuardError("handle verification unavailable", "INTERNAL", 500);
  }
  cachedWin32 = {
    createFileW: kernel32.func(
      "void *CreateFileW(uint16_t *lpFileName, uint32_t dwDesiredAccess, uint32_t dwShareMode, void *lpSecurityAttributes, uint32_t dwCreationDisposition, uint32_t dwFlagsAndAttributes, void *hTemplateFile)",
    ) as unknown as Win32Api["createFileW"],
    getFinalPathNameByHandleW: kernel32.func(
      "uint32_t GetFinalPathNameByHandleW(void *hFile, uint16_t *lpszFilePath, uint32_t cchBufferLength, uint32_t dwFlags)",
    ) as unknown as Win32Api["getFinalPathNameByHandleW"],
    getFileInformationByHandle: kernel32.func(
      "int GetFileInformationByHandle(void *hFile, void *lpFileInformation)",
    ) as unknown as Win32Api["getFileInformationByHandle"],
    getFileInformationByHandleEx: kernel32.func(
      "int GetFileInformationByHandleEx(void *hFile, int infoClass, void *info, uint32_t size)",
    ) as unknown as Win32Api["getFileInformationByHandleEx"],
    getDriveTypeW: kernel32.func(
      "uint32_t GetDriveTypeW(uint16_t *rootPath)",
    ) as unknown as Win32Api["getDriveTypeW"],
    queryDosDeviceW: kernel32.func(
      "uint32_t QueryDosDeviceW(uint16_t *deviceName, uint16_t *targetPath, uint32_t maxChars)",
    ) as unknown as Win32Api["queryDosDeviceW"],
    readFile: kernel32.func(
      "int ReadFile(void *hFile, void *lpBuffer, uint32_t nNumberOfBytesToRead, uint32_t *lpNumberOfBytesRead, void *lpOverlapped)",
    ) as unknown as Win32Api["readFile"],
    writeFile: kernel32.func(
      "int WriteFile(void *hFile, void *lpBuffer, uint32_t nNumberOfBytesToWrite, uint32_t *lpNumberOfBytesWritten, void *lpOverlapped)",
    ) as unknown as Win32Api["writeFile"],
    flushFileBuffers: kernel32.func(
      "int FlushFileBuffers(void *hFile)",
    ) as unknown as Win32Api["flushFileBuffers"],
    setEndOfFile: kernel32.func(
      "int SetEndOfFile(void *hFile)",
    ) as unknown as Win32Api["setEndOfFile"],
    setFilePointerEx: kernel32.func(
      "int SetFilePointerEx(void *hFile, int64_t lDistanceToMove, void *lpNewFilePointer, uint32_t dwMoveMethod)",
    ) as unknown as Win32Api["setFilePointerEx"],
    moveFileExW: kernel32.func(
      "int MoveFileExW(uint16_t *lpExistingFileName, uint16_t *lpNewFileName, uint32_t dwFlags)",
    ) as unknown as Win32Api["moveFileExW"],
    closeHandle: kernel32.func(
      "int CloseHandle(void *hObject)",
    ) as unknown as Win32Api["closeHandle"],
    getLastError: kernel32.func("uint32_t GetLastError()") as unknown as Win32Api["getLastError"],
  };
  return cachedWin32;
}

function fileTimeToDate(buf: Buffer, offset: number): Date {
  const hundredNs = buf.readBigUInt64LE(offset);
  const unixMs = Number(hundredNs / 10000n) - 11_644_473_600_000;
  return new Date(Math.max(0, unixMs));
}

const WIN_FILE_ATTRIBUTE_REPARSE_POINT = 0x400;
const WIN_FILE_ATTRIBUTE_DIRECTORY = 0x10;
const VIEW_CAP_BYTES = 5 * 1024 * 1024;
const FINAL_PATH_CHARS = 4096;
const FILE_READ_ATTRIBUTES = 0x80;
const FILE_LIST_DIRECTORY = 0x01;
const FILE_TRAVERSE = 0x20;
const OPEN_EXISTING = 3;
const SHARE_READ_ONLY = 0x01;
const SHARE_READ_WRITE = 0x03;
const FILE_FULL_DIRECTORY_INFO = 14;
const FILE_FULL_DIRECTORY_RESTART_INFO = 15;
const FILE_ID_INFO = 18;
const ERROR_NO_MORE_FILES = 18;
const MAX_LIST_VISITED = 10_000;
const MAX_LIST_TIME_MS = 2_000;

function sha256Hex(data: Buffer | string): string {
  return createHash("sha256").update(data).digest("hex");
}

function isInvalidHandle(rawHandle: unknown): boolean {
  const handleNum =
    typeof rawHandle === "bigint" ? rawHandle : BigInt((rawHandle as number) ?? 0);
  return handleNum === 0n || BigInt.asIntN(64, handleNum) === -1n;
}

function openWin32(
  api: Win32Api,
  path: string,
  desiredAccess: number,
  creationDisposition: number,
  shareMode: number,
): unknown {
  if (path.length >= FINAL_PATH_CHARS) throw new PathGuardError("Forbidden", "FORBIDDEN", 403);
  const pathBuf = Buffer.from(`${path}\0`, "utf16le");
  const rawHandle = api.createFileW(
    pathBuf,
    desiredAccess,
    shareMode,
    null,
    creationDisposition,
    0x02000000 | 0x00200000, // FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT
    null,
  );
  if (isInvalidHandle(rawHandle)) {
    const err = api.getLastError();
    if (err === 2 || err === 3) throw new PathGuardError("not found", "NOT_FOUND", 404);
    if (err === 32 || err === 33) throw new PathGuardError("locked", "LOCKED", 409);
    if (err === 80 || err === 183) throw new PathGuardError("already exists", "CREATE_EXISTS", 409);
    throw new PathGuardError("Forbidden", "FORBIDDEN", 403);
  }
  return rawHandle;
}

function inspectHandle(
  api: Win32Api,
  rawHandle: unknown,
  allowDirectory = false,
) {
  const info = Buffer.alloc(52);
  if (api.getFileInformationByHandle(rawHandle, info) === 0) {
    throw new PathGuardError("Forbidden", "FORBIDDEN", 403);
  }
  const attributes = info.readUInt32LE(0);
  if ((attributes & WIN_FILE_ATTRIBUTE_REPARSE_POINT) !== 0) {
    throw new PathGuardError("Forbidden", "FORBIDDEN", 403);
  }
  const directory = (attributes & WIN_FILE_ATTRIBUTE_DIRECTORY) !== 0;
  if (directory && !allowDirectory) {
    throw new PathGuardError("not a file", "VALIDATION", 400);
  }
  const linkCount = info.readUInt32LE(40);
  if (!directory && linkCount > 1) {
    throw new PathGuardError("Forbidden", "LINK_DENIED", 403);
  }
  // BY_HANDLE_FILE_INFORMATION: nFileSizeHigh@32, nFileSizeLow@36
  const size = info.readUInt32LE(36) + info.readUInt32LE(32) * 2 ** 32;
  // Raw last write FILETIME, volume serial, size, link count and file ID.
  return { attributes, size, modifiedAt: fileTimeToDate(info, 20), linkCount, stamp: info.toString("hex", 20) };
}

function finalPathOfHandle(api: Win32Api, rawHandle: unknown, volumeFormat = 0): string {
  const finalBuf = Buffer.alloc(FINAL_PATH_CHARS * 2);
  const written = api.getFinalPathNameByHandleW(rawHandle, finalBuf, FINAL_PATH_CHARS, volumeFormat);
  // An insufficient buffer returns the required length, including the terminator.
  if (written === 0 || written >= FINAL_PATH_CHARS) {
    throw new PathGuardError("Forbidden", "FORBIDDEN", 403);
  }
  const path = finalBuf.toString("utf16le", 0, written * 2);
  if (path.includes("\0") || (volumeFormat === 0 && !/^\\\\\?\\[A-Za-z]:\\/.test(path))) {
    throw new PathGuardError("Forbidden", "FORBIDDEN", 403);
  }
  return path.slice(4);
}

function assertLocalDrive(api: Win32Api, path: string): void {
  if (!/^[a-zA-Z]:\\/.test(path)) throw new PathGuardError("Forbidden", "FORBIDDEN", 403);
  const drive = path.slice(0, 2);
  const driveType = api.getDriveTypeW(Buffer.from(`${drive}\\\0`, "utf16le"));
  const target = Buffer.alloc(FINAL_PATH_CHARS * 2);
  const written = api.queryDosDeviceW(Buffer.from(`${drive}\0`, "utf16le"), target, FINAL_PATH_CHARS);
  // Only accept directly mapped fixed or removable disk volumes; SUBST names an alias path.
  if ((driveType !== 2 && driveType !== 3) || written === 0 ||
      !/^\\Device\\HarddiskVolume\d+$/i.test(target.toString("utf16le", 0, written * 2).split("\0")[0]!)) {
    throw new PathGuardError("Forbidden", "FORBIDDEN", 403);
  }
}

function handleIdentity(api: Win32Api, handle: unknown): string {
  const volumeFormatGuid = 1;
  const volume = /^Volume\{([a-f\d-]{36})\}\\/i.exec(finalPathOfHandle(api, handle, volumeFormatGuid));
  // FILE_ID_INFO: 64-bit volume serial followed by a 128-bit file ID.
  const info = Buffer.alloc(24);
  if (!volume || api.getFileInformationByHandleEx(handle, FILE_ID_INFO, info, info.length) === 0 ||
      info.subarray(8).every((byte) => byte === 0)) {
    throw new PathGuardError("identity unavailable", "FORBIDDEN", 403);
  }
  return `${volume[1]!.toLowerCase()}:${info.toString("hex")}`;
}

function assertFinalWithinRoot(root: RootConfig, canonicalNow: string): void {
  if (!isWithin(canonicalNow, root.canonicalPath)) {
    throw new PathGuardError("Forbidden", "FORBIDDEN", 403);
  }
  assertNotDenied(splitRequestedPath(relative(root.canonicalPath, canonicalNow).split(sep).join("/")));
}

function verifiedInfo(api: Win32Api, handle: unknown, root: RootConfig, path: string) {
  const info = inspectHandle(api, handle, true);
  const canonicalPath = finalPathOfHandle(api, handle);
  assertFinalWithinRoot(root, canonicalPath);
  if (canonicalPath.toLowerCase() !== path.toLowerCase()) {
    throw new PathGuardError("Forbidden", "FORBIDDEN", 403);
  }
  return { ...info, canonicalPath, directory: (info.attributes & WIN_FILE_ATTRIBUTE_DIRECTORY) !== 0 };
}

/** Keep intermediate directory handles open with traversal access and no FILE_SHARE_DELETE. */
function openVerifiedPath(
  root: RootConfig,
  segments: string[],
  access: number,
  requireRoot = false,
  leafSharing = SHARE_READ_WRITE,
) {
  const api = loadWin32();
  const handles: unknown[] = [];
  const close = () => {
    for (const handle of handles.reverse()) api.closeHandle(handle);
  };
  let path = root.canonicalPath;
  try {
    for (let i = 0; ; i++) {
      const last = i === segments.length;
      // Attribute-only opens do not participate in the ordinary sharing checks.
      const desiredAccess = (last ? access : FILE_READ_ATTRIBUTES) | (i === 0 || !last ? FILE_TRAVERSE : 0);
      const handle = openWin32(api, path, desiredAccess, OPEN_EXISTING, last ? leafSharing : SHARE_READ_WRITE);
      handles.push(handle);
      const info = verifiedInfo(api, handle, root, path);
      if (i === 0 && (!info.directory || handleIdentity(api, handle) !== root.identity)) {
        throw new PathGuardError("Forbidden", "FORBIDDEN", 403);
      }
      if (last) return { api, handle, info, close };
      if (!info.directory) throw new PathGuardError("not a directory", "VALIDATION", 400);
      path = join(path, segments[i]!);
    }
  } catch (error) {
    const rootMissing = handles.length === 0 && error instanceof PathGuardError && error.code === "NOT_FOUND";
    close();
    if (requireRoot && rootMissing) throw new PathGuardError("Forbidden", "FORBIDDEN", 403);
    throw error;
  }
}

function withVerifiedPath<T>(
  root: RootConfig,
  segments: string[],
  access: number,
  use: (api: Win32Api, handle: unknown, info: ReturnType<typeof verifiedInfo>) => T,
): T {
  const opened = openVerifiedPath(root, segments, access);
  try {
    return use(opened.api, opened.handle, opened.info);
  } finally {
    opened.close();
  }
}

function assertSize(size: number, maxBytes: number): void {
  if (size > maxBytes) throw new PathGuardError("file too large", "TOO_LARGE", 413);
}

/** Decode one FILE_FULL_DIR_INFO buffer lazily; native ownership and budgets stay with the caller. */
export function* decodeDirectoryInformation(buffer: Buffer): Generator<{ name: string; attributes: number }> {
  const nameOffset = 68; // FIELD_OFFSET(FILE_FULL_DIR_INFO, FileName)
  for (let offset = 0; ; ) {
    if (offset > buffer.length - nameOffset) {
      throw new PathGuardError("invalid directory information", "INTERNAL", 500);
    }
    const next = buffer.readUInt32LE(offset);
    const attributes = buffer.readUInt32LE(offset + 56);
    const nameBytes = buffer.readUInt32LE(offset + 60);
    const nameStart = offset + nameOffset;
    const nameEnd = nameStart + nameBytes;
    if (
      nameBytes === 0 || nameBytes % 2 !== 0 || nameEnd > buffer.length ||
      (next !== 0 && (next % 8 !== 0 || offset + next < nameEnd || offset + next > buffer.length - nameOffset))
    ) {
      throw new PathGuardError("invalid directory information", "INTERNAL", 500);
    }
    yield { name: buffer.toString("utf16le", nameStart, nameEnd), attributes };
    if (next === 0) break;
    offset += next;
  }
}

function* enumerateDirectory(
  api: Win32Api,
  handle: unknown,
  canRead = () => true,
): Generator<{ name: string; attributes: number }> {
  const buffer = Buffer.alloc(16 * 1024);
  let infoClass = FILE_FULL_DIRECTORY_RESTART_INFO;
  while (canRead()) {
    buffer.fill(0);
    if (api.getFileInformationByHandleEx(handle, infoClass, buffer, buffer.length) === 0) {
      if (api.getLastError() === ERROR_NO_MORE_FILES) return;
      throw new PathGuardError("directory enumeration failed", "INTERNAL", 500);
    }
    infoClass = FILE_FULL_DIRECTORY_INFO;
    const records = decodeDirectoryInformation(buffer);
    while (canRead()) {
      const record = records.next();
      if (record.done) break;
      if (record.value.name !== "." && record.value.name !== "..") yield record.value;
    }
  }
}

function compareEntryNames(a: { name: string }, b: { name: string }): number {
  return a.name < b.name ? -1 : a.name > b.name ? 1 : 0;
}

function allowedEntrySegments(parent: string[], name: string): string[] | undefined {
  if (name.includes("/")) return undefined;
  const segments = [...parent, name];
  try {
    assertNotDenied(splitRequestedPath(segments.join("/")));
    return segments;
  } catch (error) {
    if (!(error instanceof PathGuardError) || error.statusCode >= 500) throw error;
    return undefined;
  }
}

function visibleEntry(verify: () => ReturnType<typeof verifiedInfo>) {
  try {
    return verify();
  } catch (error) {
    if (!(error instanceof PathGuardError) || error.statusCode >= 500) throw error;
    return undefined;
  }
}

function verifyChild(api: Win32Api, root: RootConfig, path: string) {
  const child = openWin32(api, path, FILE_READ_ATTRIBUTES, OPEN_EXISTING, SHARE_READ_WRITE);
  try {
    return verifiedInfo(api, child, root, path);
  } finally {
    api.closeHandle(child);
  }
}

function readAllFromHandle(api: Win32Api, rawHandle: unknown, maxBytes = VIEW_CAP_BYTES): Buffer {
  const chunks: Buffer[] = [];
  const chunk = Buffer.alloc(64 * 1024);
  const readCount = Buffer.alloc(4);
  let total = 0;
  while (total < maxBytes) {
    const remaining = Math.min(chunk.length, maxBytes - total);
    if (api.readFile(rawHandle, chunk, remaining, readCount, null) === 0) {
      throw new PathGuardError("Forbidden", "FORBIDDEN", 403);
    }
    const n = readCount.readUInt32LE(0);
    if (n === 0) break;
    total += n;
    assertSize(total, maxBytes);
    chunks.push(Buffer.from(chunk.subarray(0, n)));
  }
  const { size } = inspectHandle(api, rawHandle);
  assertSize(size, maxBytes);
  if (total !== size) throw new PathGuardError("file changed while reading", "LOCKED", 409);
  return Buffer.concat(chunks, total);
}

function writeAllToHandle(api: Win32Api, rawHandle: unknown, content: Buffer): void {
  const writtenCount = Buffer.alloc(4);
  let offset = 0;
  while (offset < content.length) {
    const slice = content.subarray(offset, offset + 1024 * 1024);
    if (api.writeFile(rawHandle, slice, slice.length, writtenCount, null) === 0) {
      throw new PathGuardError("Forbidden", "FORBIDDEN", 403);
    }
    const n = writtenCount.readUInt32LE(0);
    if (n === 0) throw new PathGuardError("Forbidden", "FORBIDDEN", 403);
    offset += n;
  }
}

function seekHandleToStart(api: Win32Api, rawHandle: unknown): void {
  // FILE_BEGIN = 0; distance 0 as int64_t.
  if (api.setFilePointerEx(rawHandle, BigInt(0), null, 0) === 0) {
    throw new PathGuardError("Forbidden", "FORBIDDEN", 403);
  }
}

export class PathGuard {
  #roots: RootConfig[] = [];
  #protectedDirs: string[];

  constructor(opts?: { protectedDirs?: string[] }) {
    this.#protectedDirs = [...defaultProtectedDirs(), ...(opts?.protectedDirs ?? [])]
      .flatMap((dir) => [resolve(dir), canonicalize(resolve(dir))]);
  }

  /** Validate a candidate root without registering it (preview flow). */
  previewRoot(input: { path: string; label: string }): RootCandidate {
    return this.#validateCandidate(input);
  }

  listRoots(): RootConfig[] {
    return this.#roots.map((r) => ({ ...r }));
  }

  registerRoot(
    input: { path: string; label: string; writable?: boolean; id?: string; expected?: RootCandidate },
    beforePublish?: (root: RootConfig) => void,
  ): RootConfig {
    const candidate = this.#validateCandidate(input);
    if ((input.id && !input.expected) || (input.expected &&
        (input.expected.identity !== candidate.identity ||
         input.expected.canonicalPath.toLowerCase() !== candidate.canonicalPath.toLowerCase()))) {
      throw new PathGuardError("root identity changed; preview and approve again", "FORBIDDEN", 403);
    }
    const root: RootConfig = {
      ...candidate,
      id: input.id ?? randomUUID(),
      writable: input.writable ?? false,
    };
    beforePublish?.(root);
    this.#roots.push(root);
    return { ...root };
  }

  #validateCandidate(input: { path: string; label: string }): RootCandidate {
    if (/^[/\\]{2}|^[a-zA-Z]:(?![/\\])/.test(input.path) || input.path.includes("\0")) {
      throw new PathGuardError("Forbidden", "FORBIDDEN", 403);
    }
    const rawPath = resolve(input.path);
    if (rawPath.slice(2).includes(":")) {
      throw new PathGuardError("Forbidden", "FORBIDDEN", 403);
    }
    const label = sanitizeLabel(input.label);
    if (label.length === 0 || /[/\\]/.test(label) || /^[a-zA-Z]:/.test(label)) {
      throw new PathGuardError("invalid root label", "VALIDATION", 400);
    }
    const api = loadWin32();
    assertLocalDrive(api, rawPath);
    const handle = openWin32(api, rawPath, FILE_READ_ATTRIBUTES | FILE_TRAVERSE, OPEN_EXISTING, SHARE_READ_WRITE);
    let canonicalPath: string;
    let identity: string;
    try {
      if ((inspectHandle(api, handle, true).attributes & WIN_FILE_ATTRIBUTE_DIRECTORY) === 0) {
        throw new PathGuardError("root must be a directory", "VALIDATION", 400);
      }
      canonicalPath = finalPathOfHandle(api, handle);
      assertLocalDrive(api, canonicalPath);
      identity = handleIdentity(api, handle);
    } finally {
      api.closeHandle(handle);
    }
    for (const existing of this.#roots) {
      if (overlaps(canonicalPath, existing.canonicalPath)) {
        throw new PathGuardError("root overlaps an existing root", "ROOT_OVERLAP", 409);
      }
    }
    for (const protectedDir of this.#protectedDirs) {
      if (overlaps(canonicalPath, protectedDir) || overlaps(rawPath, protectedDir)) {
        throw new PathGuardError("Forbidden", "FORBIDDEN", 403);
      }
    }
    return { canonicalPath, label, identity };
  }

  resolveWithinRoot(root: RootConfig, relPath: string): ResolvedPath {
    const segments = splitRequestedPath(relPath);
    assertNotDenied(segments);
    const absolutePath = join(root.canonicalPath, ...segments);
    try {
      const canonicalPath = withVerifiedPath(root, segments, FILE_READ_ATTRIBUTES, (_api, _handle, info) => info.canonicalPath);
      return { segments, absolutePath, canonicalPath };
    } catch (error) {
      // Creation accepts missing paths only after checking all existing components.
      if (!(error instanceof PathGuardError) || error.code !== "NOT_FOUND") throw error;
      return { segments, absolutePath, canonicalPath: absolutePath };
    }
  }

  openVerifiedRead(
    root: RootConfig,
    relPath: string,
    maxBytes = VIEW_CAP_BYTES,
  ): { content: Buffer; canonicalPath: string; size: number; modifiedAt: Date } {
    const segments = splitRequestedPath(relPath);
    assertNotDenied(segments);
    if (!Number.isSafeInteger(maxBytes) || maxBytes < 0) {
      throw new PathGuardError("invalid byte limit", "VALIDATION", 400);
    }
    const limit = Math.min(maxBytes, VIEW_CAP_BYTES);
    const GENERIC_READ = 0x80000000;
    return withVerifiedPath(root, segments, GENERIC_READ, (api, handle, info) => {
      if (info.directory) throw new PathGuardError("not a file", "VALIDATION", 400);
      assertSize(info.size, limit);
      const content = readAllFromHandle(api, handle, limit);
      if (content.length !== info.size) throw new PathGuardError("file changed while reading", "LOCKED", 409);
      return { content, canonicalPath: info.canonicalPath, size: info.size, modifiedAt: info.modifiedAt };
    });
  }

  /** Synchronous snapshot only. The restrictive handle must close before a separate replacement. */
  withVerifiedUpdateSource<T>(
    root: RootConfig, relPath: string, limit: number,
    inspect: (source: { content: Buffer; canonicalPath: string; sourceId: string }) => T,
  ): T {
    if (!root.writable || !Number.isSafeInteger(limit) || limit < 1 || limit > 1_048_576) {
      throw new PathGuardError("Forbidden", "FORBIDDEN", 403);
    }
    const segments = splitRequestedPath(relPath);
    assertNotDenied(segments);
    const opened = openVerifiedPath(root, segments, 0x80000000, true, SHARE_READ_ONLY);
    try {
      const { api, handle, info } = opened;
      if (info.directory || info.linkCount !== 1) throw new PathGuardError("Forbidden", "FORBIDDEN", 403);
      if (info.attributes & 0x4000) throw new PathGuardError("Encrypted file", "ENCRYPTED_FILE", 403);
      if (info.attributes & 1) throw new PathGuardError("Read only", "READ_ONLY", 403);
      // Permit only ordinary archive, normal and not-content-indexed files.
      if (info.attributes & ~(0x20 | 0x80 | 0x2000)) {
        throw new PathGuardError("Unsupported attributes", "UNSUPPORTED_CHMOD", 403);
      }
      assertSize(info.size, limit);
      const sourceId = sha256Hex(handleIdentity(api, handle));
      const content = readAllFromHandle(api, handle, limit);
      const after = verifiedInfo(api, handle, root, info.canonicalPath);
      if (info.stamp !== after.stamp || info.attributes !== after.attributes || content.length !== info.size) {
        throw new PathGuardError("File changed", "CONFLICT", 409);
      }
      return inspect({ content, canonicalPath: info.canonicalPath, sourceId });
    } finally { opened.close(); }
  }

  /**
   * Handle-verified write (SECURITY §4.1.5 / §6.3, scoped per task):
   * existing files are overwritten in place through the verified handle
   * (read-hash check → WriteFile → SetEndOfFile if shrinking → Flush →
   * re-verify handle final path + re-read hash); new files are written to a
   * CREATE_NEW temp in the same directory through its handle, verified,
   * then renamed over the target with MoveFileExW. Content is never
   * written to the target path directly. Fails closed off Windows via
   * loadWin32(), matching openVerifiedRead.
   * Residual (documented, out of scope here): a junction swap of the
   * target/parent between handle verification and MoveFileExW in the
   * create branch, and a file created at the target between the
   * existence check and the rename, are not eliminated — SECURITY §4.1.5's
   * handle-relative rename / ReplaceFileW + per-path lock is the Step 4/12
   * completion for those windows.
   */
  writeVerified(
    root: RootConfig,
    relPath: string,
    content: Buffer,
    opts?: { expectedHash?: string },
  ): { hash: string; size: number; modifiedAt: Date } {
    if (!Buffer.isBuffer(content)) {
      throw new PathGuardError("content must be a Buffer", "VALIDATION", 400);
    }
    const resolved = this.resolveWithinRoot(root, relPath);
    return withVerifiedPath(root, [], FILE_READ_ATTRIBUTES, () => this.#writeVerified(root, relPath, resolved, content, opts));
  }

  #writeVerified(
    root: RootConfig,
    relPath: string,
    resolved: ResolvedPath,
    content: Buffer,
    opts?: { expectedHash?: string },
  ): { hash: string; size: number; modifiedAt: Date } {
    const api = loadWin32();
    const GENERIC_READ = 0x80000000;
    const GENERIC_WRITE = 0x40000000;
    const SHARE_READ = 0x00000001;
    const SHARE_WRITE = 0x00000002;
    const SHARE_DELETE = 0x00000004;
    const CREATE_NEW = 1;
    const OPEN_EXISTING = 3;
    const newHash = sha256Hex(content);

    if (existsSync(resolved.absolutePath)) {
      const rawHandle = openWin32(
        api,
        resolved.absolutePath,
        GENERIC_READ | GENERIC_WRITE,
        OPEN_EXISTING,
        SHARE_READ | SHARE_WRITE | SHARE_DELETE,
      );
      try {
        const before = inspectHandle(api, rawHandle);
        assertFinalWithinRoot(root, finalPathOfHandle(api, rawHandle));

        const current = readAllFromHandle(api, rawHandle);
        if (opts?.expectedHash != null && sha256Hex(current) !== opts.expectedHash.toLowerCase()) {
          throw new PathGuardError("stale", "STALE", 409);
        }

        seekHandleToStart(api, rawHandle);
        writeAllToHandle(api, rawHandle, content);
        if (content.length < before.size && api.setEndOfFile(rawHandle) === 0) {
          throw new PathGuardError("Forbidden", "FORBIDDEN", 403);
        }
        if (api.flushFileBuffers(rawHandle) === 0) {
          throw new PathGuardError("Forbidden", "FORBIDDEN", 403);
        }

        const after = inspectHandle(api, rawHandle);
        assertFinalWithinRoot(root, finalPathOfHandle(api, rawHandle));
        if (after.size !== content.length) {
          throw new PathGuardError("write verification failed", "INTERNAL", 500);
        }
        seekHandleToStart(api, rawHandle);
        const reread = readAllFromHandle(api, rawHandle);
        if (reread.length !== content.length || sha256Hex(reread) !== newHash) {
          throw new PathGuardError("write verification failed", "INTERNAL", 500);
        }
        return { hash: newHash, size: content.length, modifiedAt: after.modifiedAt };
      } finally {
        api.closeHandle(rawHandle);
      }
    }

    // Create branch: never write by path directly to the target.
    if (opts?.expectedHash != null) {
      throw new PathGuardError("stale", "STALE", 409);
    }
    const parentDir = dirname(resolved.absolutePath);
    if (!existsSync(parentDir)) {
      throw new PathGuardError("not found", "NOT_FOUND", 404);
    }
    const tempPath = join(parentDir, `.bfe-tmp-${randomUUID()}`);
    let rawHandle: unknown = null;
    let committed = false;
    try {
      rawHandle = openWin32(
        api,
        tempPath,
        GENERIC_READ | GENERIC_WRITE,
        CREATE_NEW,
        0,
      );
      writeAllToHandle(api, rawHandle, content);
      if (api.flushFileBuffers(rawHandle) === 0) {
        throw new PathGuardError("Forbidden", "FORBIDDEN", 403);
      }
      inspectHandle(api, rawHandle);
      assertFinalWithinRoot(root, finalPathOfHandle(api, rawHandle));
      seekHandleToStart(api, rawHandle);
      const tempContent = readAllFromHandle(api, rawHandle);
      if (tempContent.length !== content.length || sha256Hex(tempContent) !== newHash) {
        throw new PathGuardError("write verification failed", "INTERNAL", 500);
      }
      api.closeHandle(rawHandle);
      rawHandle = null;

      const MOVEFILE_REPLACE_EXISTING = 0x00000001;
      const MOVEFILE_WRITE_THROUGH = 0x00000008;
      const moved = api.moveFileExW(
        Buffer.from(`${tempPath}\0`, "utf16le"),
        Buffer.from(`${resolved.absolutePath}\0`, "utf16le"),
        MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
      );
      if (moved === 0) {
        const err = api.getLastError();
        if (err === 32 || err === 33) throw new PathGuardError("locked", "LOCKED", 409);
        throw new PathGuardError("Forbidden", "FORBIDDEN", 403);
      }
      committed = true;
    } finally {
      if (rawHandle !== null && rawHandle !== undefined) api.closeHandle(rawHandle);
      if (!committed) {
        try {
          unlinkSync(tempPath);
        } catch {
          // Temp may not exist (never created / already moved); failure to clean is not fatal here.
        }
      }
    }

    const verify = this.openVerifiedRead(root, relPath);
    if (verify.content.length !== content.length || sha256Hex(verify.content) !== newHash) {
      throw new PathGuardError("write verification failed", "INTERNAL", 500);
    }
    return { hash: newHash, size: content.length, modifiedAt: verify.modifiedAt };
  }

  /** Yield one step per directory record, including filtered entries, so the watcher can time-slice. */
  *watchDirectory(root: RootConfig, relPath: string): Generator<{ name: string; stamp: string | null } | undefined> {
    const segments = splitRequestedPath(relPath);
    assertNotDenied(segments);
    const opened = openVerifiedPath(root, segments, FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES);
    try {
      if (!opened.info.directory) throw new PathGuardError("not a directory", "VALIDATION", 400);
      for (const { name, attributes } of enumerateDirectory(opened.api, opened.handle)) {
        if ((attributes & WIN_FILE_ATTRIBUTE_REPARSE_POINT) !== 0 || !allowedEntrySegments(segments, name)) {
          yield;
          continue;
        }
        if (attributes & WIN_FILE_ATTRIBUTE_DIRECTORY) {
          yield { name, stamp: null };
          continue;
        }
        const path = join(opened.info.canonicalPath, name);
        const file = visibleEntry(() => verifyChild(opened.api, root, path));
        yield file && !file.directory && file.linkCount === 1 ? { name, stamp: file.stamp } : undefined;
      }
    } finally {
      opened.close();
    }
  }

  watchPathMissing(root: RootConfig, relPath: string): boolean {
    try {
      const segments = splitRequestedPath(relPath);
      if (segments.length === 0) return false;
      assertNotDenied(segments);
      // NOT_FOUND only proves absence below a verified, still-open root and directory chain.
      openVerifiedPath(root, segments, FILE_READ_ATTRIBUTES, true).close();
      return false;
    } catch (error) {
      if (!(error instanceof PathGuardError) || error.statusCode >= 500) throw error;
      return error.code === "NOT_FOUND";
    }
  }

  listVerified(
    root: RootConfig,
    relPath: string,
    opts?: { maxVisited?: number; timeoutMs?: number },
  ): { name: string; type: "file" | "dir"; size: number; modifiedAt: Date }[] {
    const segments = splitRequestedPath(relPath);
    assertNotDenied(segments);
    const maxVisited = Math.min(opts?.maxVisited ?? MAX_LIST_VISITED, MAX_LIST_VISITED);
    const deadline = performance.now() + Math.min(opts?.timeoutMs ?? MAX_LIST_TIME_MS, MAX_LIST_TIME_MS);
    let visited = 0;
    const canScan = () => visited < maxVisited && performance.now() < deadline;
    return withVerifiedPath(root, segments, FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES, (api, handle, dir) => {
      if (!dir.directory) throw new PathGuardError("not a directory", "VALIDATION", 400);
      const entries: ReturnType<PathGuard["listVerified"]> = [];
      for (const { name, attributes } of enumerateDirectory(api, handle, canScan)) {
        visited += 1;
        if ((attributes & WIN_FILE_ATTRIBUTE_REPARSE_POINT) !== 0) continue;
        if (!allowedEntrySegments(segments, name)) continue;
        const path = join(dir.canonicalPath, name);
        const info = visibleEntry(() => verifyChild(api, root, path));
        if (info) {
          entries.push({ name, type: info.directory ? "dir" : "file", size: info.size, modifiedAt: info.modifiedAt });
        }
      }
      entries.sort(compareEntryNames);
      if (!canScan()) throw new PathGuardError("directory exceeds list budget", "TOO_LARGE", 413);
      return entries;
    });
  }

  searchVerified(
    root: RootConfig,
    query: string,
    opts?: { maxResults?: number; maxVisited?: number; timeoutMs?: number },
  ): { results: { path: string; size: number; modifiedAt: Date }[]; partial: boolean; visited: number } {
    const maxResults = Math.min(opts?.maxResults ?? 100, 100);
    const maxVisited = Math.min(opts?.maxVisited ?? 10_000, 10_000);
    const deadline = performance.now() + Math.min(opts?.timeoutMs ?? 2_000, 2_000);
    const needle = query.toLowerCase();
    const results: { path: string; size: number; modifiedAt: Date }[] = [];
    let visited = 0;
    let partial = false;
    if (needle.length < 2) return { results: [], partial: false, visited: 0 };

    const canScan = () => visited < maxVisited && performance.now() < deadline;
    const canVerify = () => results.length < maxResults && performance.now() < deadline;
    const queue: string[][] = [[]];
    for (const segments of queue) {
      if (!canScan() || !canVerify()) {
        partial = true;
        break;
      }
      try {
        withVerifiedPath(root, segments, FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES, (api, handle, dir) => {
          if (!dir.directory) return;
          const candidates: { name: string; attributes: number }[] = [];
          for (const entry of enumerateDirectory(api, handle, canScan)) {
            visited += 1;
            if ((entry.attributes & WIN_FILE_ATTRIBUTE_REPARSE_POINT) === 0) candidates.push(entry);
          }
          for (const { name, attributes } of candidates.sort(compareEntryNames)) {
            if (!canVerify()) break;
            const directory = (attributes & WIN_FILE_ATTRIBUTE_DIRECTORY) !== 0;
            if (!directory && !name.toLowerCase().includes(needle)) continue;
            const child = allowedEntrySegments(segments, name);
            if (!child) continue;
            if (directory) {
              queue.push(child);
            } else {
              const info = visibleEntry(() =>
                withVerifiedPath(root, child, FILE_READ_ATTRIBUTES, (_api, _handle, info) => info),
              );
              if (info && !info.directory) {
                results.push({ path: child.join("/"), size: info.size, modifiedAt: info.modifiedAt });
              }
            }
          }
          partial = !canScan() || !canVerify();
        });
      } catch (error) {
        if (segments.length === 0 || !(error instanceof PathGuardError) || error.statusCode >= 500) throw error;
      }
      if (partial) break;
    }
    return { results, partial, visited };
  }
}
