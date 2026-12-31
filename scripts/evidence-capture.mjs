import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  lstatSync, mkdtempSync, opendirSync, readdirSync, realpathSync, rmdirSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import koffi from "koffi";
import { planBackupSource } from "./backup.mjs";
import { assertBackupPayloadSize, backupBase64Size, backupStateFormat, includeBackupSourcePath,
  readBackupFile, verifyPreservedSecurityState } from "../server/dist/backup.js";
import { SECURITY_STORE_LIMITS } from "../server/dist/security-store.js";

const MiB = 1024 * 1024;
const MAX_FILE = 16 * MiB;
const MAX_SECURITY_DB = SECURITY_STORE_LIMITS.maxPages * SECURITY_STORE_LIMITS.pageBytes;
const MAX_TOTAL = 128 * MiB;
const MAX_FILES = 10000;
const MAX_ENTRIES = 20000;
const origins = new WeakMap();
const utf8 = new TextDecoder("utf-8", { fatal: true });
const hash = (bytes) => createHash("sha256").update(bytes).digest("hex");
const invalid = () => { throw new Error("Evidence refused: unsafe, changed, unsupported or secret-bearing source."); };

function cleanEnv() {
  return Object.fromEntries(Object.entries(process.env)
    .filter(([name]) => !/^(?:GIT_|GITLEAKS_)/i.test(name)));
}

function git(helpers, directory, ...args) {
  return execFileSync(helpers.git, [
    "--no-optional-locks", "--no-replace-objects", "-c", "core.hooksPath=NUL",
    "-c", "core.fsmonitor=false", "-c", "core.untrackedCache=false",
    "-C", directory, ...args,
  ], {
    cwd: helpers.cwd,
    env: { ...helpers.env, GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: "NUL",
      GIT_NO_LAZY_FETCH: "1", GIT_TERMINAL_PROMPT: "0" },
    stdio: ["ignore", "pipe", "ignore"], windowsHide: true,
    maxBuffer: MAX_TOTAL, timeout: 120000,
  });
}

function safePath(path) {
  if (typeof path !== "string" || !path || path.length > 1024 ||
      path.split("/").some((part) => !part || part === "." || part === ".." ||
        /[<>:"\\|?*\x00-\x1f\x7f]|[ .]$|~\d/i.test(part) ||
        /^(?:con|prn|aux|nul|com[0-9¹²³]|lpt[0-9¹²³])(?:\s*\.|$)/i.test(part))) invalid();
  return path;
}

function sensitive(path) {
  return path.toLowerCase().split("/").some((part) =>
    /^(?:\.ssh|\.gnupg|\.npmrc|\.pypirc|\.netrc|local\.properties|id_rsa.*|id_ed25519.*)$/.test(part) ||
    (part.startsWith(".env") && part !== ".env.example") ||
    /(?:keystore|password|credentials|signing[-_.]?secrets)/.test(part) ||
    /\.(?:jks|jceks|ks|bks|pfx|p12|p7b|pem|key|kdbx)$/.test(part));
}

function contained(parent, child) {
  const rel = relative(parent, child);
  return rel === "" || (!isAbsolute(rel) && rel !== ".." && !rel.startsWith(`..${sep}`));
}

function checkedStat(path, maxFile = MAX_FILE) {
  const stat = lstatSync(path);
  if (stat.isSymbolicLink() || (!stat.isDirectory() && !stat.isFile()) ||
      (stat.isFile() && (stat.nlink !== 1 || stat.size > maxFile))) invalid();
  if (resolve(realpathSync.native(path)).toLowerCase() !== resolve(path).toLowerCase()) invalid();
  return stat;
}

function ancestors(path) {
  const paths = [];
  for (;;) {
    checkedStat(path);
    paths.push(path);
    const parent = dirname(path);
    if (parent === path) return paths;
    path = parent;
  }
}

let windows;
function windowsApi() {
  if (process.platform !== "win32") invalid();
  if (!windows) {
    const kernel = koffi.load("kernel32.dll");
    windows = {
      systemDirectory: kernel.func("uint32_t GetSystemDirectoryW(_Out_ uint16_t *buffer, uint32_t size)"),
      attributes: kernel.func("uint32_t GetFileAttributesW(str16 path)"),
    };
  }
  return windows;
}

function toolPath(path, roots, { directory = false, systemImage = false } = {}) {
  if (!/^[a-z]:\\/i.test(path) || roots.some((root) => contained(root, path))) invalid();
  const api = windowsApi();
  for (let current = path;; current = dirname(current)) {
    const stat = lstatSync(current);
    const attrs = api.attributes(current);
    if (stat.isSymbolicLink() || attrs === 0xffffffff || (attrs & 0x400) ||
        resolve(realpathSync.native(current)).toLowerCase() !== resolve(current).toLowerCase()) invalid();
    if (current === path && !directory) {
      // Protected Windows images are serviced through WinSxS hardlinks; PATH candidates are not exempt.
      if (!stat.isFile() || (!systemImage && stat.nlink !== 1)) invalid();
    } else if (!stat.isDirectory()) invalid();
    if (dirname(current) === current) return path;
  }
}

function externalToolPath(path, roots, options) {
  // Reject source-local aliases before following them, then validate the real installed target.
  if (!/^[a-z]:\\/i.test(path) || roots.some((root) => contained(root, path))) invalid();
  return toolPath(realpathSync.native(path), roots, options);
}

function helperContext(repo, state, selected) {
  const roots = [repo, state];
  const buffer = Buffer.alloc(65536);
  const count = windowsApi().systemDirectory(buffer, buffer.length / 2);
  if (!count || count >= buffer.length / 2) invalid();
  const system = buffer.subarray(0, count * 2).toString("utf16le");
  const powershell = toolPath(join(system, "WindowsPowerShell", "v1.0", "powershell.exe"), roots, { systemImage: true });
  const dirs = [...new Set((process.env.PATH ?? "").split(";").flatMap((path) => {
    try { return [externalToolPath(path, roots, { directory: true })]; } catch { return []; }
  }))];
  const find = (name) => {
    for (const dir of dirs) {
      const candidate = join(dir, `${name}.exe`);
      try { return externalToolPath(candidate, roots); } catch { /* Try the installed Git dispatcher fallback. */ }
      if (name === "git") {
        try {
          // Inspect, but never execute, Git for Windows' hardlinked cmd dispatcher.
          const dispatcher = externalToolPath(candidate, roots, { systemImage: true });
          if (basename(dirname(dispatcher)).toLowerCase() !== "cmd" ||
              basename(dispatcher).toLowerCase() !== "git.exe" || lstatSync(dispatcher).nlink < 2) continue;
          return externalToolPath(join(dirname(dispatcher), "..", "bin", "git.exe"), roots);
        } catch { /* Try the next absolute operator PATH directory. */ }
      }
    }
    const error = new Error("Evidence refused: trusted installed Git or Gitleaks helper unavailable.");
    error.code = "EVIDENCE_HELPER_UNAVAILABLE";
    throw error;
  };
  const tools = selected ? {
    git: toolPath(selected.git, roots), gitleaks: toolPath(selected.gitleaks, roots), powershell,
  } : { git: find("git"), gitleaks: find("gitleaks"), powershell };
  if (selected && selected.powershell.toLowerCase() !== powershell.toLowerCase()) invalid();
  const env = Object.fromEntries(Object.entries(cleanEnv()).filter(([name]) =>
    !/^(?:path|psmodulepath|systemroot|windir)$/i.test(name)));
  Object.assign(env, { PATH: dirs.join(";"), PSModulePath: join(dirname(powershell), "Modules"),
    SystemRoot: dirname(system), WINDIR: dirname(system), NoDefaultCurrentDirectoryInExePath: "1" });
  const preferred = join(tmpdir(), "opencode");
  const parent = lstatSync(preferred, { throwIfNoEntry: false }) ? preferred : tmpdir();
  toolPath(parent, roots, { directory: true });
  const cwd = mkdtempSync(join(parent, "bfe-evidence-helper-"));
  try { toolPath(cwd, roots, { directory: true }); }
  catch { rmdirSync(cwd); invalid(); }
  return { ...tools, env, cwd };
}

// SDDL is evidence only. Extraction must never apply these permissions.
function aclEvidence(paths, helpers) {
  if (process.platform !== "win32") invalid();
  const script = `$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'
[Console]::InputEncoding = New-Object System.Text.UTF8Encoding($false)
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
try {
  Import-Module (Join-Path $PSHOME 'Modules\\Microsoft.PowerShell.Security') -ErrorAction Stop
  $paths = ConvertFrom-Json ([Console]::In.ReadToEnd())
  $result = @(foreach ($p in $paths) {
    $item = Get-Item -LiteralPath $p -Force -ErrorAction Stop
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'unsafe' }
    $acl = Get-Acl -LiteralPath $p -ErrorAction Stop
    $acl.GetSecurityDescriptorSddlForm([Security.AccessControl.AccessControlSections]'Owner,Group,Access')
  })
  ConvertTo-Json -InputObject @($result) -Compress
} catch { exit 1 }`;
  const output = execFileSync(helpers.powershell, [
    "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", Buffer.from(script, "utf16le").toString("base64"),
  ], {
    input: JSON.stringify(paths), encoding: "utf8", stdio: ["pipe", "pipe", "ignore"],
    cwd: helpers.cwd, env: helpers.env, windowsHide: true, maxBuffer: 32 * MiB, timeout: 120000,
  });
  const values = JSON.parse(output.replace(/^\uFEFF/, ""));
  if (!Array.isArray(values) || values.length !== paths.length ||
      values.some((value) => typeof value !== "string" || !value || value.length > 65536)) invalid();
  return values;
}

function readStable(path, maxFile = MAX_FILE) {
  const before = checkedStat(path, maxFile);
  if (!before.isFile()) invalid();
  const bytes = readBackupFile(path, maxFile, before);
  const after = checkedStat(path, maxFile);
  if (bytes.length !== before.size || before.size !== after.size || before.ino !== after.ino ||
      before.mtimeMs !== after.mtimeMs || before.ctimeMs !== after.ctimeMs) invalid();
  return bytes;
}

function stoppedState(state) {
  const lock = join(state, "server.lock");
  if (!lstatSync(lock, { throwIfNoEntry: false })) return;
  const value = JSON.parse(utf8.decode(readStable(lock)));
  if (!value || !Number.isSafeInteger(value.pid) || value.pid <= 0 || value.pid > 0x7fffffff) invalid();
  try { process.kill(value.pid, 0); } catch (error) {
    if (error.code === "ESRCH") return;
    invalid();
  }
  invalid();
}

function gitStorage(repo, readGit) {
  const physical = join(repo, ".git");
  if (!checkedStat(physical).isDirectory()) invalid();
  const loose = new Set();
  const packs = new Map();
  const objectInfo = [];
  let entries = 1;
  let files = 0;
  let total = 0;
  const walk = (path, rel = "") => {
    const directory = opendirSync(path);
    try { for (let next; (next = directory.readSync()) !== null;) {
      if (++entries > MAX_ENTRIES) invalid();
      const name = next.name;
      safePath(name);
      const child = join(path, name);
      const item = rel ? `${rel}/${name}` : name;
      const stat = checkedStat(child);
      if (stat.isFile()) {
        total += stat.size;
        if (++files > MAX_FILES || total > MAX_TOTAL) invalid();
      }
      if (sensitive(item) || /\.lock$/i.test(name) || /^(?:worktrees|modules|\.git)$/i.test(name) ||
          /^(?:objects\/info\/alternates|objects\/info\/http-alternates|shallow|commondir|gitdir)$/i.test(item) ||
          /^refs\/replace(?:\/|$)/i.test(item) || /\.promisor$/i.test(name)) invalid();
      if (item === "objects" || item.startsWith("objects/")) {
        const parts = item.split("/");
        if (stat.isDirectory()) {
          if (parts.length > 2 || (parts.length === 2 && !/^(?:info|pack|[a-f0-9]{2})$/.test(parts[1]))) invalid();
        } else if (parts.length === 3 && /^[a-f0-9]{2}$/.test(parts[1]) &&
                   /^(?:[a-f0-9]{38}|[a-f0-9]{62})$/.test(parts[2])) {
          loose.add(parts[1] + parts[2]);
        } else if (parts.length === 3 && parts[1] === "pack") {
          // shortcut: auxiliary pack indexes are refused until their formats have independent validation.
          const match = /^(pack-(?:[a-f0-9]{40}|[a-f0-9]{64}))\.(pack|idx)$/.exec(parts[2]);
          if (!match) invalid();
          const pair = packs.get(match[1]) ?? {};
          pair[match[2]] = child;
          packs.set(match[1], pair);
        } else if (item === "objects/info/packs") objectInfo.push(child);
        else invalid();
      }
      if (stat.isDirectory()) walk(child, item);
    } } finally { directory.closeSync(); }
  };
  // Check storage before invoking Git, including external alternates and linked object directories.
  walk(physical);
  for (const pair of packs.values()) if (!pair.pack || !pair.idx) invalid();
  const text = (...args) => utf8.decode(readGit(repo, ...args)).trim();
  if (resolve(text("rev-parse", "--absolute-git-dir")).toLowerCase() !== physical.toLowerCase() ||
      resolve(repo, text("rev-parse", "--git-common-dir")).toLowerCase() !== physical.toLowerCase() ||
      resolve(text("rev-parse", "--show-toplevel")).toLowerCase() !== repo.toLowerCase()) invalid();
  const config = text("config", "--local", "--list");
  if (/^(?:extensions\.(?:partialclone|worktreeconfig)|remote\..*\.(?:promisor|partialclonefilter))=/im.test(config)) invalid();
  const format = text("rev-parse", "--show-object-format");
  if (!["sha1", "sha256"].includes(format)) invalid();
  const width = format === "sha1" ? 40 : 64;
  if ([...loose].some((oid) => oid.length !== width) ||
      [...packs.keys()].some((name) => name.length !== width + 5)) invalid();
  for (const path of objectInfo) {
    for (const line of utf8.decode(readStable(path)).split("\n").filter(Boolean)) {
      const match = /^P (pack-[a-f0-9]+)\.pack$/.exec(line);
      if (!match || !packs.has(match[1])) invalid();
    }
  }
  return { physical, loose, packs };
}

function scanBytes(bytes) {
  if (bytes.length >= 4 && ["feedfeed", "cececece"].includes(bytes.subarray(0, 4).toString("hex"))) invalid();
  // Require a PEM payload, not a quoted marker in code/documentation.
  if (/(?:^|[\r\n])-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----\r?\n[A-Za-z0-9+/=\r\n]{16,}/.test(bytes.toString("utf8"))) invalid();
}

function scanGit(repo, add, readGit, storage, reservedScan = 0) {
  const records = utf8.decode(readGit(repo, "cat-file", "--batch-all-objects",
    "--batch-check=%(objectname) %(objecttype) %(objectsize)")).trim().split("\n").filter(Boolean);
  if (records.length > 100000) invalid();
  const inventory = new Map();
  let total = reservedScan;
  for (const line of records) {
    const match = /^([a-f0-9]{40}|[a-f0-9]{64}) (blob|tree|commit|tag) (\d+)$/.exec(line);
    if (!match) invalid();
    const [, oid, type, rawSize] = match;
    const size = Number(rawSize);
    total += size + 1;
    if (!Number.isSafeInteger(size) || size > MAX_FILE || total > MAX_TOTAL) invalid();
    if (inventory.has(oid)) invalid();
    inventory.set(oid, { type, size });
  }
  for (const [oid, { type, size }] of inventory) {
    const bytes = readGit(repo, "cat-file", type, oid);
    if (bytes.length !== size) invalid();
    add(bytes);
    if (type !== "tree") continue;
    const width = oid.length / 2;
    const names = new Set();
    for (let offset = 0; offset < bytes.length;) {
      const space = bytes.indexOf(32, offset);
      const nul = bytes.indexOf(0, space + 1);
      if (space < offset || nul < space || nul + 1 + width > bytes.length) invalid();
      const mode = bytes.subarray(offset, space).toString("ascii");
      const name = safePath(utf8.decode(bytes.subarray(space + 1, nul)));
      if (name.includes("/") || sensitive(name) || name.toLowerCase() === ".git" ||
          !["100644", "100755", "40000"].includes(mode) || names.has(name.toLowerCase())) invalid();
      names.add(name.toLowerCase());
      offset = nul + 1 + width;
    }
  }
  const stored = new Set(storage.loose);
  for (const pair of storage.packs.values()) {
    const report = utf8.decode(readGit(repo, "verify-pack", "-v", pair.idx));
    for (const line of report.trim().split("\n")) {
      const match = /^([a-f0-9]{40}|[a-f0-9]{64}) (blob|tree|commit|tag)\s+(\d+) \d+ \d+(?: \d+ [a-f0-9]+)?$/.exec(line);
      if (match) {
        const [, oid, type, size] = match;
        const known = inventory.get(oid);
        if (!known || known.type !== type || known.size !== Number(size)) invalid();
        stored.add(oid);
      } else if (!/^(?:non delta: \d+ objects|chain length = \d+: \d+ objects|.+\.pack: ok)$/.test(line)) invalid();
    }
  }
  if (stored.size !== inventory.size || [...stored].some((oid) => !inventory.has(oid))) invalid();
  // Validate refs, reflogs and object links without repairing storage or writing lost-found files.
  readGit(repo, "fsck", "--full", "--no-dangling");
  for (const record of utf8.decode(readGit(repo, "ls-files", "--stage", "-z")).split("\0").filter(Boolean)) {
    const match = /^(100644|100755) ([a-f0-9]{40}|[a-f0-9]{64}) [0-3]\t([\s\S]+)$/.exec(record);
    if (!match || sensitive(safePath(match[3])) || inventory.get(match[2])?.type !== "blob") invalid();
  }
}

function gitleaks(bytes, helpers) {
  // All helpers use the same empty, owned cwd. No plaintext is written.
    execFileSync(helpers.gitleaks, ["stdin", "--redact", "--no-banner", "--no-color",
      "--ignore-gitleaks-allow", "--gitleaks-ignore-path", "NUL",
      "--max-target-megabytes", "128", "--timeout", "120"], {
      cwd: helpers.cwd, env: helpers.env, input: bytes, stdio: ["pipe", "ignore", "ignore"],
      windowsHide: true, timeout: 130000,
    });
}

function captureOnce(repo, state, helpers) {
  const ancestry = [...new Set([...ancestors(repo), ...ancestors(state)])];
  if (contained(repo, state) || contained(state, repo)) invalid();
  const readGit = (directory, ...args) => git(helpers, directory, ...args);
  const storage = gitStorage(repo, readGit);
  stoppedState(state);
  const security = backupStateFormat(state) === "sqlite-security-v1";
  const entries = [];
  const diskPaths = [];
  const planned = [];
  const scan = [];
  let scanSize = 0;
  let rawSize = 0;
  let files = 0;
  let encodedSize = 0;
  let reservedScan = 0;
  const addScan = (bytes) => {
    scanSize += bytes.length + 1;
    if (scanSize > MAX_TOTAL) invalid();
    scanBytes(bytes);
    scan.push(bytes, Buffer.from("\n"));
  };
  const add = (path, disk) => {
    safePath(path);
    const maxFile = security && path === "state/authority/security.sqlite" ? MAX_SECURITY_DB : MAX_FILE;
    const stat = checkedStat(disk, maxFile);
    const type = stat.isDirectory() ? "directory" : "file";
    if (entries.length >= MAX_ENTRIES) invalid();
    const entry = { path, type, sddl: "" };
    if (type === "file") {
      rawSize += stat.size;
      if (++files > MAX_FILES || rawSize > MAX_TOTAL) invalid();
      encodedSize += backupBase64Size(stat.size);
      entry.sha256 = "0".repeat(64);
      entry.data = "";
      planned.push({ entry, disk, stat, maxFile });
      if (!path.startsWith("state/")) reservedScan += stat.size + 1;
    }
    entries.push(entry);
    diskPaths.push(disk);
  };
  const walk = (category, disk, rel = "") => {
    add(rel ? `${category}/${rel}` : category, disk);
    for (const name of readdirSync(disk).sort()) {
      safePath(name);
      if (category === "state" && /\.recovery$/i.test(name)) invalid();
      const childRel = rel ? `${rel}/${name}` : name;
      const child = join(disk, name);
      const maxFile = security && category === "state" && childRel === "authority/security.sqlite" ? MAX_SECURITY_DB : MAX_FILE;
      if (checkedStat(child, maxFile).isDirectory()) walk(category, child, childRel);
      else add(`${category}/${childRel}`, child);
    }
  };
  walk("git", storage.physical);
  walk("state", state);
  add("repo", repo);
  const source = planBackupSource(repo, readGit);
  const listed = new Set(utf8.decode(readGit(repo, "ls-files", "-z", "--cached", "--others", "--exclude-standard"))
    .split("\0").filter(Boolean));
  for (const path of utf8.decode(readGit(repo, "ls-tree", "-r", "--name-only", "-z", source.head)).split("\0").filter(Boolean)) listed.add(path);
  const excluded = [...listed].filter((path) => !includeBackupSourcePath(safePath(path))).sort();
  const directories = new Set(["repo"]);
  for (const file of source.files) {
    if (sensitive(file.path)) invalid();
    const parts = file.path.split("/");
    for (let count = 1; count < parts.length; count++) {
      const rel = parts.slice(0, count).join("/");
      const path = `repo/${rel}`;
      if (!directories.has(path)) { add(path, join(repo, ...parts.slice(0, count))); directories.add(path); }
    }
    add(`repo/${file.path}`, join(repo, ...parts));
    if (planned.at(-1).stat.size !== file.stat.size || planned.at(-1).stat.ino !== file.stat.ino) invalid();
  }
  const acls = aclEvidence([...diskPaths, ...ancestry], helpers);
  entries.forEach((entry, index) => { entry.sddl = acls[index]; });
  const snapshot = {
    kind: security ? "bfe-preservation-v2" : "bfe-preservation-v1",
    ...(security && { stateFormat: "sqlite-security-v1" }),
    createdAt: new Date().toISOString(), repoHead: source.head,
    entries: entries.sort((a, b) => a.path < b.path ? -1 : a.path > b.path ? 1 : 0),
    deleted: source.deleted.sort(), excluded, consistency: "quiescent-double-read-not-atomic",
  };
  assertBackupPayloadSize({ ...snapshot, v: 2 }, encodedSize);
  scanGit(repo, addScan, readGit, storage, reservedScan);
  for (const { entry, disk, stat, maxFile } of planned) {
    // Read-only Git commands may refresh split-index timestamps; admit the current size before its bounded read.
    const admitted = entry.path.startsWith("git/") ? checkedStat(disk, maxFile) : stat;
    if (admitted.size !== stat.size || admitted.ino !== stat.ino) invalid();
    const bytes = readBackupFile(disk, maxFile, admitted);
    entry.sha256 = hash(bytes);
    entry.data = bytes.toString("base64");
    if (!entry.path.startsWith("state/")) addScan(bytes);
  }
  validateEvidence(snapshot);
  return { snapshot, scan: Buffer.concat(scan), ancestryAcl: acls.slice(diskPaths.length) };
}

function manifest(snapshot) {
  const { createdAt, ...rest } = snapshot;
  return JSON.stringify(rest);
}

/**
 * Read-only Windows evidence capture, never normal application restore.
 * The caller must attest the server/editors are stopped. PID checks cannot detect
 * indirect launchers. Double reads detect changes; this is NOT an atomic filesystem
 * snapshot. Gitleaks/default rules plus store/PEM checks do not prove secret absence.
 */
export function captureEvidence({ repoDir, stateDir }) {
  let helpers;
  try {
    const repo = realpathSync.native(resolve(repoDir));
    const state = resolve(stateDir);
    ancestors(repo);
    ancestors(state);
    if (contained(repo, state) || contained(state, repo)) invalid();
    helpers = helperContext(repo, state);
    const first = captureOnce(repo, state, helpers);
    gitleaks(first.scan, helpers);
    const second = captureOnce(repo, state, helpers);
    if (manifest(first.snapshot) !== manifest(second.snapshot) ||
        hash(first.scan) !== hash(second.scan) ||
        JSON.stringify(first.ancestryAcl) !== JSON.stringify(second.ancestryAcl)) invalid();
    origins.set(first.snapshot, { repo, state, manifest: manifest(first.snapshot),
      tools: { git: helpers.git, powershell: helpers.powershell, gitleaks: helpers.gitleaks },
      scanHash: hash(first.scan), ancestryAcl: first.ancestryAcl });
    return first.snapshot;
  } catch (error) {
    if (error?.code === "EVIDENCE_HELPER_UNAVAILABLE") throw error;
    invalid();
  }
  finally { if (helpers) rmdirSync(helpers.cwd); }
}

export function recheckEvidence(snapshot) {
  let helpers;
  try {
    validateEvidence(snapshot);
    const origin = origins.get(snapshot);
    if (!origin || manifest(snapshot) !== origin.manifest) invalid();
    ancestors(origin.repo);
    ancestors(origin.state);
    if (contained(origin.repo, origin.state) || contained(origin.state, origin.repo)) invalid();
    helpers = helperContext(origin.repo, origin.state, origin.tools);
    const current = captureOnce(origin.repo, origin.state, helpers);
    if (manifest(current.snapshot) !== origin.manifest ||
        hash(current.scan) !== origin.scanHash ||
        JSON.stringify(current.ancestryAcl) !== JSON.stringify(origin.ancestryAcl)) invalid();
  } catch { invalid(); }
  finally { if (helpers) rmdirSync(helpers.cwd); }
}

/** Validate authenticated-but-untrusted data before any extraction; never run its Git. */
export function validateEvidence(snapshot) {
  try {
    const exact = (object, keys) => object && typeof object === "object" && !Array.isArray(object) &&
      Object.keys(object).sort().join(",") === keys.sort().join(",");
    const security = snapshot?.kind === "bfe-preservation-v2";
    if (!exact(snapshot, ["kind", "createdAt", "repoHead", "entries", "deleted", "excluded", "consistency",
      ...(security ? ["stateFormat"] : []),
      ...(Object.hasOwn(snapshot ?? {}, "v") ? ["v"] : [])]) ||
        (Object.hasOwn(snapshot, "v") && snapshot.v !== 2) ||
        (!security && snapshot.kind !== "bfe-preservation-v1") ||
        (security && snapshot.stateFormat !== "sqlite-security-v1") || snapshot.consistency !== "quiescent-double-read-not-atomic" ||
        typeof snapshot.createdAt !== "string" || new Date(snapshot.createdAt).toISOString() !== snapshot.createdAt ||
        typeof snapshot.repoHead !== "string" || !/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/.test(snapshot.repoHead) ||
        !Array.isArray(snapshot.entries) || snapshot.entries.length > MAX_ENTRIES) invalid();
    const paths = new Map();
    let total = 0;
    let files = 0;
    assertBackupPayloadSize(snapshot);
    for (const entry of snapshot.entries) {
      if (!entry || !["file", "directory"].includes(entry.type) ||
          !exact(entry, entry.type === "file" ? ["path", "type", "sddl", "sha256", "data"] : ["path", "type", "sddl"])) invalid();
      const path = safePath(entry.path);
      if (!/^(repo|git|state)(?:\/|$)/.test(path) ||
          (path.split("/").length === 1 && entry.type !== "directory") ||
          (path.startsWith("repo/") && !includeBackupSourcePath(path.slice(5))) ||
          typeof entry.sddl !== "string" || !entry.sddl || entry.sddl.length > 65536 ||
          /[\x00-\x1f]/.test(entry.sddl)) invalid();
      const key = path.toLowerCase();
      if (paths.has(key)) invalid();
      paths.set(key, entry.type);
      if (entry.type === "file") {
        const maxFile = security && path === "state/authority/security.sqlite" ? MAX_SECURITY_DB : MAX_FILE;
        if (typeof entry.data !== "string" || entry.data.length > Math.ceil(maxFile / 3) * 4 ||
            typeof entry.sha256 !== "string" || !/^[a-f0-9]{64}$/.test(entry.sha256)) invalid();
        const bytes = Buffer.byteLength(entry.data, "base64");
        total += bytes;
        if (bytes > maxFile || ++files > MAX_FILES || total > MAX_TOTAL) invalid();
      }
    }
    for (const entry of snapshot.entries) {
      if (entry.type !== "file") continue;
      const bytes = Buffer.from(entry.data, "base64");
      // Canonical roundtrip validates base64 without a regex stack overflow on bounded large databases.
      if (bytes.toString("base64") !== entry.data || hash(bytes) !== entry.sha256) invalid();
    }
    for (const root of ["repo", "git", "state"]) if (paths.get(root) !== "directory") invalid();
    if (security) {
      const stateEntries = snapshot.entries.filter((entry) => entry.path.startsWith("state/"));
      for (const entry of stateEntries) {
        if (entry.type === "directory" && entry.path !== "state/authority" &&
          entry.path !== "state/backups" && !entry.path.startsWith("state/backups/")) invalid();
      }
      if (paths.get("state/authority") !== "directory") invalid();
      verifyPreservedSecurityState(Object.fromEntries(stateEntries.filter((entry) => entry.type === "file" &&
        !entry.path.startsWith("state/backups/"))
        .map((entry) => [entry.path.slice(6), entry.data])));
    } else if ([...paths.keys()].some((path) => /^state\/(?:state-format\.json|authority|security\.snapshot)(?:\/|$)/i.test(path) ||
      /^state\/[^/]+\.(?:sqlite|db)(?:-|$)/i.test(path))) invalid();
    for (const path of paths.keys()) {
      const parts = path.split("/");
      for (let count = 1; count < parts.length; count++) {
        if (paths.get(parts.slice(0, count).join("/")) !== "directory") invalid();
      }
    }
    const markers = new Set();
    for (const category of ["deleted", "excluded"]) {
      if (!Array.isArray(snapshot[category]) || snapshot[category].length > MAX_ENTRIES) invalid();
      for (const item of snapshot[category]) {
        const path = safePath(item);
        const key = path.toLowerCase();
        if (markers.has(key) || paths.has(`repo/${key}`) ||
            (category === "deleted" ? !includeBackupSourcePath(path) : includeBackupSourcePath(path))) invalid();
        markers.add(key);
        const parts = key.split("/");
        for (let count = 1; count < parts.length; count++) {
          if (paths.get(`repo/${parts.slice(0, count).join("/")}`) === "file") invalid();
        }
        for (const existing of paths.keys()) if (existing.startsWith(`repo/${key}/`)) invalid();
      }
    }
    for (const path of markers) {
      const parts = path.split("/");
      for (let count = 1; count < parts.length; count++) {
        if (markers.has(parts.slice(0, count).join("/"))) invalid();
      }
    }
  } catch { invalid(); }
}
