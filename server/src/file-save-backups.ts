import { createHash } from "node:crypto";
import {
  closeSync, fsyncSync, lstatSync, openSync, opendirSync, readFileSync,
  renameSync, unlinkSync, writeFileSync,
} from "node:fs";
import { join, win32 } from "node:path";
import { assertPrivateFiles, ensurePrivateDirectory } from "./windows-state-acl.js";

const EDIT_CAP = 1024 * 1024;
const STORAGE_CAP = 500 * 1024 * 1024;
const ENTRY_CAP = 4096;
const META_CAP = 512;
const PRUNE_CAP = 1024;
const PRUNE_STAGE = ".prune.stage.json";
const PRUNE_INTENT = ".prune.json";
const SUFFIXES = [".bak", ".meta.json", ".stage.bak", ".stage.meta.json", ".previous.bak", ".previous.meta.json"] as const;
type Suffix = typeof SUFFIXES[number];
type Code = "INVALID_INPUT" | "PRIVATE_STATE_REQUIRED" | "INVALID_STATE" |
  "QUOTA_EXCEEDED" | "ENTRY_LIMIT" | "BUSY" | "IO_FAILED";
type Metadata = { version: 1; key: string; contentHash: string; bytes: number; timestamp: number };
type Entry = { key: string; sizes: Map<Suffix, number>; metadata: Map<Suffix, Metadata> };
type FileRecord = { dev: string; ino: string; birthtimeNs: string; ctimeNs: string; bytes: number; hash: string };
type PruneIntent = { version: 1; key: string; files: [FileRecord, FileRecord] };
type PruneState = { value: PruneIntent; record: FileRecord };
type Inventory = { entries: Entry[]; total: number; count: number; intent?: PruneState; stagedIntent?: PruneState };
let busy = false;

export class BackupError extends Error {
  constructor(readonly code: Code) {
    super(`File-save backup refused: ${code}.`);
    this.name = "BackupError";
  }
}

const digest = (bytes: Buffer | string): string => createHash("sha256").update(bytes).digest("hex");
function refuse(code: Code): never { throw new BackupError(code); }

function canonicalPath(path: string): boolean {
  if (typeof path !== "string" || path.length > 32767 || !/^[A-Za-z]:\\/.test(path) ||
      win32.normalize(path) !== path || path.includes("/") || path.endsWith("\\")) return false;
  return path.slice(3).split("\\").every((part) => part.length > 0 && part.length <= 255 &&
    !/[<>:"|?*\x00-\x1f]|[ .]$/.test(part) &&
    !/^(?:con|prn|aux|nul|com[1-9¹²³]|lpt[1-9¹²³])(?:\.|$)/i.test(part));
}

/**
 * Internal only: source bytes must already come from a verified handle. Never
 * opens the source path. Caller must hold the existing process-wide state lock.
 * shortcut: flushed files and recoverable renames are not a power-loss atomic
 * pair; qualify directory durability separately before making that guarantee.
 */
export class FileSaveBackups {
  readonly #stateDir: string;
  get stateDir(): string { return this.#stateDir; }
  readonly #directory: string;
  readonly #maxBytes: number;

  constructor(options: { stateDir: string; maxBytes?: number }) {
    const maxBytes = options.maxBytes ?? STORAGE_CAP;
    if (typeof options.stateDir !== "string" || !canonicalPath(options.stateDir) ||
        !Number.isSafeInteger(maxBytes) || maxBytes < 1 || maxBytes > STORAGE_CAP) refuse("INVALID_INPUT");
    this.#stateDir = options.stateDir;
    this.#directory = join(options.stateDir, "backups");
    this.#maxBytes = maxBytes;
  }

  save(path: string, verifiedSource: Buffer): void {
    if (!canonicalPath(path) || !Buffer.isBuffer(verifiedSource) || verifiedSource.length > EDIT_CAP ||
        verifiedSource.buffer instanceof SharedArrayBuffer) refuse("INVALID_INPUT");
    const source = Buffer.from(verifiedSource);
    const key = digest(path);
    const metadata: Metadata = {
      version: 1, key, contentHash: digest(source), bytes: source.length, timestamp: Date.now(),
    };
    const encoded = Buffer.from(JSON.stringify(metadata));
    this.#locked(() => {
      this.#prepare();
      this.#recover();
      const inventory = this.#scan();
      const previous = inventory.entries.find((entry) => entry.key === key);
      this.#reserve(inventory, previous, source.length + encoded.length);
      this.#write(key, ".stage.bak", source);
      this.#write(key, ".stage.meta.json", encoded);
      // Re-read and hash both staged files before moving the last known-good pair.
      const stage = this.#scan().entries.find((entry) => entry.key === key)!;
      this.#pair(stage, ".stage.bak", ".stage.meta.json");
      if (previous) {
        this.#move(key, ".bak", ".previous.bak");
        this.#move(key, ".meta.json", ".previous.meta.json");
      }
      this.#move(key, ".stage.bak", ".bak");
      this.#move(key, ".stage.meta.json", ".meta.json");
      const committed = this.#scan().entries.find((entry) => entry.key === key)!;
      this.#pair(committed, ".bak", ".meta.json");
      this.#cleanup(committed);
    });
  }

  /** Reconcile only the finite, hash-verified rename states below; otherwise refuse. */
  recover(): void {
    this.#locked(() => {
      this.#prepare();
      this.#recover();
    });
  }

  #locked(work: () => void): void {
    if (busy) refuse("BUSY");
    busy = true;
    try { work(); }
    catch (error) {
      if (error instanceof BackupError) throw error;
      throw new BackupError("IO_FAILED");
    } finally { busy = false; }
  }

  #prepare(): void {
    try {
      // Existing bad permissions are rejected by this helper, never repaired.
      ensurePrivateDirectory(this.#stateDir);
      ensurePrivateDirectory(this.#directory);
    } catch { refuse("PRIVATE_STATE_REQUIRED"); }
  }

  #path(key: string, suffix: Suffix): string { return join(this.#directory, key + suffix); }
  #move(key: string, from: Suffix, to: Suffix): void {
    renameSync(this.#path(key, from), this.#path(key, to));
  }

  #scan(): Inventory {
    const groups = new Map<string, Entry>();
    const names: string[] = [];
    const directory = opendirSync(this.#directory);
    try {
      for (let next = directory.readSync(); next; next = directory.readSync()) {
        if (names.length === ENTRY_CAP) refuse("ENTRY_LIMIT");
        names.push(next.name);
      }
    } finally { directory.closeSync(); }
    let total = 0;
    let intent: PruneState | undefined;
    let stagedIntent: PruneState | undefined;
    for (const name of names) {
      if (name === PRUNE_STAGE || name === PRUNE_INTENT) {
        const state = this.#readIntent(name);
        total += state.record.bytes;
        if (name === PRUNE_STAGE) stagedIntent = state;
        else intent = state;
        continue;
      }
      const match = /^([a-f0-9]{64})(\.bak|\.meta\.json|\.stage\.bak|\.stage\.meta\.json|\.previous\.bak|\.previous\.meta\.json)$/.exec(name);
      if (!match) refuse("INVALID_STATE");
      const [, key, rawSuffix] = match;
      const suffix = rawSuffix as Suffix;
      const path = this.#path(key, suffix);
      let size: number;
      try {
        const stat = lstatSync(path);
        if (!stat.isFile() || stat.nlink !== 1 || stat.isSymbolicLink() ||
            stat.size > (suffix.endsWith(".json") ? META_CAP : EDIT_CAP)) refuse("INVALID_STATE");
        assertPrivateFiles([path]);
        size = stat.size;
      } catch { refuse("INVALID_STATE"); }
      total += size;
      const entry = groups.get(key) ?? { key, sizes: new Map<Suffix, number>(), metadata: new Map<Suffix, Metadata>() };
      entry.sizes.set(suffix, size);
      if (suffix.endsWith(".json")) {
        try {
          const bytes = readFileSync(path);
          if (bytes.length !== size) refuse("INVALID_STATE");
          const meta = JSON.parse(bytes.toString("utf8")) as Metadata;
          if (!meta || Object.keys(meta).sort().join(",") !== "bytes,contentHash,key,timestamp,version" ||
              meta.version !== 1 || meta.key !== key || !/^[a-f0-9]{64}$/.test(meta.contentHash) ||
              !Number.isSafeInteger(meta.bytes) || meta.bytes < 0 || meta.bytes > EDIT_CAP ||
              !Number.isSafeInteger(meta.timestamp) || meta.timestamp < 0 || meta.timestamp > 8640000000000000) {
            refuse("INVALID_STATE");
          }
          entry.metadata.set(suffix, meta);
        } catch { refuse("INVALID_STATE"); }
      }
      groups.set(key, entry);
    }
    if (total > this.#maxBytes) refuse("QUOTA_EXCEEDED");
    if (intent && stagedIntent) refuse("INVALID_STATE");
    return { entries: [...groups.values()], total, count: names.length, intent, stagedIntent };
  }

  #pair(entry: Entry, data: Suffix, metadata: Suffix): void {
    const meta = entry.metadata.get(metadata);
    if (!entry.sizes.has(data) || !meta) refuse("INVALID_STATE");
    const bytes = readFileSync(this.#path(entry.key, data));
    if (bytes.length !== entry.sizes.get(data) || bytes.length !== meta.bytes ||
        digest(bytes) !== meta.contentHash) refuse("INVALID_STATE");
  }

  #cleanup(entry: Entry): void {
    for (const suffix of SUFFIXES.slice(2)) {
      if (entry.sizes.has(suffix)) unlinkSync(this.#path(entry.key, suffix));
    }
  }

  #recover(): void {
    const inventory = this.#scan();
    const prune = inventory.intent ?? inventory.stagedIntent;
    // Validate the entire inventory before performing any recovery or pruning.
    for (const entry of inventory.entries) {
      if (prune && entry.key === prune.value.key) {
        if ([...entry.sizes.keys()].some((suffix) => suffix !== ".bak" && suffix !== ".meta.json")) refuse("INVALID_STATE");
      } else this.#recoveryState(entry, false);
    }
    if (inventory.stagedIntent) {
      // An unpublished intent never authorizes deletion, even if its bytes are complete.
      this.#checkPruneFiles(inventory.stagedIntent.value, true);
      this.#removeRecorded(join(this.#directory, PRUNE_STAGE), inventory.stagedIntent.record);
    } else if (inventory.intent) {
      this.#finishPrune(inventory.intent);
    }
    for (const entry of inventory.entries) {
      if (!inventory.intent || entry.key !== inventory.intent.value.key) this.#recoveryState(entry, true);
    }
  }

  #recoveryState(entry: Entry, apply: boolean): void {
    const has = (suffix: Suffix): boolean => entry.sizes.has(suffix);
    const signature = SUFFIXES.map((suffix) => has(suffix) ? "1" : "0").join("");
    if (has(".bak") && has(".meta.json")) {
      this.#pair(entry, ".bak", ".meta.json");
      // Partial stage/cleanup files can only be discarded behind a valid final pair.
      if (has(".stage.bak") && has(".stage.meta.json")) this.#pair(entry, ".stage.bak", ".stage.meta.json");
      if (has(".previous.bak") && has(".previous.meta.json")) this.#pair(entry, ".previous.bak", ".previous.meta.json");
      if (apply) this.#cleanup(entry);
      return;
    }
    let moves: [Suffix, Suffix][];
    switch (signature) {
      case "001100": // First publication, fully staged.
        this.#pair(entry, ".stage.bak", ".stage.meta.json");
        moves = [[".stage.bak", ".bak"], [".stage.meta.json", ".meta.json"]];
        break;
      case "100100": // First publication, data renamed.
        this.#pair(entry, ".bak", ".stage.meta.json");
        moves = [[".stage.meta.json", ".meta.json"]];
        break;
      case "011110": // Previous data moved, previous metadata still final.
        this.#pair(entry, ".previous.bak", ".meta.json");
        this.#pair(entry, ".stage.bak", ".stage.meta.json");
        moves = [[".previous.bak", ".bak"]];
        break;
      case "001111": // Previous pair moved; roll back.
        this.#pair(entry, ".previous.bak", ".previous.meta.json");
        this.#pair(entry, ".stage.bak", ".stage.meta.json");
        moves = [[".previous.bak", ".bak"], [".previous.meta.json", ".meta.json"]];
        break;
      case "101101": // Interrupted rollback after restoring previous data.
        this.#pair(entry, ".bak", ".previous.meta.json");
        this.#pair(entry, ".stage.bak", ".stage.meta.json");
        moves = [[".previous.meta.json", ".meta.json"]];
        break;
      case "100111": // New data renamed; finish verified new pair.
        this.#pair(entry, ".previous.bak", ".previous.meta.json");
        this.#pair(entry, ".bak", ".stage.meta.json");
        moves = [[".stage.meta.json", ".meta.json"]];
        break;
      default:
        refuse("INVALID_STATE");
    }
    if (!apply) return;
    for (const [from, to] of moves) this.#move(entry.key, from, to);
    // Fresh inventory reflects moved names; no stale-name deletion.
    const recovered = this.#scan().entries.find((candidate) => candidate.key === entry.key)!;
    this.#pair(recovered, ".bak", ".meta.json");
    this.#cleanup(recovered);
  }

  #reserve(inventory: Inventory, previous: Entry | undefined, allocation: number): void {
    const size = (entry: Entry): number => [...entry.sizes.values()].reduce((sum, bytes) => sum + bytes, 0);
    // Keep room for a durable intent before reaching either cap: pruning cannot bootstrap at a full cap.
    if (allocation + (previous ? size(previous) : 0) + PRUNE_CAP > this.#maxBytes ||
        inventory.total + PRUNE_CAP > this.#maxBytes) refuse("QUOTA_EXCEEDED");
    if (inventory.count + 1 > ENTRY_CAP) refuse("ENTRY_LIMIT");
    let total = inventory.total;
    let count = inventory.count;
    const eligible = inventory.entries.filter((entry) => entry !== previous).sort((a, b) =>
      a.metadata.get(".meta.json")!.timestamp - b.metadata.get(".meta.json")!.timestamp || a.key.localeCompare(b.key));
    for (const entry of eligible) {
      if (total + allocation + PRUNE_CAP <= this.#maxBytes && count + 3 <= ENTRY_CAP) break;
      this.#pair(entry, ".bak", ".meta.json");
      const value: PruneIntent = {
        version: 1, key: entry.key,
        files: [this.#fileRecord(this.#path(entry.key, ".bak"), EDIT_CAP),
          this.#fileRecord(this.#path(entry.key, ".meta.json"), META_CAP)],
      };
      const bytes = Buffer.from(JSON.stringify(value));
      if (bytes.length > PRUNE_CAP || total + bytes.length > this.#maxBytes) refuse("QUOTA_EXCEEDED");
      this.#writeFile(join(this.#directory, PRUNE_STAGE), bytes);
      renameSync(join(this.#directory, PRUNE_STAGE), join(this.#directory, PRUNE_INTENT));
      this.#finishPrune(this.#readIntent(PRUNE_INTENT));
      total -= size(entry);
      count -= 2;
    }
    if (total + allocation + PRUNE_CAP > this.#maxBytes) refuse("QUOTA_EXCEEDED");
    if (count + 3 > ENTRY_CAP) refuse("ENTRY_LIMIT");
  }

  #write(key: string, suffix: Suffix, bytes: Buffer): void {
    this.#writeFile(this.#path(key, suffix), bytes);
  }

  #fileRecord(path: string, cap: number): FileRecord {
    try {
      const before = lstatSync(path, { bigint: true });
      if (!before.isFile() || before.nlink !== 1n || before.size > BigInt(cap)) refuse("INVALID_STATE");
      assertPrivateFiles([path]);
      const bytes = readFileSync(path);
      const after = lstatSync(path, { bigint: true });
      if (before.dev !== after.dev || before.ino !== after.ino || before.ctimeNs !== after.ctimeNs ||
          before.birthtimeNs !== after.birthtimeNs || BigInt(bytes.length) !== before.size ||
          before.size !== after.size) refuse("INVALID_STATE");
      return {
        dev: before.dev.toString(), ino: before.ino.toString(), birthtimeNs: before.birthtimeNs.toString(),
        ctimeNs: before.ctimeNs.toString(), bytes: bytes.length, hash: digest(bytes),
      };
    } catch { refuse("INVALID_STATE"); }
  }

  #readIntent(name: typeof PRUNE_STAGE | typeof PRUNE_INTENT): PruneState {
    const path = join(this.#directory, name);
    const record = this.#fileRecord(path, PRUNE_CAP);
    try {
      const bytes = readFileSync(path);
      if (digest(bytes) !== record.hash) refuse("INVALID_STATE");
      const value = JSON.parse(bytes.toString("utf8")) as PruneIntent;
      if (!value || Object.keys(value).sort().join(",") !== "files,key,version" ||
          value.version !== 1 || typeof value.key !== "string" || !/^[a-f0-9]{64}$/.test(value.key) ||
          !Array.isArray(value.files) || value.files.length !== 2) refuse("INVALID_STATE");
      for (const [index, file] of value.files.entries()) {
        if (!file || Object.keys(file).sort().join(",") !== "birthtimeNs,bytes,ctimeNs,dev,hash,ino" ||
            !["dev", "ino", "birthtimeNs", "ctimeNs"].every((key) =>
              typeof file[key as keyof FileRecord] === "string" && /^\d{1,30}$/.test(file[key as keyof FileRecord] as string)) ||
            typeof file.hash !== "string" || !/^[a-f0-9]{64}$/.test(file.hash) ||
            !Number.isSafeInteger(file.bytes) || file.bytes < 0 ||
            file.bytes > (index === 0 ? EDIT_CAP : META_CAP)) refuse("INVALID_STATE");
      }
      return { value, record };
    } catch { refuse("INVALID_STATE"); }
  }

  #matches(path: string, expected: FileRecord): boolean {
    try { lstatSync(path); }
    catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") return false;
      refuse("INVALID_STATE");
    }
    const actual = this.#fileRecord(path, expected.bytes);
    if (Object.keys(expected).some((key) => actual[key as keyof FileRecord] !== expected[key as keyof FileRecord])) refuse("INVALID_STATE");
    return true;
  }

  #checkPruneFiles(value: PruneIntent, requireBoth: boolean): void {
    for (const [index, suffix] of ([".bak", ".meta.json"] as const).entries()) {
      if (!this.#matches(this.#path(value.key, suffix), value.files[index]) && requireBoth) refuse("INVALID_STATE");
    }
  }

  #removeRecorded(path: string, record: FileRecord): void {
    if (!this.#matches(path, record)) refuse("INVALID_STATE");
    unlinkSync(path);
  }

  #finishPrune(state: PruneState): void {
    this.#checkPruneFiles(state.value, false);
    for (const [index, suffix] of ([".bak", ".meta.json"] as const).entries()) {
      const path = this.#path(state.value.key, suffix);
      if (this.#matches(path, state.value.files[index])) this.#removeRecorded(path, state.value.files[index]);
    }
    for (const suffix of [".bak", ".meta.json"] as const) {
      if (this.#matches(this.#path(state.value.key, suffix), state.value.files[suffix === ".bak" ? 0 : 1])) refuse("INVALID_STATE");
    }
    this.#removeRecorded(join(this.#directory, PRUNE_INTENT), state.record);
  }

  #writeFile(path: string, bytes: Buffer): void {
    const fd = openSync(path, "wx", 0o600);
    try {
      writeFileSync(fd, bytes);
      fsyncSync(fd);
    } finally { closeSync(fd); }
    assertPrivateFiles([path]);
    const stored = readFileSync(path);
    if (stored.length !== bytes.length || digest(stored) !== digest(bytes)) refuse("INVALID_STATE");
  }
}
