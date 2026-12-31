import { randomBytes, randomUUID } from "node:crypto";
import { existsSync, lstatSync, readFileSync, readdirSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { isAbsolute, join } from "node:path";
import { tmpdir } from "node:os";
import { PROTOCOL_VERSION } from "@bfe/protocol";
import { AUDIT_FILES } from "./audit-log.js";
import { assertPrivateFiles, ensurePrivateDirectory } from "./windows-state-acl.js";
import { SecurityStore } from "./security-store.js";

export function stateDirectory(): string {
  const { BFE_STATE_DIR, LOCALAPPDATA } = process.env;
  if (BFE_STATE_DIR) {
    if (!isAbsolute(BFE_STATE_DIR)) throw new Error("BFE_STATE_DIR must be absolute.");
    return BFE_STATE_DIR;
  }
  if (!LOCALAPPDATA || !isAbsolute(LOCALAPPDATA)) {
    throw new Error("An absolute LOCALAPPDATA or explicit BFE_STATE_DIR is required.");
  }

  // Resolve before the CLI or server acquires a lock and creates a new state directory.
  const legacy = join(tmpdir(), "bfe", "BF&E");
  const entry = lstatSync(legacy, { throwIfNoEntry: false });
  if (entry && (!entry.isDirectory() || readdirSync(legacy).length > 0)) {
    throw new Error("Legacy BF&E state found at %TEMP%\\bfe\\BF&E. Migrate offline or set BFE_STATE_DIR explicitly.");
  }
  return join(LOCALAPPDATA, "BF&E");
}

/** State inventory for BF&E server — manages all persistent state under BFE_STATE_DIR. */
export class StateInventory {
  #stateDir: string;
  #initialized = false;
  #pid: number;
  #bootId: string;

  constructor() {
    this.#stateDir = stateDirectory();
    this.#pid = process.pid;
    this.#bootId = randomUUID();
  }

  get stateDir(): string {
    return this.#stateDir;
  }

  get pid(): number {
    return this.#pid;
  }

  get bootId(): string {
    return this.#bootId;
  }

  /** Call before locking state, so even the first lock inherits a private ACL. */
  ensurePrivateState(): void {
    ensurePrivateDirectory(this.#stateDir);
  }

  initialize(): void {
    if (this.#initialized) return;
    if (["state-format.json", "authority", "security.sqlite", "security.sqlite-journal",
      "security.sqlite-wal", "security.sqlite-shm"]
      .some((name) => lstatSync(join(this.#stateDir, name), { throwIfNoEntry: false }) !== undefined)) {
      throw new Error("BF&E security state format requires explicit initialization.");
    }
    this.ensurePrivateState();
    ensurePrivateDirectory(join(this.#stateDir, "backups"));
    this.#writeIfMissing();
    this.#initialized = true;
  }

  /** Explicit fresh-format bootstrap; never migrates or infers a format from a database. */
  initializeSecurityState(opts: { allowCreate: boolean }): SecurityStore {
    const refuse = (): never => { throw new Error("BF&E security state initialization refused."); };
    const path = (name: string) => join(this.#stateDir, name);
    this.ensurePrivateState();
    assertPrivateFiles([path("server.lock")]);
    const lock = JSON.parse(readFileSync(path("server.lock"), "utf8"));
    if (lock.pid !== this.pid || lock.bootId !== this.bootId) refuse();
    const marker = lstatSync(path("state-format.json"), { throwIfNoEntry: false });
    if (!marker) {
      if (!opts.allowCreate || readdirSync(this.#stateDir).some((name) => name !== "server.lock")) refuse();
      const pepper = randomBytes(32);
      // The core requires no legacy config, tokens or pairing placeholders.
      const store = SecurityStore.createFresh({ stateDir: this.#stateDir, pepper });
      try {
        const { roots: _roots, ...settings } = this.#defaultConfig();
        for (const [name, data] of Object.entries({
          "pepper.bin": pepper,
          "config.json": JSON.stringify(settings, null, 2),
          "admin.json": this.#defaultAdmin(),
          "audit.jsonl": "",
        })) writeFileSync(path(name), data, { flag: "wx", mode: 0o600, flush: true });
        ensurePrivateDirectory(path("backups"));
        // Publish last: an interrupted bootstrap without this marker must remain blocked.
        writeFileSync(path("state-format.json"), JSON.stringify({ stateFormat: "sqlite-security-v1" }),
          { flag: "wx", mode: 0o600, flush: true });
        return store;
      } catch {
        store.close();
        return refuse();
      }
    }
    if (!marker.isFile() || marker.nlink !== 1 || marker.size > 128) refuse();
    assertPrivateFiles([path("state-format.json")]);
    const format = JSON.parse(readFileSync(path("state-format.json"), "utf8"));
    if (format?.stateFormat !== "sqlite-security-v1" || Object.keys(format).length !== 1) refuse();
    if (["tokens.json", "pairing.json", "security.sqlite", "security.sqlite-journal",
      "security.sqlite-wal", "security.sqlite-shm"].some((name) => lstatSync(path(name), { throwIfNoEntry: false }))) refuse();
    const required = ["config.json", "pepper.bin", "admin.json", "audit.jsonl"];
    assertPrivateFiles(required.map(path));
    if (lstatSync(path("config.json")).size > 1024 * 1024) refuse();
    const config = JSON.parse(readFileSync(path("config.json"), "utf8"));
    if (!config || typeof config !== "object" || Array.isArray(config) ||
      Object.hasOwn(config, "roots") || Object.hasOwn(config, "rootRightsEpoch")) refuse();
    if (lstatSync(path("pepper.bin")).size !== 32) refuse();
    const pepper = readFileSync(path("pepper.bin"));
    return SecurityStore.openExisting({ stateDir: this.#stateDir, pepper });
  }

  /** Publish discovery metadata only after the API listener is ready. */
  publishService(serverId: string, url: string): void {
    this.ensurePrivateState();
    const identityPath = join(this.#stateDir, "identity.json");
    assertPrivateFiles([identityPath]);
    const identity = JSON.parse(readFileSync(identityPath, "utf8"));
    if (!serverId || identity?.serverId !== serverId) {
      throw new Error("Service ID does not match identity.json.");
    }
    const api = URL.parse(url);
    if (!api || !["https:", "http:"].includes(api.protocol) || api.href !== `${api.origin}/`) {
      throw new Error("Service URL must be an HTTP(S) origin without credentials.");
    }
    const service = {
      id: serverId,
      appVersion: "0.1.0",
      protocolVersion: PROTOCOL_VERSION,
      url: api.origin,
      pid: this.pid,
      bootId: this.bootId,
    };
    const path = join(this.#stateDir, "service.json");
    const tmp = `${path}.${randomUUID()}.tmp`;
    try {
      writeFileSync(tmp, JSON.stringify(service, null, 2), { flag: "wx" });
      renameSync(tmp, path);
    } finally {
      rmSync(tmp, { force: true });
    }
  }

  #writeIfMissing(): void {
    const files = {
      "config.json": this.#defaultConfig(),
      // identity.key / identity.crt / identity.json are owned by TlsIdentity
      // (real OpenSSL keys) — inventory must not fabricate placeholders for them.
      "pepper.bin": () => randomBytes(32),
      "admin.json": () => this.#defaultAdmin(),
      "tokens.json": () => "{}",
      "pairing.json": () => '{"secret":null,"pending":null,"receipts":{}}',
      "audit.jsonl": "",
      "server.lock": { pid: this.pid, bootId: this.bootId },
    };

    const established = existsSync(join(this.#stateDir, "identity.json"));
    const existing: string[] = [];
    for (const name of new Set([...Object.keys(files), ...AUDIT_FILES, "identity.key", "identity.crt", "identity.json"])) {
      const path = join(this.#stateDir, name);
      const stat = lstatSync(path, { throwIfNoEntry: false });
      if (stat && (!stat.isFile() || stat.nlink !== 1)) {
        throw new Error(`Invalid BF&E state entry: ${name}`);
      }
      if (stat) existing.push(path);
      if (!stat && established && Object.hasOwn(files, name) && name !== "server.lock") {
        throw new Error(`Missing BF&E state file: ${name}`);
      }
    }
    assertPrivateFiles(existing);

    for (const [name, content] of Object.entries(files)) {
      const path = join(this.#stateDir, name);
      if (!existsSync(path)) {
        const data = typeof content === "function" ? content() : content;
        if (Buffer.isBuffer(data)) {
          writeFileSync(path, data, { flag: "wx", mode: 0o600 });
        } else if (typeof data === "string") {
          writeFileSync(path, data, { flag: "wx", mode: 0o600 });
        } else {
          writeFileSync(path, JSON.stringify(data, null, 2), { flag: "wx", mode: 0o600 });
        }
      }
    }
  }

  #defaultConfig() {
    return {
      roots: [],
      binds: {
        lan: { host: "127.0.0.1", port: 4700 },
        admin: { host: "127.0.0.1", port: 4701 },
      },
      profile: "lan-tls",
      editCapBytes: 1_048_576,
      viewCapBytes: 5_242_880,
    };
  }

  #defaultAdmin(): string {
    // No credential yet: AdminAuth.enroll() writes the real Argon2id hash
    // (docs/SECURITY.md §5.1). Inventory must not fabricate a password hash.
    return JSON.stringify({ hash: null, createdAt: null }, null, 2);
  }

}
