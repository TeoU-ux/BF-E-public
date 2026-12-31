import { closeSync, fsyncSync, openSync, readFileSync, renameSync, unlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { randomBytes } from "node:crypto";
import { PathGuard, PathGuardError, type RootConfig } from "./pathguard.js";
import { type SecurityStore } from "./security-store.js";

interface PreviewRecord extends ReturnType<PathGuard["previewRoot"]> {
  writable: boolean;
  expiresAt: number;
}

/**
 * Root registry on top of PathGuard; an explicitly injected authority replaces
 * the legacy state/config.json `roots[]` registry.
 * Preview tokens bind a validated candidate for 5 minutes; registration is
 * single-use and persists the canonical root list atomically.
 */
export class RootsStore {
  #stateDir: string;
  #guard: PathGuard;
  #securityStore?: SecurityStore;
  #previews = new Map<string, PreviewRecord>();

  constructor(opts: { stateDir: string; guard?: PathGuard; securityStore?: SecurityStore }) {
    this.#stateDir = opts.stateDir;
    this.#guard = opts.guard ?? new PathGuard();
    this.#securityStore = opts.securityStore;
  }

  get securityStore(): SecurityStore | undefined {
    return this.#securityStore;
  }

  get guard(): PathGuard {
    return this.#guard;
  }

  #configPath(): string {
    return join(this.#stateDir, "config.json");
  }

  /** Return the number of persisted grants that could not be activated. */
  load(): number {
    const config = this.#securityStore?.snapshot() ?? this.#readConfig();
    const seenIds = new Set<string>();
    const duplicateIds = new Set<string>();
    for (const root of config.roots ?? []) {
      if (typeof root?.id !== "string") continue;
      if (seenIds.has(root.id)) duplicateIds.add(root.id);
      seenIds.add(root.id);
    }

    let closed = 0;
    for (const root of config.roots ?? []) {
      const { id, canonicalPath, label, identity, writable } = root ?? {};
      if (typeof id !== "string" || !id || duplicateIds.has(id) || typeof canonicalPath !== "string" ||
          typeof label !== "string" || typeof identity !== "string" || typeof writable !== "boolean") {
        closed += 1;
        continue;
      }
      try {
        this.#guard.registerRoot({ path: canonicalPath, label, writable, id, expected: { canonicalPath, label, identity } });
      } catch (error) {
        if (!(error instanceof PathGuardError) || error.statusCode >= 500) throw error;
        closed += 1;
      }
    }
    return closed;
  }

  list(): RootConfig[] {
    this.#securityStore?.snapshot();
    return this.#guard.listRoots();
  }

  getById(id: string): RootConfig | undefined {
    return this.list().find((r) => r.id === id);
  }

  preview(input: { path: string; label: string; writable?: boolean }): {
    previewToken: string;
    canonicalPath: string;
    label: string;
    expiresInSeconds: number;
  } {
    this.#securityStore?.snapshot();
    const candidate = this.#guard.previewRoot(input);
    const previewToken = randomBytes(32).toString("base64url");
    this.#previews.set(previewToken, {
      ...candidate,
      writable: input.writable ?? false,
      expiresAt: Date.now() + 300_000,
    });
    return { previewToken, canonicalPath: candidate.canonicalPath, label: candidate.label, expiresInSeconds: 300 };
  }

  register(previewToken: string, beforeCommit?: (root: RootConfig) => void, rightsEpoch?: number): RootConfig {
    const record = this.#previews.get(previewToken);
    this.#previews.delete(previewToken);
    if (!record || record.expiresAt <= Date.now()) {
      throw new PathGuardError("preview expired or already used", "VALIDATION", 400);
    }
    return this.#guard.registerRoot({
      path: record.canonicalPath,
      label: record.label,
      writable: record.writable,
      expected: record,
    }, (root) => this.#persist(root, beforeCommit, rightsEpoch));
  }

  #readConfig(): Record<string, unknown> & { roots?: (Partial<RootConfig> | null)[] } {
    try {
      const config = JSON.parse(readFileSync(this.#configPath(), "utf8"));
      if (config && typeof config === "object" && !Array.isArray(config) &&
          (config.roots === undefined || Array.isArray(config.roots))) return config;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") return {};
    }
    throw new PathGuardError("unreadable roots config", "INTERNAL", 500);
  }

  #persist(root: RootConfig, beforeCommit?: (root: RootConfig) => void, rightsEpoch?: number): void {
    if (this.#securityStore) {
      beforeCommit?.(root);
      this.#securityStore.execute({ type: "root.register", root });
      return;
    }
    const path = this.#configPath();
    const config = this.#readConfig();
    if (rightsEpoch !== undefined) {
      if (!Number.isSafeInteger(rightsEpoch) || rightsEpoch < 1) {
        throw new PathGuardError("invalid root rights epoch", "INTERNAL", 500);
      }
      config.rootRightsEpoch = rightsEpoch;
    }
    const canonicalPath = root.canonicalPath.toLowerCase();
    // Keep inactive grants for other paths; reapproval replaces the old grant at this path.
    config.roots = [
      ...(config.roots ?? []).filter((entry) => typeof entry?.canonicalPath !== "string" ||
        entry.canonicalPath.toLowerCase() !== canonicalPath),
      root,
    ];
    const tmp = `${path}.${randomBytes(8).toString("hex")}.tmp`;
    const fd = openSync(tmp, "wx", 0o600);
    try {
      try {
        writeFileSync(fd, JSON.stringify(config, null, 2), "utf8");
        fsyncSync(fd);
      } finally {
        closeSync(fd);
      }
      beforeCommit?.(root);
      renameSync(tmp, path);
    } catch (error) {
      try {
        unlinkSync(tmp);
      } catch {
        // Retain the original persistence error if cleanup also fails.
      }
      throw error;
    }
  }
}
