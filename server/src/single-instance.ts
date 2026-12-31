import { closeSync, lstatSync, mkdirSync, openSync, readFileSync, unlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { randomUUID } from "node:crypto";

export class SingleInstanceError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "SingleInstanceError";
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

interface LockFile {
  pid: number;
  bootId: string;
  startedAt?: string;
}

/**
 * Single-instance guard via `server.lock` in the state dir
 * (docs/SECURITY.md §5.2): refuses to start while a live pid holds the lock;
 * a stale lock (dead pid) is taken over.
 */
export class SingleInstanceLock {
  #stateDir: string;
  #bootId: string;
  #acquired = false;

  constructor(opts: { stateDir: string; bootId?: string }) {
    this.#stateDir = opts.stateDir;
    this.#bootId = opts.bootId ?? randomUUID();
  }

  get path(): string {
    return join(this.#stateDir, "server.lock");
  }

  assertHeld(stateDir: string): void {
    const current = this.#acquired && stateDir === this.#stateDir ? this.#readExisting() : null;
    if (current?.pid !== process.pid || current.bootId !== this.#bootId) {
      throw new SingleInstanceError("BF&E state lock ownership required.");
    }
  }

  acquire(): void {
    mkdirSync(this.#stateDir, { recursive: true });
    const existing = this.#readExisting();
    if (!existing) {
      this.#create();
      return;
    }
    if (this.#isAlive(existing.pid)) throw new SingleInstanceError(`BF&E server already running (pid ${existing.pid})`);

    // Serialize stale-lock deletion so a second recovery can't delete a replacement lock.
    const recovery = `${this.path}.recovery`;
    let fd: number;
    try {
      fd = openSync(recovery, "wx", 0o600);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
      throw new SingleInstanceError("BF&E lock recovery already in progress or interrupted.");
    }
    try {
      const current = this.#readExisting();
      if (current && this.#isAlive(current.pid)) {
        throw new SingleInstanceError(`BF&E server already running (pid ${current.pid})`);
      }
      if (current) unlinkSync(this.path);
      this.#create();
    } finally {
      closeSync(fd);
      unlinkSync(recovery);
    }
  }

  release(): void {
    if (!this.#acquired) return;
    this.#acquired = false;
    try {
      if (this.#readExisting()?.bootId === this.#bootId) unlinkSync(this.path);
    } catch {
      // Do not remove a lock whose ownership can't be confirmed.
    }
  }

  #create(): void {
    const lock: LockFile = { pid: process.pid, bootId: this.#bootId, startedAt: new Date().toISOString() };
    try {
      writeFileSync(this.path, JSON.stringify(lock, null, 2), { flag: "wx", mode: 0o600 });
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
      throw new SingleInstanceError("BF&E server already running (lock contention)");
    }
    this.#acquired = true;
  }

  #readExisting(): LockFile | null {
    const stat = lstatSync(this.path, { throwIfNoEntry: false });
    if (!stat) return null;
    if (!stat.isFile() || stat.nlink !== 1) throw new SingleInstanceError("Invalid BF&E server lock.");
    try {
      const parsed = JSON.parse(readFileSync(this.path, "utf8")) as LockFile;
      if (Number.isSafeInteger(parsed.pid) && parsed.pid > 0 && typeof parsed.bootId === "string" && parsed.bootId) {
        return parsed;
      }
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") return null;
    }
    throw new SingleInstanceError("Invalid BF&E server lock.");
  }

  #isAlive(pid: number): boolean {
    try {
      process.kill(pid, 0);
      return true;
    } catch (err) {
      return (err as NodeJS.ErrnoException).code !== "ESRCH";
    }
  }
}
