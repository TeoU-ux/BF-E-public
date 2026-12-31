import type { BridgeEvent } from "./bridge-hub.js";
import { PathGuardError, type PathGuard, type RootConfig } from "./pathguard.js";

const DEBOUNCE_MS = 250;
const MAX_ENTRIES = 10_000;

interface Observation {
  stamp: string | null;
  published: boolean;
  due: number;
}

interface State {
  root: RootConfig;
  files?: Map<string, Observation>;
  scan?: Generator<BridgeEvent | undefined>;
  timer?: NodeJS.Timeout;
}

function* scan(guard: PathGuard, state: State): Generator<BridgeEvent | undefined> {
  const { root, files } = state;
  const next = new Map<string, Observation>();
  const dirs = [""];
  let visited = 0;
  for (const dir of dirs) {
    if (visited >= MAX_ENTRIES) break;
    yield;
    try {
      for (const entry of guard.watchDirectory(root, dir)) {
        visited++;
        if (!entry) {
          yield;
        } else {
          const { name, stamp } = entry;
          const path = dir ? `${dir}/${name}` : name;
          yield observe(path, stamp);
        }
        if (visited >= MAX_ENTRIES) break;
      }
    } catch (error) {
      if (!(error instanceof PathGuardError) || error.statusCode >= 500) throw error;
      if (!dir) return;
    }
  }

  function observe(path: string, stamp: string | null): BridgeEvent | undefined {
    if (path.length > 4096) return;
    if (stamp === null) {
      if (path.split("/").length <= 32) dirs.push(path);
      return;
    }
    const before = files?.get(path);
    if (!files) {
      next.set(path, { stamp, published: true, due: 0 });
    } else if (before?.stamp !== stamp) {
      next.set(path, { stamp, published: before?.published ?? false, due: performance.now() + DEBOUNCE_MS });
    } else if (before.due && performance.now() >= before.due) {
      next.set(path, { stamp, published: true, due: 0 });
      return { event: "file.changed", rootId: root.id, path, kind: before.published ? "modified" : "created" };
    } else {
      next.set(path, before);
    }
  }

  // Absence from a partial/filtered scan is never proof of deletion. Only
  // previously verified, visible files can generate a deletion notification.
  if (files) {
    for (const [path, before] of files) {
      yield;
      if (!before.published || next.has(path) || !guard.watchPathMissing(root, path)) continue;
      if (before.stamp === null && performance.now() >= before.due) {
        yield { event: "file.changed", rootId: root.id, path, kind: "deleted" };
      } else if (next.size < MAX_ENTRIES) {
        next.set(path, before.stamp === null ? before : {
          stamp: null, published: true, due: performance.now() + DEBOUNCE_MS,
        });
      }
    }
  }
  state.files = next;
}

export class RootWatcher {
  #active = new Map<string, State>();
  #closed = false;

  constructor(private guard: PathGuard, private publish: (evt: BridgeEvent) => void) {}

  setRoots(roots: RootConfig[]): void {
    if (this.#closed) return;
    const wanted = new Map(roots.map((root) => [root.id, root]));
    const authorized = this.guard.listRoots().filter((root) => {
      const request = wanted.get(root.id);
      return request?.canonicalPath === root.canonicalPath && request.identity === root.identity;
    });
    for (const [id, state] of this.#active) {
      if (authorized.some((root) => root.id === id && root.identity === state.root.identity &&
          root.canonicalPath === state.root.canonicalPath)) continue;
      this.#active.delete(id);
      clearTimeout(state.timer);
      state.scan?.return(undefined);
    }
    for (const root of authorized) {
      if (this.#active.has(root.id)) continue;
      const state = { root };
      this.#active.set(root.id, state);
      this.#tick(state);
    }
  }

  close(): void {
    this.setRoots([]);
    this.#closed = true;
  }

  #tick(state: State): void {
    const deadline = performance.now() + 8;
    state.scan ??= scan(this.guard, state);
    try {
      for (let steps = 0; steps < 128; steps++) {
        const result = state.scan.next();
        if (result.done) {
          state.scan = undefined;
          break;
        }
        if (result.value) this.publish(result.value);
        if (this.#active.get(state.root.id) !== state) return;
        if (performance.now() >= deadline) break;
      }
    } catch {
      state.scan?.return(undefined);
      state.scan = undefined;
    }
    if (this.#active.get(state.root.id) === state) {
      state.timer = setTimeout(() => this.#tick(state), state.scan ? 10 : 80).unref();
    }
  }
}
