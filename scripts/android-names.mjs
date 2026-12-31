import { randomUUID } from "node:crypto";
import { once } from "node:events";
import { PathGuard, PathGuardError } from "../server/dist/pathguard.js";

// Breadth first, so a large subtree cannot crowd out its siblings. Row 0 is
// the implicit root. The listing never contains file bodies or absolute paths.
export function collectNames(guard, root) {
  const rows = [];
  const queue = [[0, ""]];
  const deadline = performance.now() + 10_000;
  let bytes = 64;
  let partial = false;
  for (const [parent, path] of queue) {
    const remaining = deadline - performance.now();
    if (remaining <= 0) return { rows, partial: true };
    let entries;
    try {
      entries = guard.listVerified(root, path, { timeoutMs: remaining });
    } catch (error) {
      if (!parent || !(error instanceof PathGuardError) || error.statusCode >= 500) throw error;
      partial = true;
      continue;
    }
    entries.sort((a, b) => a.type.localeCompare(b.type));
    const before = rows.length;
    for (const { name, type } of entries) {
      if (/^\.|[\p{Cf}\p{Cc}\p{Cs}\u2028\u2029]|backup|^bu-|\.bak$|\.keystore$|\.jks$/iu.test(name)) continue;
      const row = [parent, name, type === "dir" ? "omitted" : "file"];
      bytes += Buffer.byteLength(JSON.stringify(row)) + 1;
      if (rows.length >= 10_000 || bytes > 1_048_576) {
        if (parent) rows.length = before;
        return { rows, partial: true };
      }
      rows.push(row);
      if (type === "dir") {
        // Generated Rust build trees can exhaust the whole preview budget.
        if (name.toLowerCase() === "target") row[2] = "excluded";
        else queue.push([rows.length, path ? `${path}/${name}` : name]);
      }
    }
    if (parent) rows[parent - 1][2] = "dir";
  }
  return { rows, partial };
}

const supported = /\.(?:rs|toml|txt|md|markdown|log|csv|tsv|json|jsonc|yaml|yml|xml|ini|cfg|conf|properties|sql|html?|css|scss|js|mjs|cjs|jsx|ts|tsx|py|ps1|sh|bat|cmd|java|kt|kts|gradle|go|rb|php|c|cc|cpp|h|hpp|cs|swift|dart|lua|vue|svelte|sln|csproj|mod|sum)$/i;
const sensitive = /secret|token|password|passwd|credential|private[-_ ]?key|api[-_ ]?key|keychain|keystore|session[-_ ]?cookie/i;

export function openReader(guard, root) {
  const snapshot = collectNames(guard, root);
  snapshot.reader = true;
  const paths = [""];
  const allowed = new Map();
  for (const row of snapshot.rows) {
    const [parent, name, kind] = row;
    const path = parent ? `${paths[parent]}/${name}` : name;
    const id = paths.push(path) - 1;
    if (kind === "file" && !sensitive.test(path) &&
        (supported.test(name) || /^(?:cargo\.lock|makefile|dockerfile|readme|license)$/i.test(name))) {
      allowed.set(id, path);
      row[2] = "text";
    }
  }
  const recent = [];
  function read(id) {
    const path = allowed.get(id);
    if (!path) return null;
    const now = performance.now();
    while (recent.length && recent[0] <= now - 60_000) recent.shift();
    if (recent.length >= 120) return null;
    recent.push(now);
    try {
      const { content } = guard.openVerifiedRead(root, path, 1_048_576);
      if (content.subarray(0, 8192).includes(0)) return null;
      const text = new TextDecoder("utf-8", { fatal: true }).decode(content);
      if (/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(text)) return null;
      let lines = 1, column = 0;
      for (let i = 0; i < text.length; i++) {
        if (text[i] === "\r" || text[i] === "\n") {
          if (text[i] === "\r" && text[i + 1] === "\n") i++;
          if (++lines > 20_000) return null;
          column = 0;
        } else if (++column > 16_384) return null;
      }
      return content;
    } catch {
      return null;
    }
  }
  return { snapshot, read };
}

export function folderSnapshot() {
  if (process.env.BFE_STATE_DIR || process.env.BFE_KEYSTORE) {
    throw new Error("Use a demo shell without custom state or signing paths.");
  }
  const guard = new PathGuard();
  const path = process.env.BFE_DEMO_FOLDER;
  if (!path || !/^[A-Za-z]:\\[^\\]/.test(path)) {
    throw new Error("Set BFE_DEMO_FOLDER to an absolute, non-root Windows directory.");
  }
  const candidate = guard.previewRoot({ path, label: "Demo folder" });
  if (candidate.canonicalPath !== path) throw new Error("Unexpected folder identity.");
  const root = { ...candidate, id: randomUUID(), writable: false };
  const reader = openReader(guard, root);
  if (guard.previewRoot({ path, label: "Demo folder" }).identity !== root.identity) {
    throw new Error("Folder identity changed. Try again.");
  }
  return reader;
}

// Windows adb shell translates CRLF and treats 0x1a as EOF, even with -T.
// BFE2: four hex digits per selection. Echo ID + eight hex digits of raw
// byte length (ffffffff = unavailable), then unwrapped Base64.
export async function serveReader(requests, replies, read, ready = () => {}) {
  let pending = Buffer.alloc(0);
  let connected = false;
  for await (const chunk of requests) {
    pending = Buffer.concat([pending, chunk]);
    while (pending.length >= 4) {
      const frame = pending.toString("latin1", 0, 4);
      pending = pending.subarray(4);
      if (!connected) {
        if (frame !== "BFE2") throw new Error("Reader version mismatch.");
        replies.write("BFE2");
        connected = true;
        ready();
        continue;
      }
      const id = Number.parseInt(frame, 16);
      if (!/^[0-9a-f]{4}$/.test(frame) || id < 1 || id > 10_000) throw new Error("Invalid selection.");
      const body = read(id);
      const data = body ? frame + body.length.toString(16).padStart(8, "0") + body.toString("base64")
        : frame + "ffffffff";
      if (!replies.write(data)) await once(replies, "drain");
    }
  }
  if (!connected || pending.length) throw new Error("Reader disconnected.");
}
