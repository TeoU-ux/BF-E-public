/** Browser read API. Decode only public fields, even if a response adds metadata. */
function check(valid: boolean): asserts valid {
  if (!valid) throw new TypeError("Invalid response");
}

function object(value: unknown): Record<string, unknown> {
  check(typeof value === "object" && value !== null && !Array.isArray(value));
  return value as Record<string, unknown>;
}

function text(value: unknown) {
  check(typeof value === "string" && value.length > 0);
  return value;
}

function count(value: unknown) {
  check(typeof value === "number" && Number.isSafeInteger(value) && value >= 0);
  return value;
}

function flag(value: unknown) {
  check(typeof value === "boolean");
  return value;
}

function array<T>(value: unknown, decode: (item: unknown) => T, limit = Infinity): T[] {
  check(Array.isArray(value) && value.length <= limit);
  return value.map(decode);
}

function info(value: unknown) {
  const data = object(value);
  const version = object(data.protocolVersion);
  return {
    serverId: text(data.serverId), bootId: text(data.bootId), appVersion: text(data.appVersion),
    protocolVersion: { major: count(version.major), minor: count(version.minor) },
    supportedMajors: array(data.supportedMajors, count), securityEpoch: count(data.securityEpoch),
  };
}

function root(value: unknown) {
  const data = object(value);
  return { rootId: text(data.rootId), label: text(data.label), writable: flag(data.writable) };
}

function metadata(data: Record<string, unknown>) {
  const modifiedAt = text(data.modifiedAt);
  check(Number.isFinite(Date.parse(modifiedAt)));
  return { size: count(data.size), modifiedAt };
}

function segment(name: string) {
  return name !== "" && name !== "." && name !== ".." && !/[\\/:]/.test(name);
}

function entry(value: unknown) {
  const data = object(value);
  const name = text(data.name);
  check(segment(name) && (data.type === "file" || data.type === "dir"));
  return { name, type: data.type, ...metadata(data) };
}

function result(value: unknown) {
  const data = object(value);
  const path = text(data.path);
  check(path.split("/").every(segment));
  return { path, ...metadata(data) };
}

function cursor(value: unknown) {
  return value === null ? null : text(value);
}

function list(value: unknown) {
  const data = object(value);
  return { entries: array(data.entries, entry, 1000), nextCursor: cursor(data.nextCursor) };
}

function search(value: unknown) {
  const data = object(value);
  const visited = count(data.visited);
  check(visited <= 10_000);
  return {
    results: array(data.results, result, 100), nextCursor: cursor(data.nextCursor),
    partial: flag(data.partial), visited,
  };
}

function file(value: unknown) {
  const data = object(value);
  const { content, newline, encoding } = data;
  const hash = text(data.hash);
  const meta = metadata(data);
  check(typeof content === "string" && encoding === "utf-8" && /^[a-f0-9]{64}$/.test(hash));
  check(newline === "lf" || newline === "crlf" || newline === "cr" || newline === "mixed" || newline === "none");
  check(meta.size <= 5_242_880 && content.length <= 5_242_880);
  return {
    ...meta, content, bomPresent: flag(data.bomPresent), newline, encoding, hash, editable: flag(data.editable),
  };
}

function ticket(value: unknown) {
  const data = object(value);
  const ticket = text(data.ticket);
  const expiresInSeconds = count(data.expiresInSeconds);
  check(/^[A-Za-z0-9_-]{22,}$/.test(ticket) && expiresInSeconds > 0 && expiresInSeconds <= 60);
  return { ticket, expiresInSeconds };
}

export type Root = ReturnType<typeof root>;
export type Entry = ReturnType<typeof entry>;
export type SearchResult = ReturnType<typeof result>;
export type FilePreview = ReturnType<typeof file>;

export const BROWSER_API = {
  info: { method: "GET", path: "info", query: [], decode: info },
  roots: {
    method: "GET", path: "roots", query: [],
    decode: (value: unknown) => ({ roots: array(object(value).roots, root) }),
  },
  list: { method: "GET", path: "list", query: ["rootId", "path", "cursor?"], decode: list },
  search: { method: "GET", path: "search", query: ["rootId", "name", "cursor?"], decode: search },
  file: { method: "GET", path: "file", query: ["rootId", "path"], decode: file },
  ticket: { method: "POST", path: "bridge-ticket", query: [], decode: ticket },
} as const;
