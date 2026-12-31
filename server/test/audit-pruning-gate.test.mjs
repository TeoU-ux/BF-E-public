import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import {
  appendFileSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, truncateSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { AUDIT_FILE_NAME, AuditLog } from "../dist/audit-log.js";
import { ensurePrivateDirectory } from "../dist/windows-state-acl.js";

const FLOOD_FILE_NAME = "audit-unauth.jsonl";
const FILE_LIMIT = 20_000_000;

test("five-file JSONL pruning evicts only the rotating stream's oldest segment", (t) => {
  const base = join(tmpdir(), "opencode");
  mkdirSync(base, { recursive: true });
  const scratch = mkdtempSync(join(base, "bfe-audit-pruning-"));
  t.after(() => rmSync(scratch, { recursive: true, force: true, maxRetries: 3 }));
  const stateDir = join(scratch, "state");
  if (process.platform === "win32") ensurePrivateDirectory(stateDir);
  else mkdirSync(stateDir, { mode: 0o700 });
  const opts = { stateDir, pepper: randomBytes(32) };
  let audit = new AuditLog(opts);
  const floodAudit = new AuditLog(opts, FLOOD_FILE_NAME);

  const snapshot = (name) => readdirSync(stateDir)
    .filter((file) => file === name || file.startsWith(`${name}.`))
    .sort()
    .map((file) => [file, readFileSync(join(stateDir, file))]);
  const verify = (count, floodCount) => {
    assert.deepEqual(audit.verifyChain(), { ok: true, count });
    assert.deepEqual(floodAudit.verifyChain(), { ok: true, count: floodCount });
  };

  const streams = [
    { name: AUDIT_FILE_NAME, type: "file.read", append: () => audit.append({ type: "file.read" }) },
    {
      name: FLOOD_FILE_NAME, type: "pairing.exchange",
      append: (turn) => audit.recordExchangeDenial("direct", "credentials", turn * 60_000),
    },
  ];
  const counts = new Map(streams.map(({ name }) => [name, 1]));
  const padding = Buffer.alloc(FILE_LIMIT, 0x20);
  padding[padding.length - 1] = 0x0a;
  function verifyCounts() {
    verify(counts.get(AUDIT_FILE_NAME) + counts.get(FLOOD_FILE_NAME), counts.get(FLOOD_FILE_NAME));
  }
  function rotate({ name, type, append }, turn, evictedCount = 0) {
    const active = join(stateDir, name);
    const newest = `${active}.1`;
    const originalBytes = statSync(active).size;
    // ASCII spaces after the terminal LF form an ignored whitespace-only line.
    // Real append moves it with the segment; remove only those fixture bytes after the move.
    appendFileSync(active, padding.subarray(originalBytes));
    assert.equal(statSync(active).size, FILE_LIMIT);
    if (evictedCount) verifyCounts();
    append(turn);
    assert.equal(statSync(newest).size, FILE_LIMIT);
    assert.ok(statSync(active).size <= FILE_LIMIT);
    counts.set(name, counts.get(name) + 2 - evictedCount);
    const records = readFileSync(active, "utf8").trimEnd().split("\n").map((line) => JSON.parse(line));
    assert.deepEqual(records.map((record) => record.type), ["audit.overflow", type]);
    assert.equal(records[0].rotationVersion, 1);
    assert.equal(records[0].rotationPruned, evictedCount > 0);
    if (evictedCount) verifyCounts();
    truncateSync(newest, originalBytes);
  }

  for (const stream of streams) stream.append(0);
  verifyCounts();
  for (const stream of streams) rotate(stream, 1);

  for (const stream of streams) {
    const { name } = stream;
    const other = streams.find((candidate) => candidate !== stream).name;
    const archives = [4, 3, 2, 1].map((slot) => `${name}.${slot}`);
    for (let turn = 2; turn <= archives.length; turn++) rotate(stream, turn);

    const untouched = snapshot(other);
    const before = new Map(snapshot(name));
    assert.deepEqual([...before.keys()], [name, ...archives].sort());
    const oldest = archives[0];
    const evicted = before.get(oldest).toString("utf8").trimEnd().split("\n");
    const firstSurvivor = before.get(archives[1]).toString("utf8").split("\n")[0];
    assert.equal(JSON.parse(evicted[0]).seq, 1);

    rotate(stream, archives.length + 1, evicted.length);

    const after = new Map(snapshot(name));
    assert.deepEqual([...after.keys()], [...before.keys()]);
    for (const [index, archive] of archives.entries()) {
      const previous = before.get(archives[index + 1] ?? name);
      assert.deepEqual(after.get(archive), previous, `${archive} retains the prior segment exactly`);
    }
    assert.equal([...after.values()].some((text) => text.includes(`${evicted[0]}\n`)), false);
    assert.deepEqual(snapshot(other), untouched, "the other stream's files and bytes stay unchanged");
    verifyCounts();
    t.diagnostic(`${name}: ${archives.length} rotated segments observed; oldest sequence 1 evicted, ` +
      `sequence ${JSON.parse(firstSurvivor).seq} retained; ${counts.get(name)} records verify.`);
  }

  audit = new AuditLog(opts);
  verifyCounts();
  assert.equal(audit.inspectRecovery().code, "RECOVERY_RETAINED_PREFIX");
  for (const stream of streams) {
    const other = streams.find((candidate) => candidate !== stream).name;
    const untouched = snapshot(other);
    rotate(stream, 6, 2);
    assert.deepEqual(snapshot(other), untouched);
    assert.equal(audit.inspectRecovery().status, "ambiguous");
  }
});
