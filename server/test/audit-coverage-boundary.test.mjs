import assert from "node:assert/strict";
import { test } from "node:test";
import { classifyCoveredRecord, classifyCoveredRotationRecord } from "../dist/audit-coverage-classifier.js";
import { AUDIT_FILE_NAME, deriveAuditKey, recordMac, verifyAuditSnapshot } from "../dist/audit-log.js";

const pepper = Buffer.alloc(32, 7);
const key = deriveAuditKey(pepper, AUDIT_FILE_NAME);
const sign = (record) => ({ ...record, mac: recordMac(key, record) });

function history() {
  let seq = 0;
  let prevMac = "GENESIS";
  function append(event) {
    const record = sign({ seq: ++seq, ts: "2026-12-25T12:00:00.000Z", ...event, prevMac });
    prevMac = record.mac;
    return record;
  }
  const intent = append({ type: "file.write", intentId: "unresolved", outcome: "intent" });
  const rotations = Array.from({ length: 5 }, (_, i) => [
    append({ type: "audit.overflow", outcome: "rotated", rotationVersion: 1, rotationPruned: i === 4 }),
    append({ type: "roots.list", outcome: "ok" }),
  ]);
  return { intent, rotations };
}

function verify(segments) {
  const files = new Map(segments.map((records, i) => {
    const slot = segments.length - 1 - i;
    const name = slot ? `${AUDIT_FILE_NAME}.${slot}` : AUDIT_FILE_NAME;
    return [name, records.map((record) => JSON.stringify(record)).join("\n") + "\n"];
  }));
  return verifyAuditSnapshot(pepper, (name) => files.get(name));
}

test("authenticated retained observations cannot establish coverage of a discarded intent", () => {
  const { intent, rotations } = history();
  const before = [[intent], ...rotations.slice(0, 4)];
  assert.deepEqual(verify(before), { ok: true, count: 9 });
  assert.equal(classifyCoveredRecord(intent), false);
  assert.equal(classifyCoveredRotationRecord(intent), false);

  // The fifth rotation evicts just the intent; no terminal outcome was ever appended.
  assert.deepEqual(verify(rotations), { ok: true, count: 10 });
  assert.equal(rotations[0][0].seq, 2);
  assert.equal(rotations[0][0].prevMac, intent.mac);
  for (const [marker, observation] of rotations) {
    assert.equal(classifyCoveredRecord(marker), false);
    assert.equal(classifyCoveredRotationRecord(marker), true);
    assert.equal(classifyCoveredRecord(observation), true);
    assert.equal(classifyCoveredRotationRecord(observation), false);
  }
  assert.equal(verify(rotations.slice(1)).reason, "invalid audit truncation");
});

test("individually signed observations still need continuity across segment boundaries", () => {
  const { rotations } = history();
  const [marker, observation] = rotations.at(-1);
  const detached = sign({ ...marker, prevMac: rotations.at(-2)[0].mac });
  rotations[4] = [detached, sign({ ...observation, prevMac: detached.mac })];
  assert.deepEqual(verify(rotations), { ok: false, count: 10, line: 9, reason: "prevMac mismatch" });
});

test("a classifiable observation with a stale MAC fails snapshot authentication", () => {
  const { rotations } = history();
  const observation = rotations.at(-1)[1];
  observation.type = "devices.list";
  assert.equal(classifyCoveredRecord(observation), true);
  assert.deepEqual(verify(rotations), { ok: false, count: 10, line: 10, reason: "mac mismatch" });
});
