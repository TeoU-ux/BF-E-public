import assert from "node:assert/strict";
import { test } from "node:test";
import {
  AUDIT_COVERAGE_TAXONOMY_VERSION,
  classifyCoveredRecord,
  classifyCoveredRotationRecord,
} from "../dist/audit-coverage-classifier.js";

// Shape fixtures only: these MAC-shaped strings are not authenticated evidence.
const common = {
  seq: 1,
  ts: "2026-12-25T12:34:56.789Z",
  prevMac: "GENESIS",
  mac: "a".repeat(64),
};
const record = (event) => ({ ...common, ...event });
const observations = [
  ...["auth.login", "auth.stepup"].flatMap((type) =>
    ["ok", "locked", "denied"].map((outcome) => ({ type, outcome }))),
  ...["auth.logout", "auth.session", "devices.list", "roots.list", "roots.preview"]
    .map((type) => ({ type, outcome: "ok" })),
  { type: "admin.rejected", outcome: "denied", reason: "VALIDATION" },
  ...["server.info", "roots.read"].map((type) => ({ type, outcome: "ok", deviceId: "device-1" })),
  ...["directory.read", "file.read"].map((type) =>
    ({ type, outcome: "ok", deviceId: "device-1", rootId: "root-1", relPath: "dir/file.txt" })),
  { type: "directory.search", outcome: "ok", deviceId: "device-1", rootId: "root-1" },
  ...["pairing.approve", "pairing.ack"].map((type) => ({ type, outcome: "denied", deviceId: "device-1" })),
];
const rotation = (rotationPruned) => record({
  type: "audit.overflow", outcome: "rotated", rotationVersion: 1, rotationPruned,
});
const classifiers = [classifyCoveredRecord, classifyCoveredRotationRecord];

test("taxonomy version is fixed at one", () => {
  assert.equal(AUDIT_COVERAGE_TAXONOMY_VERSION, 1);
});

for (const event of observations) {
  test(`exact observation: ${event.type}/${event.outcome}`, () => {
    const value = Object.freeze(record(event));
    assert.equal(classifyCoveredRecord(value), true);
    assert.equal(classifyCoveredRotationRecord(value), false);
    assert.equal(classifyCoveredRecord(Object.assign(Object.create(null), value)), true);
    for (const key of Object.keys(value)) {
      const missing = { ...value };
      delete missing[key];
      assert.equal(classifyCoveredRecord(missing), false, `missing ${key}`);
    }
    for (const key of ["deviceId", "rootId", "relPath", "reason", "srcClass", "rotationVersion",
      "rotationPruned", "intentId", "unknown", "__proto__", "constructor", "prototype",
      "token", "receipt", "ticket", "query", "content", "size", "hash"]) {
      if (Object.hasOwn(value, key)) continue;
      assert.equal(classifyCoveredRecord({ ...value, [key]: undefined }), false, `extra ${key}`);
    }
    for (const outcome of ["ok", "locked", "denied", "rotated", "intent", "aborted", "", null, 1]) {
      const expected = ["auth.login", "auth.stepup"].includes(event.type)
        ? ["ok", "locked", "denied"].includes(outcome) : outcome === event.outcome;
      assert.equal(classifyCoveredRecord({ ...value, outcome }), expected, "outcome branch");
    }
  });
}

for (const pruned of [false, true]) {
  test(`internal exact versioned rotation, pruned=${pruned}`, () => {
    const value = rotation(pruned);
    assert.equal(classifyCoveredRotationRecord(value), true);
    assert.equal(classifyCoveredRecord(value), false);
    for (const key of Object.keys(value)) {
      const missing = { ...value };
      delete missing[key];
      assert.equal(classifyCoveredRotationRecord(missing), false, `missing ${key}`);
    }
    for (const key of ["intentId", "deviceId", "rootId", "relPath", "reason", "srcClass", "secret"]) {
      assert.equal(classifyCoveredRotationRecord({ ...value, [key]: undefined }), false, `extra ${key}`);
    }
    for (const rotationVersion of [0, 2, "1", null, undefined]) {
      assert.equal(classifyCoveredRotationRecord({ ...value, rotationVersion }), false);
    }
    for (const rotationPruned of [0, 1, "true", null, undefined]) {
      assert.equal(classifyCoveredRotationRecord({ ...value, rotationPruned }), false);
    }
    for (const outcome of ["ok", "denied", "intent", "", undefined]) {
      assert.equal(classifyCoveredRotationRecord({ ...value, outcome }), false);
    }
  });
}

test("legacy, unknown, mutation and prefix-lookalike types never count as observations", () => {
  for (const type of ["outcome", "roots.register.ready", "roots.register", "device.revoke",
    "file.write", "file.put", "PUT", "execute", "file.execute", "pairing.mint", "pairing.exchange",
    "pairing.pending_expired", "pairing.delivery_expired", "pairing.deny", "pairing.unknown",
    "pairing.approve.extra", "auth.login.extra", "toString", "__proto__", "constructor", "", null, 1]) {
    for (const classify of classifiers) {
      assert.equal(classify(record({ type, outcome: "ok" })), false);
      assert.equal(classify(record({ type, outcome: "denied", deviceId: "device-1" })), false);
    }
  }
});

test("intent presence is disqualifying even when empty, undefined or nonenumerable", () => {
  for (const value of [record(observations[0]), rotation(false)]) {
    for (const intentId of ["", undefined, null, "intent-1"]) {
      for (const classify of classifiers) {
        assert.equal(classify({ ...value, intentId }), false);
        assert.equal(classify(Object.defineProperty({ ...value }, "intentId", { value: intentId })), false);
        assert.equal(classify(Object.assign(Object.create({ intentId }), value)), false);
      }
    }
  }
});

test("common envelope rejects malformed sequence, timestamp and MAC metadata", () => {
  const bad = {
    seq: [0, -1, 1.5, Number.MAX_SAFE_INTEGER + 1, NaN, Infinity, "1", null, undefined],
    ts: ["", "2026-12-25", "2026-02-30T00:00:00.000Z", "2026-12-25T12:34:56Z",
      "+012026-12-25T12:34:56.789Z", "2026-12-25T12:34:56.789Z\n", "x".repeat(257), 1, null],
    prevMac: ["", "a".repeat(64), "GENESIS\n", null, 1],
    mac: ["", "a".repeat(63), "a".repeat(65), "A".repeat(64), "g".repeat(64), null, 1],
  };
  for (const value of [record(observations[0]), rotation(false)]) {
    for (const [field, values] of Object.entries(bad)) {
      for (const invalid of values) {
        for (const classify of classifiers) assert.equal(classify({ ...value, [field]: invalid }), false, field);
      }
    }
  }
  const next = { ...record(observations[0]), seq: Number.MAX_SAFE_INTEGER, prevMac: "b".repeat(64) };
  assert.equal(classifyCoveredRecord(next), true);
  assert.equal(classifyCoveredRecord({ ...next, prevMac: "GENESIS" }), false);
  assert.equal(classifyCoveredRotationRecord({ ...rotation(true), seq: 2, prevMac: "b".repeat(64) }), true);
});

test("unknown input, inherited fields, accessors and hidden keys fail closed without invoking getters", () => {
  for (const classify of classifiers) {
    for (const invalid of [null, undefined, [], "record", 1, true, () => {}, new Date(), new Map()]) {
      assert.equal(classify(invalid), false);
    }
    for (const value of [record(observations[0]), rotation(false)]) {
      assert.equal(classify(Object.create(value)), false);
      assert.equal(classify(Object.assign(Object.create({ intentId: "hidden" }), value)), false);
      assert.equal(classify({ ...value, [Symbol("hidden")]: true }), false);
      assert.equal(classify(Object.defineProperty({ ...value }, "hidden", { value: true })), false);
      let getterCalls = 0;
      assert.equal(classify(Object.defineProperty({ ...value }, "type", {
        enumerable: true, get() { getterCalls++; return value.type; },
      })), false);
      assert.equal(getterCalls, 0);
      assert.equal(classify(Object.defineProperty({ ...value }, "type", { enumerable: false })), false);
      assert.equal(classify(new Proxy(value, { getPrototypeOf() { throw new Error("proxy refused"); } })), false);
    }
  }
});

test("unexpected and polluted own keys cannot exploit taxonomy lookup", () => {
  for (const key of ["__proto__", "constructor", "prototype"]) {
    const value = JSON.parse(`{"${key}":{"outcome":"ok"}}`);
    assert.equal(classifyCoveredRecord({ ...record(observations[0]), ...value }), false);
    assert.equal(classifyCoveredRotationRecord({ ...rotation(false), ...value }), false);
  }
  const descriptor = Object.getOwnPropertyDescriptor(Object.prototype, "intentId");
  try {
    Object.defineProperty(Object.prototype, "intentId", { configurable: true, enumerable: true, value: "" });
    assert.equal(classifyCoveredRecord(record(observations[0])), false);
    assert.equal(classifyCoveredRotationRecord(rotation(false)), false);
  } finally {
    if (descriptor) Object.defineProperty(Object.prototype, "intentId", descriptor);
    else delete Object.prototype.intentId;
  }
  const extra = "classifierTestInheritedExtra";
  assert.equal(Object.hasOwn(Object.prototype, extra), false);
  try {
    Object.defineProperty(Object.prototype, extra, { configurable: true, enumerable: true, value: true });
    assert.equal(classifyCoveredRecord(record(observations[0])), false);
    assert.equal(classifyCoveredRotationRecord(rotation(false)), false);
  } finally {
    delete Object.prototype[extra];
  }
});

test("event strings have writer-sized bounds and reject raw controls or nonstrings", () => {
  const value = record(observations.find((event) => event.type === "file.read"));
  for (const field of ["deviceId", "rootId", "relPath"]) {
    for (const invalid of [null, undefined, 0, true, {}, [], "x".repeat(257),
      "raw\nvalue", "raw\u007fvalue", "raw\u0085value", "raw\u061cvalue", "raw\u200evalue",
      "raw\u200fvalue", "raw\u202evalue", "raw\u2066value", "raw\ufeffvalue"]) {
      assert.equal(classifyCoveredRecord({ ...value, [field]: invalid }), false, field);
    }
    assert.equal(classifyCoveredRecord({ ...value, [field]: "界".repeat(256) }), true);
  }
  assert.equal(classifyCoveredRecord({ ...value, deviceId: "" }), false);
  assert.equal(classifyCoveredRecord({ ...value, rootId: "" }), false);
  assert.equal(classifyCoveredRecord({ ...value, type: "directory.read", relPath: "" }), true);
  assert.equal(classifyCoveredRecord({ ...value, relPath: "café/報告.txt" }), true);
});

test("admin rejection reasons are bounded error codes, never free-form operation details", () => {
  const value = record({ type: "admin.rejected", outcome: "denied", reason: "VALIDATION" });
  for (const reason of ["FORBIDDEN", "PAIRING_INVALID", "ROOT_OVERLAP", "A".repeat(64)]) {
    assert.equal(classifyCoveredRecord({ ...value, reason }), true);
  }
  for (const reason of ["", "intent", "outcome", "roots.register", "file.write /secret", "bad\ncode",
    "A".repeat(65), null, undefined, 1, {}]) {
    assert.equal(classifyCoveredRecord({ ...value, reason }), false);
  }
});
