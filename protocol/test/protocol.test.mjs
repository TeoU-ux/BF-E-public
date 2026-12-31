import assert from "node:assert/strict";
import { test } from "node:test";
import { PROTOCOL_VERSION, SECURITY_EPOCH, SUPPORTED_MAJORS } from "../dist/index.js";

test("protocol version constants are frozen for v1", () => {
  assert.deepEqual(PROTOCOL_VERSION, { major: 1, minor: 2 });
  assert.deepEqual([...SUPPORTED_MAJORS], [1]);
  assert.equal(SECURITY_EPOCH, 1);
});
