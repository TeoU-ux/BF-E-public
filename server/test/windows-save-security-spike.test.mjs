import assert from "node:assert/strict";
import { before, test } from "node:test";
import { decodeSpikeAcl, runWindowsSaveSecuritySpike } from "../../scripts/windows-save-security-spike.mjs";

let result;
before(() => { result = runWindowsSaveSecuritySpike(); });

test("metadata spike refuses all caller-selected paths and options", () => {
  assert.throws(() => runWindowsSaveSecuritySpike("C:\\not-a-fixture"), /SPIKE_NO_ARGUMENTS/);
  assert.throws(() => runWindowsSaveSecuritySpike({}), /SPIKE_NO_ARGUMENTS/);
});

test("native inspection distinguishes absent, null and empty DACLs without applying them", () => {
  assert.deepEqual(result.descriptorKinds, {
    absent: { present: false, nullAcl: false, aceCount: null },
    null: { present: true, nullAcl: true, aceCount: null },
    empty: { present: true, nullAcl: false, aceCount: 0 },
  });
});

for (const name of ["protected", "inherited"]) {
  test(`${name} DACL/append Deny survives replacement with unchanged matching default owner/group`, () => {
    const item = result[name];
    assert.equal(item.source.dacl.present, true);
    assert.equal(item.source.dacl.nullAcl, false);
    assert.equal(item.source.protected, name === "protected");
    assert.equal(item.source.dacl.aces[0].type, 1);
    assert.equal(item.source.dacl.aces[0].mask, 4);
    assert.equal(item.source.dacl.aces[0].flags & 16, 0);
    assert.equal(item.source.dacl.aces.some((ace) => ace.flags & 16), name === "inherited");
    assert.equal(item.copyDWORD, 0);
    assert.equal(item.flushError, 0);
    assert.equal(item.heldTargetRenameError, 5);
    assert.equal(item.renameError, 0);
    assert.deepEqual(item.afterFlush, item.source);
    assert.deepEqual(item.afterRename, item.source);
    assert.deepEqual(item.originalAfterCopy, item.source);
    assert.equal(item.replacementBytes, "REPLACEMENT");
    assert.equal(item.originalHandleBytes, "ORIGINAL");
    assert.equal(item.denyAppendError, 5);
    assert.equal(item.readDataError, 0);
    assert.equal(item.sourceIdentityUnchanged, true);
    assert.equal(item.replacementIdentityIsTemp, true);
  });
}

test("label evidence is separate from unreadable full SACL and never claims complete SD preservation", () => {
  for (const name of ["protected", "inherited"]) {
    const item = result[name];
    assert.equal(item.label.readDWORD, 0);
    assert.equal(item.label.copyDWORD, 0);
    assert.match(item.label.sddl, /^S:(?:AI)?\(ML;;NW;;;ME\)$/);
    assert.equal(item.label.afterFlush, item.label.sddl);
    assert.equal(item.label.afterRename, item.label.sddl);
    assert.equal(Number.isInteger(item.fullSacl.readDWORD), true);
    assert.equal(item.fullSacl.supported, item.fullSacl.readDWORD === 0);
  }
  assert.equal(result.privateParent, true);
  assert.equal(result.completeSecurityDescriptorPreservation, false);
  assert.equal(result.writeCommitSafetyProven, false);
  assert.equal(result.decision, "DACL_LABEL_FIXTURES_DEFAULT_OWNERSHIP_ONLY");
  assert.ok(result.limitations.some((limit) => limit.includes("differing owners/groups was not tested")));
});

test("owned handles and LocalAlloc outputs are released exactly once before fixture cleanup", () => {
  assert.equal(result.openHandlesAfterCleanup, 0);
  assert.equal(result.allocationsAfterCleanup, 0);
  assert(result.allocationsFreed > 0);
  assert.equal(result.fixtureRemoved, true);
  console.log(JSON.stringify(result));
});

test("ACL decoder golden Deny and malformed buffers stay in JS memory", () => {
  const acl = Buffer.from("02001c00010000000100140004000000010100000000000100000000", "hex");
  assert.deepEqual(decodeSpikeAcl(acl), [{
    type: 1, flags: 0, mask: 4, sid: "010100000000000100000000",
  }]);
  for (const mutate of [
    (b) => b.subarray(0, 7),
    (b) => { b.writeUInt16LE(65535, 2); return b; },
    (b) => { b.writeUInt16LE(2, 4); return b; },
    (b) => { b.writeUInt16LE(0, 10); return b; },
    (b) => { b[17] = 15; return b; },
  ]) assert.throws(() => decodeSpikeAcl(mutate(Buffer.from(acl))), /SPIKE_ACL/);
  let state = 0x54a3952f;
  for (let trial = 0; trial < 1200; trial++) {
    const buffer = Buffer.alloc(trial % 257);
    for (let i = 0; i < buffer.length; i++) {
      state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
      buffer[i] = state >>> 24;
    }
    try { decodeSpikeAcl(buffer); }
    catch (error) { assert.match(error.message, /SPIKE_ACL/); }
  }
});
