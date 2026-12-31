import assert from "node:assert/strict";
import { before, test } from "node:test";
import { runWindowsReplaceFileSpike } from "../../scripts/windows-replacefile-spike.mjs";

let result;
before(async () => { result = await runWindowsReplaceFileSpike(); });

test("fixture interface accepts no paths or options", async () => {
  await assert.rejects(runWindowsReplaceFileSpike("C:\\not-owned"), /SPIKE_NO_ARGUMENTS/);
  await assert.rejects(runWindowsReplaceFileSpike({}), /SPIKE_NO_ARGUMENTS/);
});

for (const name of ["ordinary"]) {
  test(`${name} auto-inherited DACL: exact bytes, new identity, verified backup and metadata`, () => {
    const item = result[name];
    assert.equal(item.status, "REPLACED");
    assert.equal(item.exactBytes, true);
    assert.equal(item.identityChanged, true);
    assert.equal(item.identityIsTemp, true);
    assert.equal(item.backupVerified, true);
    assert.equal(item.flushed, true);
    assert.equal(item.metadataEqual, true);
    assert.equal(item.matchingDefaultOwnerGroupOnly, true);
    assert.equal(item.labelEqual, true);
  });
}

for (const name of ["protectedDeny", "inheritedDeny"]) {
  test(`${name}: the preinstalled restrictive temp DACL blocks this ReplaceFileW sequence`, () => {
    const item = result[name];
    assert.equal(item.status, "BLOCKED_PREINSTALLED_TEMP_APPEND_DENY");
    assert.equal(item.error, 5);
    assert.equal(item.appendError, 5);
    assert.equal(item.originalUnchanged, true);
    assert.equal(item.originalMetadataUnchanged, true);
    assert.equal(item.labelUnchanged, true);
    assert.equal(item.tempPreserved, true);
    assert.equal(item.backupVerified, true);
    assert.equal(item.flushed, true);
    assert.equal(item.matchingDefaultOwnerGroupOnly, true);
    assert.equal(result.decision, "BLOCKED_REPLACEFILE_PREINSTALLED_TEMP_APPEND_DENY");
  });
}

for (const name of ["readonly", "sparse", "compressed", "encrypted"]) {
  test(`${name}: actual attribute causes pre-write refusal, or explicit capability skip`, (t) => {
    const item = result.attributes[name];
    if (!item.supported) return t.skip(`fixture capability unavailable: Win32 ${item.error}`);
    assert.equal(item.attributeObserved, true);
    assert.equal(item.status, name === "encrypted" ? "ENCRYPTED_FILE" : "UNSUPPORTED_CHMOD");
    assert.equal(item.originalUnchanged, true);
    assert.equal(item.tempCreated, false);
  });
}

test("incompatible external handle returns LOCKED without changing original", () => {
  assert.deepEqual(result.locked, { status: "LOCKED", error: 32, originalUnchanged: true });
});

test("worker precommit parent rename is blocked and sentinel is unchanged", () => {
  assert.equal(result.parentRace.workerAttempted, true);
  assert.equal(result.parentRace.workerError !== 0, true);
  assert.equal(result.parentRace.parentDeleteOpenError, 32);
  assert.equal(result.parentRace.sentinelUnchanged, true);
  assert.equal(result.parentRace.status, "REPLACED");
});

test("worker target exchange before last check refuses the mismatched identity", () => {
  assert.equal(result.beforeCheck.workerError, 0);
  assert.equal(result.beforeCheck.status, "IDENTITY_MISMATCH");
  assert.equal(result.beforeCheck.exchangedUnchanged, true);
});

test("worker exchange after last check records observed residual, never external CAS", () => {
  assert.equal(result.afterCheck.workerError, 0);
  assert.equal(result.afterCheck.status, "OBSERVED_RESIDUAL_OVERWRITE");
  assert.equal(result.afterCheck.originalRetained, true);
  assert.equal(result.externalCompareAndSwap, false);
});

test("create uses absolute class3 root-null non-replacing rename and refuses collisions", () => {
  assert.equal(result.create.error, 0);
  assert.equal(result.create.exactBytes, true);
  assert.equal(result.create.identityIsTemp, true);
  assert.equal(result.create.collisionError, 183);
  assert.equal(result.create.collisionUnchanged, true);
  assert.equal(result.create.collisionIdentityUnchanged, true);
});

test("mock partial namespace failures retain artifacts without blind rollback", () => {
  assert.deepEqual(result.partialFailures.map((item) => item.simulatedState),
    ["TARGET_MOVED", "REPLACEMENT_INSTALLED"]);
  for (const item of result.partialFailures) {
    assert([1176, 1177].includes(item.error));
    assert.equal(item.status, "UNCERTAIN_PRESERVE");
    assert.equal(item.artifactsPreserved, true);
    assert.equal(item.backupVerified, true);
    assert.equal(item.mockOnly, true);
  }
});

test("full SACL and ownership transfer remain unqualified; all owned resources cleaned", () => {
  assert.equal(result.completeSecurityDescriptorPreservation, false);
  assert.equal(result.differingOwnershipTransferProven, false);
  assert.equal(result.fullSacl.status, "OPEN");
  assert.equal(result.openHandlesAfterCleanup, 0);
  assert.equal(result.allocationsAfterCleanup, 0);
  assert.equal(result.workersAfterCleanup, 0);
  assert.equal(result.fixtureRemoved, true);
  console.log("SUMMARY", JSON.stringify(result));
});
