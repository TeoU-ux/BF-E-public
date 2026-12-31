import assert from "node:assert/strict";
import { before, test } from "node:test";
import { renameLayout, runWindowsWriteSpike } from "../../scripts/windows-write-spike.mjs";

let result;
before(() => { result = runWindowsWriteSpike(); });

test("FileRenameInfo x64 ABI matches header, including flexible UTF-16 member", () => {
  assert.deepEqual(renameLayout, {
    replace: 0, root: 8, length: 16, name: 20, size: 24, pointerSize: 8,
  });
  assert.equal(result.abiNativePointerRoundtrip, true);
});

test("spike refuses caller-selected paths or options", () => {
  assert.throws(() => runWindowsWriteSpike("C:\\not-a-fixture"), /SPIKE_NO_ARGUMENTS/);
});

test("parent chain denies deletion; non-null RootDirectory rejected despite valid absolute control", () => {
  assert.equal(result.parentReadWrite.rename.error, 87);
  assert.equal(result.parentReadWrite.absoluteControl.error, 0);
  assert.equal(result.parentReadWrite.swap.error, 32);
  assert.equal(result.parentReadWrite.directorySwapBlocked, true);
  assert.equal(result.parentReadWrite.sentinelUnchanged, true);
  assert.equal(result.parentReadWrite.identityUnchanged, true);
});

test("parent denying write sharing reports the actual own-rename interaction", () => {
  assert.equal(result.parentReadOnly.rename.error, 87);
  assert.equal(result.parentReadOnly.absoluteControl.error, 32);
  assert.equal(result.parentReadOnly.swap.error, 32);
  assert.equal(result.parentReadOnly.directorySwapBlocked, true);
});

test("strict target exclusion blocks our replacement, not merely external mutation", () => {
  assert.equal(result.targetExclusive.rename.error, 87);
  assert.equal(result.targetExclusive.absoluteControl.error, 5);
  assert.equal(result.targetExclusive.externalOpen.error, 32);
  assert.equal(result.targetExclusive.externalWriteOpen.error, 32);
  assert.equal(result.targetExclusive.targetUnchanged, true);
});

test("delete-shared target permits deterministic name substitution before commit", () => {
  assert.equal(result.targetDeleteShared.externalSwap.error, 0);
  assert.equal(result.targetDeleteShared.externalWriteOpen.error, 32);
  assert.equal(result.targetDeleteShared.boundIdentityUnchanged, true);
  assert.equal(result.targetDeleteShared.nameIdentityChanged, true);
  assert.equal(result.targetDeleteShared.rename.error, 87);
  assert.equal(result.targetDeleteShared.absoluteControl.error, 0);
  assert.equal(result.targetDeleteShared.unknownTargetOverwritten, true);
});

test("owned temporary deletion is handle-bound and gate remains blocked", () => {
  assert.equal(result.disposition.error, 0);
  assert.equal(result.disposition.removedAfterClose, true);
  assert.equal(result.openHandlesAfterCleanup, 0);
  assert.equal(result.fixtureRemoved, true);
  assert.equal(result.decision, "BLOCKED_ROOTDIRECTORY_AND_TARGET_EXCLUSION");
  console.log(JSON.stringify(result));
});
