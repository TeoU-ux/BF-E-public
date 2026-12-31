import assert from "node:assert/strict";
import { test } from "node:test";
import { runAuditCoveragePreflightSpike } from "../../scripts/audit-coverage-preflight-spike.mjs";

test("native Windows read pins qualify only clean offline preflight, never recovery admission", async (t) => {
  const result = runAuditCoveragePreflightSpike();
  await t.test("all present audit segments, authority and identity fixture stay pinned", () => {
    assert.equal(result.pinnedFiles, 6);
    assert.equal(result.pinnedDirectories >= 3, true);
    assert.equal(result.fileShareMode, 1);
    assert.equal(result.directoryShareMode, 3);
    assert.equal(result.identityAndReadsStable, true);
  });
  await t.test("existing authenticated core export and both audit streams verify without writes", () => {
    assert.equal(result.coreExport, "PASS");
    assert.equal(result.authenticatedMetadataMatches, true);
    assert.equal(result.auditCount, 4);
    assert.equal(result.noFileChanges, true);
  });
  await t.test("same-SID native write, growth, rename and deletion fail after strict verification", () => {
    assert.equal(result.fileFaults.length, 6 * 5);
    assert.equal(result.fileFaults.every(({ error }) => error === 32 || error === 5), true);
    assert.equal(result.directoryRenameErrors.length, 3);
    assert.equal(result.directoryRenameErrors.every((error) => error === 32 || error === 5), true);
  });
  await t.test("journal, WAL and SHM are refused before any core export call", () => {
    assert.deepEqual(result.sidecarsRefused, ["-journal", "-wal", "-shm"]);
    assert.equal(result.preexistingSidecarExportCalls, 0);
  });
  await t.test("directory holds do not prevent journal creation; last precheck refuses it", () => {
    assert.equal(result.journalCreatedWhilePinned, true);
    assert.equal(result.lateJournalRefused, true);
    assert.equal(result.lateJournalExportCalls, 0);
    assert.equal(result.lateJournalUnchanged, true);
  });
  await t.test("no proof, writable reopen, pruned acceptance or durability is claimed", () => {
    assert.equal(result.externalIdentityBinding, "NOT_IMPLEMENTED");
    assert.equal(result.writableOpenAttempted, false);
    assert.equal(result.prunedStartupAccepted, false);
    assert.equal(result.crashOrPowerLossQualified, false);
  });
  await t.test("all native handles close and only the generated private fixture is removed", () => {
    assert.equal(result.handlesOpened, result.handlesClosed);
    assert.equal(result.fixtureRemoved, true);
  });
});

test("spike refuses caller paths before touching fixtures", () => {
  assert.throws(() => runAuditCoveragePreflightSpike("C:\\not-approved"), /SPIKE_NO_ARGUMENTS/);
});
