import { SecurityStore, type SecurityMetadata } from "./security-store.js";

interface SnapshotOptions {
  stateDir: string;
  pepper: Uint8Array;
}

/**
 * Caller holds the verified offline state lock (the CLI uses withStoppedState).
 * Returned bytes contain private verifier history: encrypted archive use only,
 * never logs/public exports. Core verification is read-only and refuses recovery.
 */
export function exportSecuritySnapshot(opts: SnapshotOptions): Uint8Array {
  return SecurityStore.exportOfflineSnapshot(opts);
}

/**
 * Caller supplies a fresh private destination and holds its offline state lock.
 * The core validates before creating authority/, retains authenticated inert
 * history and removes all grants. Identity/pepper/admin files remain caller-owned.
 */
export function restoreSecuritySnapshot(opts: SnapshotOptions & { snapshot: Uint8Array }): SecurityMetadata {
  const store = SecurityStore.restoreSanitizedSnapshot(opts);
  try { return store.snapshot().metadata; }
  finally { store.close(); }
}
