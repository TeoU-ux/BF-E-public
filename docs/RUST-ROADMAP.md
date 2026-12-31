# BF&E Rust roadmap

**31 December 2026 · [R0 baseline recorded](RUST-BASELINE.md).** Prioritize R2 over R1. This plan describes a separate development build. The [security requirements](SECURITY.md) and [protocol](PROTOCOL.md) remain authoritative.

Use Rust where it measurably improves browsing, live updates or Windows resource management. Keep TypeScript responsible for the API, authorization, audit decisions and orchestration. The first decision is whether directory parsing or repeated filesystem access accounts for more of the time users spend waiting.

## What we know

The development checkout already uses a Windows x64 Rust DLL through Koffi. The [preview benchmark](PREVIEW-UPDATES.md) measured **1.038 ms → 0.509 ms** for median line-ending classification on roughly 1 MiB of typical CRLF text. That saved 0.529 ms in one step. The benchmark excluded disk access, decoding, hashing, serialization and transport. Node's byte search remains faster for LF-only and single-line files.

Three observations guide the next experiments:

- List and search run verified scans before slicing the requested page. Later list pages repeat the scan. Faster parsing may have little impact if opening and verifying each entry dominates.
- The watcher scans up to 10,000 entries in short time slices and schedules another pass 80 ms after completion. Measure the cost while an authorized client is connected and nothing changes.
- Verified reads copy 64 KiB chunks and concatenate them. A single bounded Node buffer is a useful comparison before adding native code.

## Proposed ownership

```mermaid
flowchart TD
    Browser[Read-only browser] --> API[Fastify API]
    Android[Native Android client] --> API
    Desktop[Tauri 2 PC client] --> Admin[Loopback admin API]
    API --> Policy[TypeScript authorization and audit]
    Admin --> Policy
    Policy --> Authority[SQLite security authority]
    Policy --> Guard[PathGuard]
    Guard --> Files[Verified Windows file operations]
    Files --> Disk[Windows filesystem]
    Files --> Preview[Rust preview scanner]
    Disk --> Watch[Rust change notifications]
    Watch --> Guard
```

The diagram shows the proposed boundaries. The scanner already exists. The native watcher and expanded Rust file operations are candidates. Windows change notifications carry hints only; PathGuard must verify what may be published.

## R0 — Measure complete requests

The [development benchmark](RUST-BASELINE.md#reproduce) uses disposable fixtures and the authenticated loopback API. Keep real shared files, credentials and live state out of the benchmark.

| Workload | Cases | Record |
|---|---|---|
| Folder listing | 100, 1,000 and 10,000 entries; first and later pages where available | p50/p95 latency, entries verified, budget refusals |
| Filename search | Wide and deep trees; common, rare and absent matches | p50/p95 latency, visited count, partial responses |
| Preview | Small, 1 MiB and 5 MiB UTF-8 files; LF, CRLF, mixed endings and BOM | p50/p95 latency, peak memory, time per processing step |
| Live updates | Connected idle client, isolated edits, bursts and reconnects | CPU time, event-loop delay, notification latency, missed or duplicate events |

Use the same machine, fixture seed, toolchain and request rate for each comparison. Separate cold and warm runs, alternate implementation order and record sample counts. Respect rate limits. Report failures and partial results separately so returning less data cannot look like a speedup.

**Deliverable:** a baseline table and a recommendation for the first prototype. If disk access dominates, skip the decoder experiment and investigate the watcher or repeated scans first.

## R1 — Prototype directory decoding

Compare the existing lazy `decodeDirectoryInformation()` with a Rust parser for bounded 16 KiB `FILE_FULL_DIR_INFO` buffers. Keep Windows handles, policy, traversal and deadlines in the current caller. Include Koffi overhead in timings.

Run both implementations against `server/test/pathguard-marshalling.test.mjs`, including the seeded corpus. Preserve exact UTF-16 names, attributes, record order and errors. A caller stopping early must still be able to consume a valid prefix without failing on an unread malformed record.

**Adopt only if** full list or search requests improve materially with identical results and no regression in the other workload. Preserve filtering before pagination, the two-second budgets, list refusal with `413`, and partial search responses.

## R2 — Prototype Windows change notifications

Compare current polling, adaptive polling and a Rust `ReadDirectoryChangesW` watcher. Use notifications to schedule verified checks. Retain the 250 ms debounce and bounded reconciliation after overflow, missed events or reconnect.

Test create, modify, rename, delete, burst activity, permission revocation and shutdown. A missing entry in a partial scan cannot prove deletion. Confirm that denied paths never reach clients and that revocation stops pending delivery.

**Adopt only if** idle CPU drops while notification latency, reconnect behavior and event correctness meet or improve on the baseline.

## R3 — Reduce verified read overhead

First compare the current chunk assembly with a Node buffer sized from the verified handle. Preserve stat-first limits, short-read handling, final size checks and refusal on unexpected changes. Prototype a Rust reader only if copying or repeated native calls remain significant.

**Acceptance:** byte-identical previews and hashes, unchanged BOM and newline behavior, strict UTF-8 handling, the 5 MiB view and 1 MiB edit caps, and passing Windows read and swap tests.

## R4 — Evaluate Rust ownership of Windows operations

Consider moving whole verified operations into Rust if the earlier experiments justify it. Use scoped ownership to release handles and native allocations on every exit. Compare the existing in-process binding with the restricted helper defined in [Security §4.3](SECURITY.md). Require binary verification, boundary tests and independent security review before adoption.

**Write-back remains blocked.** Rust alone cannot resolve the observed conflict between exclusive access and replacement, or the loss of inherited Windows permissions. Require the Sandbox metadata comparison, full security descriptor preservation, race-safe replacement, locked revalidation, verified backup, replacement-specific audit and native confirmation of the exact bytes. Keep PUT disabled until the separate product gates pass.

## R5 — Build the Tauri 2 PC client

This is the existing Step 17 desktop track. It can proceed independently after its product prerequisites. Reuse the Vite admin UI for roots, connection settings, pairing, devices, audit, backup and server lifecycle. Use loopback admin authentication and step-up checks, with the approved offline command flow for stopped-server operations. The desktop client never writes state files directly.

## Proposed performance targets

| Metric | Improvement over R0 |
|---|---:|
| Large-folder listing p95 | 30% lower |
| Filename search p95 | 30% lower |
| Connected idle watcher CPU time | 70% lower |
| Peak additional memory during large previews | 25% lower |

These are planning targets. Record measured results against both R0 and the simplest improved Node implementation. Prefer the simpler implementation when gains are negligible. Any security or correctness regression rules out adoption.

## Deferred work

- **Audit verification:** profile retained-log scans separately from disk flushes before considering streaming Rust verification. Preserve all durability and recovery checks.
- **Android comparison:** consider shared Rust diff logic only if signed-device measurements show the current native comparison misses its budgets.
- **Keep existing ownership:** Fastify, pairing, SQLite authorization, established cryptographic libraries, Android credential custody and browser UI stay in their current layers. Defer persistent indexing until freshness and access revocation can be demonstrated.
