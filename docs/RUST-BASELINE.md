# R0: Windows read API and watcher baseline

31 December 2026 · Windows x64, Node 26.12.1, Rust 1.99.1 · Development checkout

**Test the watcher next (R2).** Median edit delivery rose from 426 ms with 100 files to 1.46 seconds with 1,000. The separate TypeScript decoder replay processed 10,200 synthetic records in 1.26 ms. Defer R1 unless a different workload shows substantial parsing cost. The replay excludes filesystem work and cannot identify which Windows calls cost the most.

## What changed

R0 added two standalone benchmark scripts in the development checkout. This documentation update reports their results and does not ship the scripts, Rust library or any runtime changes. The [Rust roadmap](RUST-ROADMAP.md) now prioritizes a watcher experiment. The native watcher remains proposed.

The demo build and 32 focused tests passed. Gitleaks reported no findings in `server/bench/`. To repeat the focused tests after building, run:

```powershell
node --test server/test/line-endings.test.mjs server/test/read-api.test.mjs server/test/pathguard-marshalling.test.mjs server/test/root-watcher.test.mjs
```

## Reproduce

These commands require the development sources, including `server/native/line_endings.rs` and both scripts below. Use the Windows x64 toolchain listed above with MSVC and the Windows SDK. Run each command separately on an otherwise idle machine. Each script checks its results and removes its own disposable fixtures. No live server state or phone is needed.

```powershell
cd C:\src\bfe
npm run build:demo
node server/bench/read-api.mjs --large-preview
node server/bench/read-api.mjs
node server/bench/watcher.mjs
```

## Authenticated HTTPS

`server/bench/read-api.mjs` uses a temporary loopback listener, a fresh trusted TLS certificate, the required hybrid groups, disposable read-only APK credentials, file-backed stores and real audit appends. Client and server share a Node process. It omits pairing, SQLite authority overhead, Tailnet and phone rendering.

The full run verified 294 successful audit records across 315 requests. Each case has a separately reported first request and 20 warm requests, sequential over keep-alive. The first request does not imply cold filesystem caches. Timing ends when the client receives the response body, before JSON parsing. All times below are milliseconds, using nearest-rank percentiles. PathGuard is timed inside the request; column medians are independent.

| Workload | Warm p50 | Warm p95 | PathGuard p50 | Outcome |
|---|---:|---:|---:|---|
| List 100 | 21.88 | 24.85 | 14.66 | 100 entries |
| List 1,000 | 144.15 | 169.87 | 137.33 | 1,000 entries |
| List 1,500, page 1 | 217.38 | 249.14 | 206.82 | 1,000 entries |
| List 1,500, page 2 | 207.04 | 238.00 | 200.50 | 500 entries |
| List 10,000 | 1,367.68 | 1,448.71 | 1,363.76 | 413 on all 21 attempts |
| Wide search, common | 36.55 | 44.72 | 31.62 | Partial, 100 matches, 1,000 visited |
| Wide search, rare | 6.08 | 9.01 | 1.69 | 1 match, 1,000 visited |
| Wide search, absent | 5.41 | 6.58 | 1.25 | 0 matches, 1,000 visited |
| Deep search, common | 57.77 | 61.79 | 42.65 | Partial, 100 matches, 102 visited |
| Deep search, rare | 15.84 | 17.32 | 11.52 | 1 match, 1,010 visited |
| Deep search, absent | 14.36 | 16.84 | 10.07 | 0 matches, 1,010 visited |
| 4 KiB LF | 5.36 | 6.27 | 0.99 | Complete |
| 1 MiB CRLF | 11.41 | 12.86 | 1.87 | Complete |
| 1 MiB mixed with BOM | 13.90 | 20.48 | 2.03 | Complete |
| 5 MiB CRLF | 33.48 | 41.49 | 5.15 | Complete |

Both pages call `listVerified` before slicing. Each successful page therefore verifies the entire flat fixture, inferred from the implementation and known contents. The benchmark counts returned entries directly. At exactly 10,000 candidates the existing scan budget is exhausted and the list refuses an incomplete page. Keep refusal timings separate from successful listings.

For 1 MiB CRLF, median audit append took 1.33 ms. A separate in-memory replay measured decode 0.19 ms, classification 0.35 ms, hash 0.50 ms and content serialization 0.64 ms. These are standalone estimates and cannot be subtracted from the request as an exact breakdown.

The isolated 5 MiB run verified 21 reads. Current RSS before requests was 93,228 KiB; process high-water RSS through the requests was 335,240 KiB. This includes setup, 21 client responses, server allocations and garbage collection. It cannot establish the server-only or per-request memory target.

## Watcher

`server/bench/watcher.mjs` runs the actual watcher, PathGuard and bridge with an in-memory authority, registry and socket. Each of three fresh trials per size waits for two fully enumerated inventories before measuring idle time, then checks two isolated edits, three writes each to ten files, an offline edit, reconnect sync and a subsequent edit. All 78 expected events arrived once. All six reconnects identified the offline change and excluded the unchanged file.

| Files | Idle CPU ms/s p50 | Idle loop delay p95 range | Isolated edit p50 | Burst completion p50 | Reconnect sync p50 |
|---|---:|---:|---:|---:|---:|
| 100 | 54.11 | 30.82–31.67 ms | 426 ms | 437 ms | 10.86 ms |
| 1,000 | 186.59 | 31.56–32.01 ms | 1,464 ms | 1,541 ms | 10.69 ms |

Each isolated-edit column uses six measurements. Each burst counts once at its last delivery. Reconnect excludes the subsequent inventory wait. Idle samples cover two seconds each; 1,000-file CPU varied from about 47 to 287 ms/s. Repeat longer, alternating trials before judging the proposed 70% CPU reduction.

## Next experiment

Compare current polling with adaptive polling and Windows notifications on the same fixtures. Measure idle CPU and edit delivery together. Preserve debounce, authorized path checks and bounded rescan after overflow or reconnect. Include denied entries, revocation, deletion and shutdown tests before any production change. See the [Rust roadmap](RUST-ROADMAP.md).
