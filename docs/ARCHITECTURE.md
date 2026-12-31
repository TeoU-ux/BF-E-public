# BF&E Architecture (v4)

This is the **target architecture**. See the [README](../README.md) for
current capabilities and limitations.

## 1. Overview

```mermaid
flowchart TB
  APK["Signed Android APK<br/>Native pairing, transport and confirmation"] -->|"Direct Tailnet IP<br/>pinned hybrid TLS"| DIRECT["APK-only listener"]
  WEB["Phone browser<br/>Read-only token class"] -->|"Serve HTTPS :443"| SERVE["Tailscale Serve"]
  SERVE -->|"Windows loopback only"| BROWSER["Browser-only backend"]
  DIRECT --> API["Shared BF&E service<br/>per-listener routes and credential class"]
  BROWSER --> API
  ADM["ADMIN listener :4701 — loopback only<br/>Argon2id session + CSRF + step-up"]
  CLI["bfe CLI (pair/devices/roots/trust-reset)<br/>admin HTTP client, password prompt"] --> ADM
  API --> AUTH["Pairing (ML-KEM-768 correlation code) + pending devices<br/>per-device tokens · tokenClass · epochs · per-root rights"]
  API --> FS["File Service via pathGuard mechanism<br/>(FFI/helper whole-ops, verify-by-handle)"]
  API --> WATCH["Filesystem watcher (authorized roots, no-follow, debounced)"]
  API --> EX["Execute Runner — Phase 6, flag off"]
  API --> LOG["Audit JSONL + hash chain (intent-before-commit)"]
  ADM --> LOG
  FS --> DISK[("Allowlisted roots (canonical final paths)")]
  API -.-> STATE["%LOCALAPPDATA%\\BF&E\\ state (BFE_STATE_DIR overridable)<br/>config · identity key/cert · pepper · admin.json<br/>tokens · pairing HMACs · audit · backups/ · lock"]
```

The Step 8 browser milestone uses only the Serve surface. The Android editing
demo adds the direct Tailnet listener while keeping Serve available. Both share
one authorization authority; admin stays loopback-only. The APK's credential
stays native, and the browser has a separate read-only credential. See
[Security §9.4](SECURITY.md#94-side-by-side-tailnet-deployment-confirmed-target)
for listener isolation and the choices still open.

## 2. OpenCode pattern mapping (verified in clone; deviations deliberate)

| OpenCode (verified) | BF&E v4 |
|---|---|
| `opencode serve --service` background server; thin TUI/desktop clients (`packages/client/src/service.ts`) | BF&E server with thin APK/browser clients on its own `/api/v1` + `/bridge`. No OpenCode APIs called, no code copied. |
| `service.json` discovery (`id, version, url, pid, password?`) | Local registration `{id, appVersion, protocolVersion, url=API base origin, pid}` — **no secrets**. Phone discovery is QR pairing (explicit-server flow successor), never filesystem reads. |
| Explicit `--server` password (`OPENCODE_PASSWORD`, redacted config) | Per-device 256-bit tokens after PC-approved pairing; custody native-only. |
| Exact-version shared-daemon discipline | Compatibility check: supported majors + `securityEpoch` floor enforced at pairing, REST (epoch on token records), and bridge. No daemon replacement; multiple saved servers by `serverId`. |
| Generated client from protocol; never hand-edit; client deps = protocol only | `protocol/` single contract; browser client generated; APK JS uses typed plugin ops only. Server depends on protocol; clients never import server code. |
| `connectClientMcp` WS: negotiation, backoff reset after initialized, URL tickets for browsers | `/bridge`: floor check, ticket binding/epochs, `sync` resync, filtered watcher events, backoff reset after welcome+sync. APK tickets never reach JS (plugin-internal); URL tickets are browser-only. |

## 3. Pairing & trust ceremonies (normative detail: SECURITY §3, PROTOCOL)

```mermaid
sequenceDiagram
  participant PC as PC (bfe pair + admin)
  participant PH as Phone native plugin
  participant SRV as BF&E server
  PC->>SRV: mint pair secret, scopes fixed (no key material in QR)
  PC-->>PC: QR {serverId,url,fp,pair,proto,securityEpoch,ttl} + countdown
  PH->>SRV: pairBegin: exchange (atomic) + phone ephemeral ML-KEM-768 pubkey
  SRV-->>PH: ML-KEM ciphertext + pending + receipt (native custody only)
  PH-->>PH: decapsulate → correlation code = HMAC(ML-KEM shared secret)
  PC-->>PC: same code computed server-side from retained shared secret
  Note over PC,PH: the owner approves ONLY if codes match (photo-QR attacker differs)
  PC->>SRV: approve (admin session + step-up)
  PH->>SRV: pairPoll receipt header (≤120s window, ack burns receipt)
  SRV-->>PH: device token → Keystore (JS sees only "approved")
```

Identity-change ceremony: known `serverId` + changed origin/fingerprint/mode ⇒
native hard-stop (old vs new shown) + one-time PC recovery code
(`bfe trust-reset`) — a fresh QR alone never suffices. Key-preserving SAN
reissue (§SECURITY 2.2) keeps routine IP changes out of this ceremony.

## 4. Version/epoch enforcement

`securityEpoch` bumps on pairing-policy changes and **every state restore**
(restore also revokes all device tokens/receipts — §SECURITY 5.4). `rightsEpoch`
bumps on any rights/root/writable change and closes stale bridge sockets.
Tokens carry both epochs; REST checks per request; bridge checks at consume,
on privileged frames, and on events publication.

## 5. Components

| Component | Detail |
|---|---|
| `server/` network API | Direct APK listener on the Tailnet IP (default 4700), separate Serve browser backend on loopback. Pairing and bridge are surface-specific; file mutations are APK-only. Development loopback is separate. |
| `server/` ADMIN listener (4701, loopback) | Login/step-up/session+CSRF, pairing mint, approve/deny, device list/revoke, root preview/register, trust-reset. Network listener 404s all `/admin`. |
| `server/src/pathguard.ts` | Windows handle-verified reads and preliminary writes. Production replacement and create semantics are Step 12 targets (SECURITY §§4.1, 4.3). |
| `server/` watcher | Authorized roots only; reparse-no-follow; ignores `.git`/`node_modules`/denylisted; 250 ms debounce; emits filtered `file.changed` (seq/bootId). |
| `protocol/` | Schemas, QR schema, WS messages, errors, version/epoch constants. |
| `client/` | Vite UI + CodeMirror (lazy); transport adapters: `BrowserTransport` (generated fetch client, read-only token class) and `NativeTransport` (typed plugin ops: pairBegin/pairPoll/connect/bfeRequest templates/drafts). No SW (either target). |
| `android/` | Capacitor shell + handwritten Kotlin plugin: OkHttp (pinned, Step 2 lock) for pinned HTTPS/WSS, org.json parsing, Keystore custody, native dialogs (pair confirm, PUT confirm, identity-change), **plugin-owned QR scan Activity** (CameraX + ML Kit as native libraries; camera and paste both terminate inside the plugin — no JS-reachable scanner plugin), draft+recents store. `MainActivity` registers the local plugin and applies WebView settings in code (manifest audit at Step 9B). |
| `bfe` CLI | Admin HTTP client (pair/devices/roots/trust-reset); command classes per SECURITY §5.1b (offline-stopped: enrollment, cert reissue, backup/restore, service install; read-only: audit verify). |
| `pc-client/` (Step 17) | Tauri 2 desktop settings app reusing the Vite admin UI; talks only to the loopback admin listener (session/CSRF/step-up) and orchestrates lifecycle via the §5.1b command plane. Never writes state files directly; the browser admin UI is the same pages as fallback. |
| State dir | SECURITY §5.3 inventory; `BFE_STATE_DIR` + port overrides for scratch/test instances. |

Source entry points: `server/src/index.ts` is built by `@bfe/server`, whose
declared startup command is `npm start --workspace @bfe/server`.
`bridge-hub.ts` owns bridge protocol state; the local `bridge-runtime.ts`,
`root-watcher.ts` and `browser-assets.ts` are pending end-to-end integration.
`protocol/src/browser.ts` feeds `scripts/generate.mjs`; browser session and
reconnect logic live in `client/src/session.ts` and `client/src/bridge.ts`.

## 6. Data flows

- **Browse/read:** plugin template (`bfeRequest`) or browser fetch → auth+epochs
  → rights for rootId → FS pipeline (stat → sniff → fatal decode → hash) → JSON.
- **Save:** JS hands candidate bytes to plugin `putFile` → plugin captures+hashes
  bytes, native confirmation (nonce-bound) → server audit intent (fsynced) →
  pre-save copy to state backups/ → per-path lock → rehash → temp-in-target-parent
  + `FlushFileBuffers` → handle-relative replace (SD preserved) → audit outcome.
- **Organize (planned):** APK-only typed actions cover blank files, folders,
  file rename, same-root move and Recycle Bin. The exact wire contract and
  Windows mechanism need review. The APK has no permanent-delete path.
- **Live:** watcher → filtered `file.changed` frames to authorized sockets only;
  reconnect ⇒ `sync` hash revalidation. Android foreground-only; resume resyncs.

## 7. Settings authority (who may change what)

| Setting class | Examples | Written by | Stored in |
|---|---|---|---|
| **Server-authoritative** | Roots + read/edit scopes, bind/profile, TLS identity management, device tokens/rights/epochs, caps/floors, audit/backup policy | PC only: admin listener (session + step-up for sensitive ops) via PC client or CLI; offline-stopped exceptions per §5.1b | Server state dir (SECURITY §5.3) |
| **Mobile-local** | Editor prefs (font/wrap/line-numbers/theme), default server, app-lock toggle, draft/recents quotas display | APK Settings screen (native encrypted store, keyed by `serverId`) | Phone native encrypted storage |
| **Mobile view-only summary** | Server label, fingerprint short form, profile, root labels + caller's rights, versions/epochs, token expiry | Read from `GET /info` + `/roots`; **no write path with a device token** — changes require PC admin step-up or re-pairing | Derived at runtime |
| **PC-client local** | Window state, recent-admin conveniences | PC client itself | Local app data (no secrets; admin session stays in-memory) |

Enforcement is server-side: tampering with mobile-local storage cannot widen
rights (scope/epoch checks per request, AC-018), and the PC client holds no
state-write shortcut around the admin API/command plane (AC-019).

## 8. Explicit non-designs

No unauthenticated mode · no HTTP secrets · no admin on the network listener ·
no token/ticket/receipt ever returned to page JS · no generic plugin fetch ·
no whole-disk roots · no string-only path checks · no port-forwarding ·
no OpenCode server APIs · no direct-CLI state writes while the server runs.
