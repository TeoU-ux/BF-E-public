# BF&E Protocol v1.2 — REST + Bridge (v4, after 2026-12-16 v3 re-reviews)

Single source of truth: `protocol/`. Browser client generated from it (never
hand-edit generated files; `npm run generate` + drift gate). The APK's native
plugin implements the same operations natively — **no secret-bearing response
(token, receipt, ticket) is ever returned to page JS** (§Native plugin ops).

## Versioning, identity, epochs

- `protocolVersion {major, minor}` + `supportedMajors` + **`securityEpoch`**
  (bumped on pairing-security/policy changes **and on any state restore**).
  Token records carry `securityEpoch` + `rightsEpoch`. Every REST request
  rechecks `securityEpoch` against the server's current value (mismatch ⇒
  `EPOCH_REVOKED` 401, never rolled forward); `rightsEpoch` is **rolled forward
  atomically** by rights edits per SECURITY §3.5 (sockets/tickets are the
  snapshot-enforced surface). Additive = minor; breaking = major.
- `serverId` stable per install; `bootId` per process. Saved servers keyed by
  `serverId`; token bound to `{serverId, trustMode, fingerprint?}` — origin is a
  routing attribute updated only via the confirmed same-identity origin-update
  flow (SECURITY §3.4); any identity-tuple change requires the hard-stop ceremony.
- Handshake: `GET /api/v1/health` (minimal: `{status, protocolVersion}` only —
  no appVersion/serverTime) → pairing (if needed) → pending approval →
  `GET /api/v1/info` (authenticated: `serverId, bootId, protocolVersion,
  supportedMajors, securityEpoch, appVersion`) → bridge `hello/welcome`,
  `sync` resync. Below-floor peers are refused **including at pairing**.

## Transport profiles

`lan-tls` is the direct APK listener on the PC's Tailnet IP (pinned self-signed;
native SPKI, SAN and validity verification). `serve-loopback` is the separate
browser-only loopback backend behind phone-facing Tailscale Serve HTTPS. Both
operate together and enforce their own listener and credential-class policy.
`dev-loopback` is development only. Mode is per saved server (`trustMode`);
switching an existing saved identity requires re-pairing (§SECURITY 3.4).
CORS: off except dev-loopback's
single Vite origin. Host allowlist enforced pre-routing (canonicalized).
Any 3xx from a saved origin = error. Saved-server URLs: https (loopback-dev
excepted), no userinfo/fragment/control chars, ≤2 KB.

## QR pairing payload

```jsonc
{ "v": 1, "serverId": "uuid", "url": "https://<pc-tailnet-ip>:4700",
  "fp": "base64url-sha256-spki (lan-tls) | null (serve-loopback)",
  "pair": "base64url-256bit-secret",
  "proto": {"major":1,"minor":2}, "securityEpoch": 1, "ttlSeconds": 120 }
```

Strict schema validation; unknown/missing fields rejected. No key material for
the correlation code travels in the QR: the phone generates an ephemeral
**ML-KEM-768** keypair at exchange (public key in the exchange request, SPKI DER
base64url); the server encapsulates to it and returns the 1088-byte ciphertext
in the exchange response for the native layer to decapsulate (SECURITY §3.2.3).
Mint the browser payload for the actual Serve origin with `fp: null`. The
APK payload uses the direct origin and its pin. Enrollment on one surface
does not authorize the other.

## Endpoints (network listener)

Auth: `Authorization: Bearer <deviceToken>` presented by the native plugin
(APK) or browser transport — never read from page-JS storage on the APK.
Check order: authentication → epoch checks → rights for `rootId` → server
`writable` (SECURITY §3.5). Browser-class tokens are rejected with `403` on
every filesystem mutation the protocol defines.

The direct server sends `X-BFE-Rights-Epoch` on authenticated APK responses.
The native client requires one positive decimal safe integer on successful
reads and ticket minting. `/info` establishes the current value; an epoch
change ends the session and invalidates its draft key. A missing or malformed
value prevents the read. Update the server before using this APK. Browser
responses and the `/info` JSON shape are unchanged.

| Method & path | Auth | Purpose | Notes |
|---|---|---|---|
| `GET /api/v1/health` | none | `{status:"ok", protocolVersion}` | Rate-bounded (§SECURITY 8.1); the only minimal-disclosure surface |
| `POST /api/v1/pairing/exchange` | pairing secret (≤120 s) | `{pairingToken, deviceName, protocolVersion:{major,minor}, ephemeralPublicKeyB64, tokenClass?}` (`ephemeralPublicKeyB64` = phone ML-KEM-768 SPKI DER unpadded base64url) → `{status:"pending", pendingId, deviceId, receipt, ciphertextB64}` delivered **only to the invoking client custody** (APK: native layer decapsulates, never JS; browser class: page JS per SECURITY §3.6) | A below-floor version is refused before consuming the secret. When supplied, `tokenClass` must match the listener; it cannot select a different credential class. Atomic consume before pending creation; server encapsulates to the phone key and retains the shared secret in memory only. Five failures burn the pairing secret; receipt is separate from `deviceId`. APK: invoked only via plugin `pairBegin`. |
| `GET /api/v1/pairing/status` | header `X-BFE-Receipt: <receipt>` (never query) | Polls ≤30/min: `{status:"pending"\|"approved"\|"failed", deliveryId?}`; approval creates the single outstanding `deliveryId`, and approved polls return it and the same token until ack/expiry (APK: native layer only; browser: sessionStorage per SECURITY §3.6) | Receipt expiry = `min(pending expiry, approval+120 s)`. Expiry before delivery deletes token record + pending + receipt (audited). Pending TTL ≤10 min; deny/expire burns pending+receipt |
| `POST /api/v1/pairing/ack` | header `X-BFE-Receipt` | `{deliveryId}` → `{status:"acked"}` | **Client must persist the token first (Keystore-commit / sessionStorage), then ack.** Ack burns receipt + server token copy. ≤10 attempts per receipt then burn; generic errors; audited without secrets |
| `POST /api/v1/trust/propose` | provisional (no token; TLS pinned-to-QR-fp or system-HTTPS per tuple) | `{serverId, canonicalOrigin, fp, trustMode}` → `{proposalId, expiresInSeconds}` | Identity-change only (§SECURITY 3.4). Creates the pending identity-change the PC admin sees; ≤5/min global; proposal expires ≤10 min; minting a newer proposal for the same serverId supersedes older ones |
| `POST /api/v1/trust/redeem` | provisional (same connection class as propose) | `{proposalId, code}` → `{status:"redeemed"}` | Code = 8-char Crockford-base32 bound to `{proposalId, serverId, canonicalOrigin, fp, trustMode, expiresAt}`, HMAC-stored, single-use, ≤5 attempts then proposal burned. Success only *marks the proposal approved* — saved identity is replaced solely after a subsequent pairing exchange+approval completes under the new tuple. Audited without the code |
| `GET /api/v1/info` | any device token | `{serverId, bootId, protocolVersion, supportedMajors, securityEpoch, appVersion}` | Epoch/floor verification before other calls |
| `GET /api/v1/roots` | read (any granted root) | `[{rootId, label, writable}]` authorized roots only | `writable` display-only |
| `GET /api/v1/list?rootId=&path=&cursor=` | read on root | `{entries:[{name,type:"file"\|"dir",size,modifiedAt}], nextCursor}` | ≤1,000/page; filtered-before-paginate; opaque cursor; no totals; reparse/denied never emitted; `modifiedAt` ISO-8601 UTC |
| `GET /api/v1/file?rootId=&path=` | read on root | `{content, bomPresent, newline, encoding:"utf-8", size, modifiedAt, hash, editable}` | Stat-first; full fatal decode; `newline:"mixed"|"cr"` ⇒ `editable:false` (content returned read-only ≤view cap; above edit cap also `editable:false`); BOM stripped server-side, restored from `bomPresent` on PUT |
| `PUT /api/v1/file` | read+edit on root (apk class only) | Update `{rootId,path,content,bomPresent,baseHash}`; create/copy `{…, baseHash:null}` → `{hash,modifiedAt,size}` | Decoded-byte cap; transport bodyLimit 8 MiB; native confirmation native-held bytes (§SECURITY 3.3); per-path lock + ReplaceFileW/helper (§SECURITY 4.1) |
| `GET /api/v1/search?rootId=&name=&cursor=` | read on root | `{results:[{rootId,path,size,modifiedAt}], nextCursor, partial, visited}` | Literal escaped substring ≥2 chars (never glob); ≤100 results, ≤10,000 visited, 2 s ⇒ `partial:true` outcome; deterministic traversal order; reparse-no-follow |
| `POST /api/v1/bridge-ticket` | read | `{ticket, expiresInSeconds:60}` | Browser JS mints for the browser class only. APK plugin mints internally during `connect`; ticket never reaches APK JS. ≥128-bit, HMAC/hash-stored in memory, bound `{deviceId, tokenClass, rightsEpoch, securityEpoch, rootIds}` |

**Step 12 additions, not part of the current wire contract:** file/folder
creation, file rename, same-root file move and Windows Recycle Bin operations.
The existing PUT create branch covers a blank file once verified. Other
endpoint names and request/response shapes are open. All must be APK-only,
typed, and subject to SECURITY §6.4. No permanent-delete operation is planned
for the first APK.

**ADMIN listener only** (loopback 4701; network listener 404s these paths;
session + CSRF + step-up per SECURITY §5.1):

| `POST /admin/login` · `POST /admin/step-up` · `POST /admin/logout` | password / session | Argon2id verify (m=64 MiB,t=3,p=4); lockout 5→15 min doubling; session idle 15 min / absolute 8 h |
| `GET /admin/devices` | session | List devices incl. pending (correlation-code context, rights, epochs, last-used) |
| `POST /admin/pairing` | session + step-up | Mint single outstanding pairing secret (tokenClass+scopes fixed here) |
| `POST /admin/devices/:id/approve` · `/deny` | session + step-up | Approval requires `{phoneCode}` from the phone display and starts the delivery window only on a match. Denial burns the pending device and receipt. |
| `DELETE /admin/devices/:id` | session + step-up | Revoke: delete token hash, bump epochs as applicable, burn tickets, close sockets **immediately** |
| `POST /admin/roots/preview` · `POST /admin/roots` | session (preview) / session + **step-up** (register) | Preview (canonical path, overlaps, preflight) → register with single-use 5-min preview token |
| `POST /admin/trust-reset` | session + step-up | Issue the one-time recovery code for a **specific pending proposal** (`{proposalId}`), bound to its full tuple `{serverId, canonicalOrigin, fp, trustMode, expiresAt}` (SECURITY §3.4) |

## Errors

Shape: `{error:{code,message}}`. Pre-authz collapse (outside-root/denylisted/
unauthorized-root/unknown rootId) ⇒ byte-identical `403 FORBIDDEN` before any
existence check. Post-authz: `404 NOT_FOUND`, `415 BINARY`, `413 TOO_LARGE`,
`415 UNSUPPORTED_ENCODING`, `409 CONFLICT` (hash/mtime only with read),
`409 CREATE_EXISTS`, `409 LOCKED`, `403 READ_ONLY`, `403 ENCRYPTED_FILE`,
`403 LINK_DENIED`, `426 VERSION_MISMATCH`, `401 AUTH_REQUIRED|EPOCH_REVOKED|
PAIRING_INVALID`, `429 RATE_LIMITED` (+`Retry-After`), `400 VALIDATION`.
Everything else ⇒ generic `500 INTERNAL`; internal reasons audit-only.

## Hashes & encoding

`hash` = SHA-256 exact on-disk bytes (incl. BOM). Read flow: stat → 8 KB prefix
sniff (early binary reject only) → full fatal streaming decode ≤view cap.
UTF-8-only editing; `bomPresent` + `newline` fields are normative (mixed ⇒
not editable). PUT echoes `bomPresent`; server reconstructs BOM bytes.

## Native plugin ops (APK — the only JS→network surface)

Typed, `serverId`-scoped, template-allowlisted; anything else is denied in the plugin:

- `pairBegin(source)` → `{state}` (`source` is obtained natively — scan Activity
  callback or native paste dialog; JS never supplies QR text; parses natively, shows native confirmation +
  correlation code, exchanges, stores receipt natively; returns no secrets)
- `pairPoll(serverId)` → `{state:"pending"|"approved"|"failed", label}`
- `connect(serverId)` → `{connected}` (mints ticket internally, opens WSS,
  forwards events as plugin events; no ticket to JS)
- `bfeRequest(serverId, template, params)` — templates limited to
  `info|roots|list|file|search|putFile`; `putFile` goes through the native
  confirmation state machine (SECURITY §3.3) with plugin-held bytes
- `draftPut/Get/List(serverId, …)` — encrypted native draft store (SECURITY §9.1)
- Denied by construction: `/pairing/*`, `/bridge-ticket`, `/admin/*`, any
  non-template path, any op without a bound `serverId`.

## Bridge WebSocket (`/bridge`)

APK: opened by the plugin (`connect`) — ticket never in JS or visible URLs to
page code. Browser: `wss://<origin>/bridge?ticket=<browser-ticket>` (URL-ticket
exposure accepted for the browser class; verify redaction with canaries across
**all** log sinks, including Fastify, Serve and audit, before rollout).
Tickets: ≥128-bit, hash-stored in memory, bound `{deviceId, tokenClass,
rightsEpoch, securityEpoch, rootIds}`, atomic consume (failed `hello` burns),
consume rechecks not-revoked + epochs; mint ≤30/min/device; ≤2 sockets/device;
frames ≤64 KB; control frames ≤60/min/socket; ping 20 s, reap 90 s silence;
max socket age 1 h. **Rights/epoch change or revocation closes affected sockets
immediately** (4410 rights-changed / 4401 revoked). Identity from the ticket
record — client `hello` fields are never trusted.

```jsonc
// client → server
{ "type": "hello", "protocolVersion": {"major":1,"minor":2}, "appVersion": "0.1.0" }
{ "type": "sync", "openFiles": [{ "rootId": "...", "path": "src/app.ts", "hash": "..." }] }
{ "type": "ping" }
// server → client
{ "type": "welcome", "protocolVersion": {"major":1,"minor":2}, "appVersion": "0.2.0", "bootId": "..." }
{ "type": "stale", "files": [{ "rootId": "...", "path": "...", "reason": "changed" }] }
{ "type": "event", "seq": 42, "bootId": "...", "event": "file.changed", "rootId": "...", "path": "src/app.ts", "kind": "modified" }
{ "type": "error", "code": "VERSION_MISMATCH", "message": "..." }
```

Version **floor** enforced at pairing and every handshake (epoch-carrying tokens
from below-floor issuance are `EPOCH_REVOKED`). Resync: replaces trust in missed
events — missed seq/boot changes revalidate by hash. Backoff 500 ms→10 s, reset
only after `welcome` **and** completed `sync`. Events filtered to the device's
authorized roots. Event **source** is normative: a server-side watcher (Step 7)
over authorized roots only — reparse-no-follow, `.git`/`node_modules` ignored,
250 ms debounce coalescing — with a gate test (PC-side edit ⇒ filtered
`file.changed` at a connected client). Foreground-only liveness on Android.

**Execute envelope (reserved; ADR freezes semantics):** server-generated
device-namespaced server-generated `runId`s returned in the first
`execute.created {runId}` frame; clients send `execute.create {rootId, path,
expectedHash}` only (an optional opaque `clientRef` is correlation-only and
never used for authorization/routing decisions)
(client-chosen runIds are rejected), `execute.cancel {runId}`,
`execute.output {runId, stream, data, seq}`, `execute.exit {runId, code}`.
Disconnect ⇒ runs killed (default; ADR may only tighten). Privileged frames
recheck epochs/rights at create and spawn.

## Rate/size summary

Normative table: SECURITY §8.1. Every surface (health, status, admin login,
list/search calls, bridge control, heartbeats) has a number; "rate limited"
without a number is a gate failure.
