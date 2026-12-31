# BF&E Security (v4 — revised after the 2026-12-16 v3 re-reviews)

> Honesty rule: no design is "unhackable". This doc specifies mechanisms for
> every claim and states residual risks plainly (§11). Both v3 re-reviews
> (code-reviewer + security-reviewer) returned **Block**; v4 closes their
> Critical/N-C and High items — the confirming re-review decides build readiness.

## 1. Threat model (unchanged in scope, tightened in §11)

LAN/tailnet attacker (sniff/MITM/spoof) · unauthenticated probing/brute force ·
path traversal/NTFS tricks incl. resolved-path attacks · secret theft · root
overlap → code execution · token theft via WebView JS/XSS · silent overwrite ·
DoS/resource exhaustion · supply-chain/native-code risk · backup theft ·
admin-plane compromise · social engineering of trust ceremonies.

## 2. Transport & server authentication

1. **No secret crosses unauthenticated HTTP** — pairing secret, receipt, device
   token, file content, PUT bodies, bridge tickets, admin credentials. Only the
   minimal unauthenticated health check can use network cleartext. The documented
   same-PC loopback HTTP surfaces are local admin, `dev-loopback` for development,
   and the dedicated browser backend behind Serve HTTPS (§9.4). None may bind
   to an external interface; Serve must never proxy admin. Browser use over the
   self-signed direct listener is unsupported. Serve is required by Step 8.
2. **TLS identity profile (pinned, Step 3 implements, Step 2 proves tooling):**
   - Generation: pinned **OpenSSL** (exact version+path in the Step 2 lock table;
     Node stdlib cannot mint X.509 — never improvise another tool mid-step).
   - Key: **ML-DSA-65** (FIPS 204, post-quantum), generated **once** via pinned
     OpenSSL 3.5.9 `genpkey -algorithm ML-DSA-65`, stored `state/identity.key`
     (owner-only ACL). `EC-P256` remains a config fallback **only** until the
     Android ML-DSA-cert interop spike passes (README.md) — fallback keeps
     PQ-hybrid transport but classical signatures (residual §11).
   - Cert: ML-DSA-signed self-signed X.509, validity 397 days, SANs = every
     configured bind name/IP at issue time. **Reissue on bind/SAN change
     preserves the same key**, so `SHA-256(SPKI)` (the pin) is unchanged by
     IP/DHCP churn — no re-pairing.
   - **PQ transport (server-side proof, 2026-12-18):** TLS 1.3 only, server groups restricted
     to `X25519MLKEM768:SecP256r1MLKEM768` (`ecdhCurve`); hybrid client negotiates
     `X25519MLKEM768`, classical-only client is rejected (handshake alert 40).
      No classical-group fallback on the direct pinned APK listener. The
      negotiated group must be audit-logged; that wiring is outstanding.
      Android's hybrid negotiation gate remains fail-closed (see
      [current state](../README.md)). The Serve edge is
      a distinct browser HTTPS boundary and does not prove native hybrid TLS.
   - Direct native verifier accepts iff: SPKI pin matches **and** cert validity
     window is valid **and** SAN matches the dialed host. Expiry is enforced
     even under pinning.
   - Key-compromise rotation = new keypair (new fingerprint) → every phone hits
     the identity-change ceremony (§3.4). There is no silent rotation path.
3. **Trust modes per saved server** (`trustMode` in the native registry):
    `pinned-selfsigned` (APK direct Tailnet IP: SPKI pin + SAN + validity) or
    `system-https` (system trust + SAN hostname, no SPKI pin). Switching a saved
    identity's mode requires re-pairing with the PC recovery code (§3.4).
4. **Listener profiles:** `lan-tls` (existing name; first-demo HTTPS binds to
    the explicit PC Tailnet IP only) · `serve-loopback` (browser-only backend
    on `127.0.0.1`, behind Serve) · `dev-loopback` (development/tests only).
    Direct APK and Serve browser listeners coexist under one server authority
    while enforcing separate Host/Origin, credential-class and route policies.
    No wildcard or physical-LAN bind for the demo. Admin remains a separate
    loopback listener. Adding the browser surface does not change the APK's
    saved identity. The exact listener/port layout is open design (§9.4).
5. **Host/Origin/CORS (canonical entries per profile):** per-listener Host
   allowlist enforced before routing (lowercase; trailing dot rejected):
    - `lan-tls`: exactly `<configured-tailnet-ip>:<configured-api-port>` — no others.
   - `serve-loopback`: exactly the Serve hostname as proxied
     (`<host>.<tailnet>.ts.net`, with or without `:443` — the exact forwarded
      form is recorded at the Step 8 probe and frozen in config); **loopback
     names are not admitted on this profile** except `GET /api/v1/health`.
     Non-WS requests bearing an `Origin` that is neither absent (native plugin)
     nor the Serve origin are rejected.
   - `dev-loopback`: `127.0.0.1:<port>`, `localhost:<port>`, `[::1]:<port>`.
   CORS off in production profiles; the only CORS origin ever allowed is the
   Vite dev origin `http://localhost:5173` and only in `dev-loopback`.
   WS upgrade validates `Origin` when present. Any 3xx from a saved origin = error.
6. **Browser/admin serving hardening:** static client root confined to the build
   output dir (resolved-path check, dotfiles 404, no directory listing, `/api`
   and `/admin` never fall through to the SPA fallback). Headers on browser and
   admin responses: `Content-Security-Policy: default-src 'self'; script-src
   'self'; style-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self'
   data:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'`
   (the style exception exists for CodeMirror-injected styles and is revisited
   if it can be removed), `X-Content-Type-Options: nosniff`,
   `Referrer-Policy: no-referrer`; `index.html` served `Cache-Control: no-cache`.

## 3. Pairing, tokens, custody (mechanisms, not intentions)

### 3.1 Issuance (`bfe pair`, PC-side, Step 5)

- QR payload ≤2 KB: `{v, serverId, url, fp, pair, proto, securityEpoch,
  ttlSeconds}` — `pair` = 256-bit CSPRNG secret. **No key material in the QR**
  for the correlation code: the phone's ephemeral ML-KEM-768 keypair is
  generated at exchange time (§3.2.3), keeping the QR small and scannable.
- Exactly one outstanding pairing secret + one pending device; minting again
  invalidates both (and any receipts). TTL ≤120 s for the secret; pending
  devices expire ≤10 min after exchange. **No short PIN/manual code** — manual
  fallback is pasting the full payload.
- Scopes fixed server-side at mint: admin picks `tokenClass` (`apk`|`browser`),
  roots, and `rootId → {read, edit}`. Server persists only HMAC-SHA-256(secret,
  pepper) bound to `{serverId, scopes, tokenClass, expiresAt}`. The exchange
  request cannot propose scopes.

### 3.2 Exchange → pending → approval (native-only state machine)

1. **Native plugin only** handles pairing: `pairBegin(source)` — where `source`
   is obtained **natively** (plugin-owned scan Activity callback or native paste
   dialog; JS never supplies QR text) — parses/validates
   the QR natively, performs the exchange over pinned TLS, stores the receipt
   in native private storage (never JS), and returns only `{state:"pending"}`.
   JS has no pairing/status operations and generic `bfeRequest` **denies**
   `/pairing/*` and `/bridge-ticket` paths (plugin-enforced template allowlist, §3.5).
2. Exchange is an atomic compare-and-delete of the pairing secret **before**
   pending creation; `{pairingToken, deviceName, ephemeralPublicKey}` where
   `ephemeralPublicKey` is the phone's ephemeral **ML-KEM-768** public key
   (SPKI DER base64url, 1206 B). Max 5
   failed attempts per secret then burn; backoff 1 s→32 s; all failures audited.
   `deviceName` is display-only: 1–32 chars after stripping control/bidi/format
   characters (incl. Unicode Cf/Zl/Zp and U+202A–202E, U+2066–2069), length-capped,
   rendered as text (never HTML) on both screens. Identity is server `deviceId`.
3. **Correlation code (anti-photographed-QR, post-quantum, encoding frozen):**
   phone native generates an ephemeral **ML-KEM-768** keypair per attempt and
   sends its public key as **SPKI DER base64url** (1206 B) at exchange. The
   server **encapsulates** to that key (`crypto.encapsulate`), returns the
   1088-byte ciphertext in the exchange response (native layer only on APK),
   and retains the 32-byte shared secret in **memory only** for the pending
   lifetime to compute the PC-side code. The phone **decapsulates** with its
   private key. Shared secret = the raw 32-byte ML-KEM output.
   `code = zeroPad6( uint32BE(HMAC-SHA256(shared, "bfe-pair-code")[0..4]) mod 1_000_000 )`.
   Phone ephemeral **private** key is persisted wrapped with the receipt in
   native custody until the pending record reaches a terminal state (process
   death must not lose the ability to display the code); the server-side shared
   secret is memory-only, so a **server restart invalidates pending**
   devices (phone poll ⇒ `failed`, explicit re-pair). A Node↔Kotlin golden
   test vector for this derivation is a Step 2B/5 fixture (server half proven
   2026-12-18: encapsulate/decapsulate agree, wrong-key code differs). An attacker who
   photographed the QR but exchanges from a different device derives a
   **different code**; the owner approves only when the PC code matches the phone
   screen. The code is a comparison signal, not a credential — never sent anywhere.
4. Approval (admin plane, §5) activates the device token. The token is delivered
   to the pending receipt holder via `GET /api/v1/pairing/status`
   (endpoint-table entry, header `X-BFE-Receipt: <receipt>`, never a query):
   - Receipt = independent 256-bit CSPRNG secret minted **at exchange and
     returned in the exchange response** (APK: to the native layer only, stored
     in native custody, never JS; browser class: to page JS per §3.6 accepted
     exposure), stored server-side only as HMAC(pepper), bound to
     `{pendingId, deviceId, serverId, fp, tokenClass, expiresAt}`.
     **`deviceId` is never a receipt.** Receipt expiry =
     `min(pending expiry, approval time + 120 s delivery window)`.
   - Post-approval delivery window ≤120 s: the **first** status poll after
     approval creates `deliveryId` (single outstanding delivery per pending
     record; a repeated poll returns the same `deliveryId` + token until ack
     or window expiry — lost-response recovery). Polls ≤30/min, ack attempts
     ≤10 per receipt then burn (all audited, generic errors).
     **Normative ordering (native): Keystore-commit the token, *then* ack**
     (`POST /api/v1/pairing/ack {deliveryId}`, same receipt header, burns
     receipt + server-side token copy). Browser: same order in `sessionStorage`
     then ack (performed by browser code — accepted exposure, §3.6).
   - Window expiry before delivery **deletes the server token record + pending
     record + receipt** (audited) — no orphaned device rows, no duplicate
     devices on re-pair. After ack, the token exists solely in client custody
     (hash server-side). Deny/pending-TTL expiry likewise burns pending+receipt;
     the phone's next poll learns `failed` (generic). Lost exchange response
     (no receipt ever held) ⇒ explicit re-pair (mint anew); no silent re-issue.
     Server restart invalidates pending records (memory-only ML-KEM shared secret, §3.2.3).
5. Device token: 256-bit CSPRNG base64url; server stores
   `HMAC-SHA-256(token, pepper)` + `{deviceId, tokenClass, securityEpoch,
   rightsEpoch, expiresAt (apk ≤12 mo; browser ≤12 h), createdAt, lastUsedAt,
   lastUsedIp}`. Constant-time comparison. Constant-time lookup by hash index.

### 3.3 Token custody (native plugin — no secret-returning ops for JS)

- Handwritten Kotlin plugin ops exposed to JS are **typed and minimal**:
  `pairBegin`, `pairPoll` (returns only `pending|approved|failed` + server label),
  `connect(serverId)` (plugin internally mints any bridge ticket and opens WSS —
  **no ticket/token/receipt is ever returned to JS**), `bfeRequest` restricted to
  an enforced template allowlist (`GET info/roots/list/file/search`, `PUT file`),
  `draftPut/draftGet/draftList` (see §9.2), `bridge` event subscription.
  Every op takes `serverId`; the plugin resolves
  `{origin, trustMode, fingerprint, token}` from its native registry and refuses
  cross-server confusion. One active bridge socket at a time per device.
- **Native confirmation state machine (PUT/execute):** the plugin — not JS —
  captures the exact request bytes, hashes them, stores a single pending
  confirmation `{nonce(128-bit, 60 s, single-use), serverId, rootLabel, relPath,
  op, size, oldHash, newHash, lineDeltaSummary}` and shows a **native dialog**
  (no foreground activity ⇒ fail closed). Approve ⇒ the plugin itself forwards
  the captured bytes with the nonce; JS cannot substitute path/body after the
  dialog. Prompt rate limit: ≤1 pending, min 6 s between prompts. For PUT the
  dialog shows path, size, before/after SHA-256 (truncated), and added/removed
  line counts; full content verification remains the user's own editor state —
  stated honestly (§11).
- **Browser custody (accepted weaker surface):** `tokenClass: browser` tokens are
  minted only via the browser ceremony (§3.6), enforced server-side: rights
  intersected to **read-only**, `expiresAt ≤12 h` regardless of admin selection,
  stored in `sessionStorage`. No Keystore-equivalent claim is made for browsers.
- Keystore keys: AES/GCM keys are non-exportable, invalidated on lock-screen
  credential change by design; invalidation is detected, local secrets wiped,
  and re-pairing is required (flow in PRODUCT).

### 3.4 Trust ceremonies (first use, mode switch, identity change)

- A **fresh QR alone never overwrites a saved server with the same `serverId`**.
  If `serverId` matches a saved entry but the **trust tuple**
  `{serverId, canonicalOrigin, fp, trustMode}` differs, the native layer
  hard-stops ("identity changed for a saved server": old vs new tuple side by
  side) and the **online recovery flow** runs — there is no offline/shared-secret
  variant in v4.1:
  1. The plugin opens a **provisional** connection to the new tuple (TLS pinned
     to the QR `fp` for `lan-tls`, system-trust for Serve) used *only* for
     `/api/v1/trust/propose` — no token, no file ops are possible on it.
  2. The (genuine) new server stores a pending identity-change
     `{proposalId, serverId, canonicalOrigin, fp, trustMode, expiresAt ≤10 min}`
     (HMAC-surrogate state in memory+state §5.3) and surfaces it on the PC
     admin screen. A spoofed server's proposal never reaches the owner's PC, so no
     code can ever be issued for it.
  3. the owner issues the code in admin (`POST /admin/trust-reset`, step-up): 8-char
     Crockford-base32 (40-bit), bound to `{proposalId, serverId,
     canonicalOrigin, fp, trustMode, expiresAt}`, stored only as
     HMAC-SHA-256(code, pepper). ≤5 redemption attempts per proposal, then burn.
  4. Phone redeems over the provisional connection
     (`POST /api/v1/trust/redeem {proposalId, code}`, same TLS) — single-use,
     attempt-burned, fully audited. Success marks the proposal approved;
     **the saved identity is replaced only after a subsequent normal pairing
     exchange + PC approval completes under the new pin/mode** (the PC mints a
     fresh pairing secret for that step). Failure/timeout leaves the old saved
     identity untouched.
  5. AC-016 negative fixtures (gate): wrong code, code-for-other-tuple,
     replay after success, 6th attempt on a burned proposal, QR alone ⇒ no
     overwrite. Rate limits: propose ≤5/min global, redeem attempts burn per above.
- **Origin-only changes (same `serverId`, same pin/trustMode, same key):** a
  *saved-origin update path* exists and is the routine DHCP case — when a QR/
  manual entry presents the same `serverId` + same SPKI pin (or same Serve
  hostname trust) with a different IP-literal origin, the native dialog shows
  "server address changed: old → new (same identity fingerprint)" and, on the owner's
  confirmation, updates the stored origin **keeping the token** (tokens bind to
  `{serverId, trustMode, fp}`, with origin as a confirmed routing attribute —
  PROTOCOL). Manual origin *editing* to a different identity still wipes the
  token and forces re-pairing (same as before). Key-preserving SAN reissue
  (§2.2) covers the common case; the update dialog covers IP-literal leftovers.
  Clarification (freeze): a **Serve hostname change is never origin-update-eligible** — token retention via origin update requires an identical pinned SPKI in `lan-tls`; Serve origin/mode changes always take the hard-stop + recovery flow. Any fingerprint/mode change always takes the hard-stop flow above.

### 3.5 Scopes & epochs

Token record rights: `rootId → {read, edit}`, fixed at mint. Check order per
request: authentication → token `securityEpoch` == server current (else `401`
epoch-revoked; bump on pairing-security changes and on any restore, §5.4) →
device rights for `rootId` → server-side `writable`. Browser tokens: `edit`
intersected out at issuance **and** rejected on every filesystem mutation.
File-organization permissions are server-authoritative; the representation
must be approved before adding operations (§6.4). Bridge sockets
carry `rightsEpoch`; any rights/root/writable change bumps it, closes affected
sockets (close 4410), and privileged frames recheck it. Max socket age 1 h
(then re-ticket via native `connect`).
**Roll-forward rule (normative):** a rights edit performed through the admin
plane atomically rewrites every affected token record's `{rights, rightsEpoch}`
in the same transaction as the bump — unaffected devices keep working, affected
devices pick up new rights on their next REST request, and only their **bridge
sockets** (ticket snapshots) are closed/re-ticketed. `securityEpoch` bumps
never roll forward: pre-bump tokens die (`EPOCH_REVOKED`) by design.

### 3.6 Browser enrolment ceremony

Browser cannot scan: `bfe pair --browser` prints the full pairing payload text
for paste into the same-origin browser Connect screen (Serve/loopback-dev origin
only). The pasted secret transits page JS — this exposure is **accepted and
stated** for the browser class only (read-only, ≤12 h). Browser pairing uses the
same pending→approve flow (correlation code shown in the browser UI; weaker
assurance than native, accepted for a read-only 12 h credential). No dev-token
backdoor endpoint exists at any phase.

## 4. Filesystem defense

### 4.1 Pipeline (per operation)

1. **Schema-segment rejects** on the requested relative path: `\`, `:`, control/
   NUL, leading `/`, drive/UNC/`\\?\`, `.`/`..`, trailing dot/space, reserved
   device names (post-strip, incl. extensions), `~<digit>` 8.3 pattern.
   (Enumerated filenames containing Unicode Cf/bidi controls are legal on
   Windows and pass the API exact; clients must **display-sanitize** them —
   strip Cf/bidi controls for rendering only, never for path use.)
2. **Denylist on requested segments** (§7.1), matcher over segment **sequences**
   (§7.1), case-folded Windows-ordinal.
3. **Whole-operation native enforcement:** reads, writes, replaces, and directory
   enumeration are performed by the Step 4 mechanism (in-process FFI via pinned
   koffi calling `CreateFileW`/`GetFinalPathNameByHandle`/
   `GetFileInformationByHandle`/`ReplaceFileW`/`SetFileInformationByHandle`/
   `FlushFileBuffers`/`GetSecurityInfo`/`SetSecurityInfo`/`FindFirstFileEx`, **or**
   a whole-operation native helper — decided by the spike against the criteria
   in §4.3; no string fallback).
   The mechanism must: open reparse-aware; verify the final DOS path (strip
   `\\?\`, normalize) is under the root's final path; **re-run schema+denylist on
   every segment of the final resolved path** (root prefix stripped); verify
   intermediate components below the root are not reparse points; reject files
   with `nNumberOfLinks > 1` (hardlink rule, code `LINK_DENIED` post-authz);
   read via the verified handle only.
4. **Enumeration:** `list`/`search` never descend into reparse directories and
   withhold every candidate until its final path passes steps 1–3 (name/size/
   mtime of denied or outside entries are never emitted). Search traversal is
   reparse-no-follow with the §8.1 budgets.
5. **Writes (same-volume, handle-bound):** the replacement temp is created with
   `CREATE_NEW` + random name **in the verified target parent directory** (same
   volume by construction — state-dir staging would make `ReplaceFileW`
   cross-volume-impossible for e.g. C:-state → E:-root saves); the parent is
   opened and verified by handle. Sequence: pre-save copy of the current file
   (read via verified handle) into state `backups/` → write temp → copy the
   original security descriptor to the temp (`Get/SetSecurityInfo`) →
   `FlushFileBuffers(temp)` → **per-path lock held across rehash + replace** →
   replace via handle-relative rename (`SetFileInformationByHandle` /
   `FILE_RENAME_INFORMATION_EX` with `RootDirectory` = verified parent handle),
   falling back only to re-verify-parent+target-final-paths *at the replace
   instant* under the same lock (residual window documented, swap-fixture-tested).
   EFS-encrypted, sparse, reparse, or custom-SD targets are rejected pre-write
   (`ENCRYPTED_FILE`/`UNSUPPORTED_CHMOD` post-authz codes) when SD preservation
   cannot be proven; sharing violations map to `409 LOCKED`. Creates require
   `baseHash: null` and `CREATE_NEW` semantics under the same lock (no
   check-then-create window). Pre-save copies: single rolling copy per file in
   state `backups/`, named `SHA-256(canonicalPath).bak` + `.meta.json`, total
   cap 500 MiB (oldest pruned), never API-visible. Spike fixtures add:
   cross-volume target (state on C:, root on E:), swap-at-replace-instant.

### 4.2 Root registration

Canonical final volume path shown to the owner for confirmation (`bfe roots add`
preview-token flow, §5.1). Reject: UNC/network/SUBST roots; roots overlapping in
**either direction** the state dir, code/install dir, keystore dir, or any
enumerated credential dir (§4.4). Overlapping user roots: **rejected** (no
warn-and-continue, no precedence ambiguity). Removable/sync-placeholder roots
warned. Startup revalidates volume+final path; failures close the root with a
PC-side warning. `rootId` = random UUID; labels validated (≤64 chars, no
separators/drive patterns, display-spoof stripped per §3.2).

### 4.3 Spike pass criteria (Step 4 gate — all must pass, live)

Junction-dir `list`/`search` withholding; internal junction → `.git/hooks`
final-path denial; hardlink-to-outside rejection; junction-swap-during-PUT race
loop (instrumented delay) without overwrite; ADS, trailing-dot, 8.3 (enabled
volume), subst, `\\?\`/UNC, reserved-name, uppercase `.ENV` fixtures; explicit-Deny
ACE preserved across save; EFS/compressed/read-only/locked targets correctly
rejected or preserved. FFI/helper identity, version, and binary hashes are
recorded in the lock table; marshalling is fuzz/golden-tested. A helper, if
chosen, exposes whole operations only (`read|write|replace|listDir|searchWalk`
with rootId+segments), IPC over a named pipe ACL'd to the owner's SID with a per-boot
256-bit secret, no arbitrary-path primitive. The chosen mechanism joins the TCB
statement in §11.

### 4.4 Credential directories (any overlap either direction refused)

`%USERPROFILE%\.ssh`, `%USERPROFILE%\.gnupg`, `%APPDATA%\gnupg`,
`%USERPROFILE%\.aws`, `%USERPROFILE%\.azure`, `%USERPROFILE%\.kube`,
`%USERPROFILE%\.docker`, `%USERPROFILE%\.config\gh`, state dir, code/install dir,
keystore dir `%USERPROFILE%\.bfe`, and browser-profile roots (Chrome `User Data`,
Edge `User Data`, Firefox `Profiles` under `%LOCALAPPDATA%`/`%APPDATA%`).
Writes to `.git/hooks/**`, Startup folders, and the state dir are denied by
canonical path regardless of patterns.

## 5. Administration & server state

### 5.1 Admin plane (loopback listener 4701 only)

- Network listener returns **404 for all `/admin` paths**. Admin listener binds
  `127.0.0.1` only (plus `[::1]` when configured). Exact Host allowlist:
  `127.0.0.1:4701`, `localhost:4701`, `[::1]:4701` — canonicalized (lowercase;
  trailing dot rejected; missing/foreign Host rejected before routing; `Origin`,
  if present, must match the same set). Browser DNS-rebinding to loopback is
  stopped by Host validation, never by a static header alone.
- **Session:** `POST /admin/login` (Argon2id **m=64 MiB, t=3, p=4**, hash in
  `state/admin.json` — inventoried §5.3) → opaque 128-bit session id in cookie
  `bfe_admin` (`HttpOnly; SameSite=Strict; Path=/admin` — deliberately **not**
  the `__Host-` prefix, which would require `Path=/` + `Secure` and is invalid
  over loopback HTTP), idle 15 min / absolute 8 h. The session id **rotates on
  login and on every successful step-up**. State-changing calls require header
  `X-BFE-CSRF: <per-session 128-bit token issued at login>` (not a static
  header). **Step-up:** pairing mint / approve / deny / revoke / trust-reset /
  **roots register** require password re-entry within the last 5 min
  (`POST /admin/step-up`); roots *preview* is session-only.
- **Lockout (one shared counter):** failed logins **and** failed step-up password
  entries both count toward the same lockout: 5 failures ⇒ 15 min, doubling
  (cap 4 h); audited. Admin login rate also capped per §8.1. Step 3 exit proof
  includes a real browser admin login against the loopback listener.
- **CLI funnel:** `bfe pair/devices/roots/trust-reset` are **HTTP clients of the
  admin listener** (hidden password prompt, in-memory session only — no password
  on the command line or in env files). The sole offline exception is first
  enrollment / `set-password` **with the server stopped and the state lock
  held** (`bfe admin set-password` refuses to run against a live server);
  the running server re-reads `admin.json` when its mtime changes, so no
  restart ambiguity exists. There is no direct-state-write admin path in v4.
- Root add: `bfe roots add <path>` → admin `preview` (canonical path, overlaps,
  preflight warnings) → the owner confirms in the CLI → `register` with the single-use
  5-min preview token. Deny-pending and list/revoke are explicit Step 5 deliverables.

### 5.1b Command plane (normative — every `bfe` command is exactly one row)

| Class | Commands | Rule |
|---|---|---|
| **HTTP funnel** (admin session; step-up where marked) | `pair` mint (step-up), `devices list`, `devices approve/deny` (step-up), `devices revoke` (step-up), `roots preview` (session), `roots add/register` (step-up + preview token), `trust-reset` issue (step-up), trust-proposal view | Server stopped ⇒ unavailable (except enrollment below). All audited through the same path. |
| **Offline, server-stopped only** (state lock held; commands refuse while running) | `admin set-password` (enrollment/reset), `cert reissue` (preserves key; then start server), `backup` (read state), `restore` (writes scratch only; the restore tool itself bumps `securityEpoch` and clears tokens/receipts/pairing in the scratch copy **before first start**), `service install/uninstall` (OS Scheduled Task) | No live-server state mutation ever. |
| **Read-only** (any time, on live or copied state) | `audit verify`, `cert fingerprint` display, `service status` (lock file + health probe) | Never writes state; `audit verify` on a live file verifies a snapshot copy. |

### 5.1c Settings authority (PC client + mobile settings)

- **Server-authoritative settings** (roots/scopes, bind/profile, TLS identity,
  device rights/epochs, caps/floors) are writable **only** through the admin
  plane (session + step-up where marked) from the PC client/CLI/browser admin
  UI, or the §5.1b offline-stopped commands. A device token — including the
  phone's — can **never** write them (`403`); the APK Settings screen shows a
  read-only server summary derived from `GET /info` + `/roots`.
- **Mobile-local settings** (editor prefs, default server, app-lock, draft/recents
  preferences) live in the plugin's encrypted native store keyed by `serverId`,
  subject to the §9.1 quotas and purge rules. Diagnostics export is redacted:
  no tokens, receipts, tickets, pairing secrets, or file contents (server label,
  versions, epochs, and error codes only).
- **PC client** is an admin client, not a new trust domain: loopback listener
  only (§5.1 Host/session/CSRF/step-up all apply), same CSP/headers as the
  browser admin UI (§2.6), no direct state-file writes, lifecycle actions via
  the §5.1b command plane. A compromised PC client is a same-user compromise —
  already outside the model (§11.6) — but it must expose no *remote* surface:
  it binds nothing beyond the admin listener's client side.
- **Tamper test (gate):** modifying mobile-local settings storage (or PC-client
  local storage) must yield no privilege beyond the token's server-side rights.

### 5.2 Bind/lifecycle/firewall

Use the explicit Tailnet IP for the direct APK listener and loopback for the
Serve backend and admin (§9.4). Single-instance via state lock **file + PID +
bootId** verified with `server.lock` (stale-lock takeover only after PID-death
proof). Graceful shutdown closes sockets and **aborts in-flight replaces
before commit** (atomicity is claimed only up to the rename instant).
**Startup reconciliation (before binding):** sweep orphan temp files in target
dirs only from verified operation evidence. For security-state transactions,
recover the authoritative decision (§8.2); never infer an old operation from
present device/root membership. A verified intent without a decision may be
aborted only when complete authoritative recovery establishes noncommit.
Ambiguous legacy or pruned history, conflicting evidence, corrupt chains and
uncertain recovery block startup without fabricated outcomes or silent repair.
Firewall changes are manual, elevated and limited to the approved Tailnet
interface/address scope and direct APK port. A physical home-subnet rule is not
proof of Tailnet isolation. Startup may detect and warn about profiles; it
does not elevate or reclassify the network.
Service lifecycle (Step 3 decision): manual start for MVP. `bfe serve` is a
planned command. Phase 5 adds an optional at-logon Scheduled Task
(`bfe service install`, runs only when the owner is logged on, restart-on-failure ×3,
with an uninstall command).

### 5.3 State inventory (`%LOCALAPPDATA%\BF&E\`, owner-only ACLs; `BFE_STATE_DIR` override for tests)

**Legacy format only:** `config.json` (roots, root rights-epoch floor, binds, profile, caps — lower-only) · `identity.key` +
`identity.crt` + `identity.json` {serverId, fp} · `pepper.bin` (32 B, HMAC+audit
keys derived) · `admin.json` {argon2id hash, createdAt} · `tokens.json` (device
records §3.2) · `pairing.json` (outstanding secret HMAC, pending device, receipt
HMAC — memory-preferred, file only as HMAC) · `audit.jsonl` (+ rotation) ·
`service.json` {id, appVersion, protocolVersion, url=API base origin, pid} ·
`server.lock` · `backups/` (rolling per-file copies + staging) · `securityEpoch`
inside config. Scratch test instances run with
`BFE_STATE_DIR=<scratch> BFE_API_PORT=4710 BFE_ADMIN_PORT=4711` on loopback.

**Legacy format only:** the storage mechanism publishes the new root and its rights-epoch floor in one
config replacement after the audit intent and the prepared root ID are durable.
Use the greater of the registry floor and the token store's rights epoch.
Only a committed registration invalidates existing bridge sessions. On startup,
do not use current root membership to infer an interrupted historical operation.

**Approved new-format security authority (D23; integration remains gated):**
`state-format.json` explicitly selects `sqlite-security-v1`; `security.sqlite`
contains device/grant, pairing-marker, root/epoch, operation-decision and
authenticated security-audit authority. SQLite recovery files belong to that
authority and must not be discarded. Root registration and its rights-epoch
floor share one decision transaction; any JSON projections are non-authoritative.
New-format authorization and recovery must never consult JSON projections as
authority or merge their epoch/root values into a committed database decision.
TLS identity, pepper and `admin.json` remain separate existing subsystems.
Absent/unknown format or mixed authority must never silently select, create or
migrate a database. Legacy parsing remains separate; ambiguous legacy history
blocks startup under §5.2. Fresh-format startup is not supported until services,
authorization, recovery and backup/restore all implement the same authority.

### 5.4 Backup & restore

- Destination: `%USERPROFILE%\Documents\BF&E Backups\BU-BFE-<DD-MM-YY>\` (outside
  repo and state), created **only with the server stopped** (lock-verified).
  Contents: repo (git bundle/worktree copy per Step 1) + state minus
  `server.lock` and capped `backups/`, packed into an **AES-256-GCM encrypted
  archive**: random DEK per backup wrapped by a KEK derived from a user-passed
  passphrase via Argon2id (m=64 MiB, t=3, p=4); passphrase is prompted, never
  stored, and the owner escrows it in a password manager. Manifest lists included
  secrets (pepper, TLS key, token hashes, admin hash) — all inside the ciphertext.
- **Restore semantics (the drill):** decryption yields a state dir; starting a
  scratch instance (`BFE_STATE_DIR`, loopback, alternate ports) against it must
  prove: (a) audit chain verifies, (b) **restore bumps `securityEpoch` and
  revokes every device token + pairing receipt from the snapshot** (snapshot
  resurrecting revoked access is impossible — re-pairing is forced, loudly),
   (c) TLS identity/`serverId` continuity is reported before enabling either
   phone-facing surface.
  Gate backups never contain the Android release keystore or its passwords.
- **New-format authority:** stopped capture must include a verified consistent
  SQLite image and all recovery material it requires, not independently copied
  live database files or JSON projections. Restore creates a sanitized **new
  authority lineage**, clears devices/pairing/delivery authority, advances
  epochs, and rejects old-lineage operation retries. Retained historical
  evidence is inert: replay or fallback must never resurrect snapshot grants.
  Existing archives remain evidence-compatible; unsupported or ambiguous state
  cannot silently become runnable. Original-state migration and actual
  restored-instance activation require separate approval.

## 6. Content, encoding, saves

### 6.1 Denylist (segment-sequence matcher)

Matcher operates on **relative segment sequences** (case-folded Windows-ordinal,
any depth): segment patterns above plus multi-segment patterns
`.config/gh`, `.docker/config.json`, `.git/hooks`, browser-profile roots (§4.4);
file patterns `.env*`, `id_rsa*`, `id_ed25519*`, `id_ecdsa*`, `id_dsa*`,
`authorized_keys`, `*.pem`, `*.key`, `*.ppk`, `*.p12`, `*.pfx`, `*.kdbx`,
`.netrc`, `_netrc`, `credentials*`, `.npmrc`, `.pypirc`.
Denied entries are filtered from `list`/`search` **before pagination accounting**
(cursor pages count only emittable entries; opaque cursors, no totals).
Registration preflight: bounded scan (≤10,000 entries visited, ≤5 s, no reparse
descent) warning on `*secret*|*token*|*credential*|*password*` names, accepting a
per-root extra denylist.

### 6.2 Read path (stat-first, full fatal decode)

Caps (config lower-only): edit ≤1,048,576 B, view ≤5,242,880 B.
`stat` → over view cap: reject from metadata (no read/hash). Bounded 8 KB prefix
sniff for early binary rejection → **full streaming fatal UTF-8 decode**
(`TextDecoder{fatal:true}`) of the whole ≤view-cap file before content is
returned or `editable:true` is set; invalid bytes anywhere ⇒ blocked.
`file` response carries `bomPresent: boolean` and
`newline: "lf"|"crlf"|"cr"|"mixed"|"none"`: server strips a UTF-8 BOM from the
returned text (editor never sees `\uFEFF`); `mixed` and lone-`cr` ⇒ read-only
view with `editable:false` (no silent normalization); any file over the edit
cap (≤view cap) also returns `editable:false`. PUT echoes `bomPresent` and the
server re-adds BOM bytes exactly. Hash = SHA-256 of exact on-disk bytes incl. BOM.

### 6.3 Saves

Explicit only. Update requires `baseHash`; create/copy requires `baseHash:null`
+ `CREATE_NEW` (§4.1.5); absent+non-null ⇒ `409`; present+null ⇒ `409 CREATE_EXISTS`.
Per-path lock across rehash+replace; `ReplaceFileW`/helper semantics with SD
copy; EFS/sparse/reparse/custom-SD rejected pre-write; `409 LOCKED` on sharing
violations; `409 CONFLICT` includes current hash/mtime only with `read` on the root.
PUT decoded-byte cap enforced post-decode; transport `bodyLimit` 8 MiB (JSON
escaping headroom). Existing file >edit cap ⇒ reject regardless of body size.

### 6.4 APK file-organization gate

The confirmed first demo adds blank file and folder creation, file rename,
same-root file move, and moving files to the Windows Recycle Bin. This is
future functionality; the wire schema, permission granularity, audit events,
operation budgets and Windows mechanism must be reviewed before routes ship.

- Use typed native operations with confirmation bound to the exact approved
  action and its operands. The server verifies APK class, epochs, and root
  permissions before existence checks. The browser has no mutation rights.
- Verify source and destination by handle as applicable; preserve root
  confinement, link restrictions and existing filesystem protections. Refuse
  stale state, destination collisions and cross-root moves without overwriting.
  Record durable audit intent before commit and emit change notifications
  only for a committed operation.
- Recycle is the only APK delete operation for the first demo. If it cannot be
  verified or completed, return a failure and leave the file in place. No
  permanent-delete endpoint, plugin method or automatic fallback. Permanent
  deletion stays on the PC; this does not add a PC-admin delete API.

## 7. Errors

Pre-authorization (outside-root, denylisted, unauthorized/unknown root):
one indistinguishable `403 FORBIDDEN`, computed before existence checks,
byte-identical bodies (byte-equality gate tests). Post-authz distinct codes:
`404 NOT_FOUND`, `415 BINARY`, `413 TOO_LARGE`, `415 UNSUPPORTED_ENCODING`,
`409 CONFLICT`, `409 CREATE_EXISTS`, `409 LOCKED`, `403 READ_ONLY`,
`403 ENCRYPTED_FILE`, `403 LINK_DENIED`, `426 VERSION_MISMATCH`, `401` variants
(`AUTH_REQUIRED`, `EPOCH_REVOKED`, `PAIRING_INVALID`), `429 RATE_LIMITED`
(with `Retry-After`), `400 VALIDATION`. Global handler ⇒ generic `500 INTERNAL`
(no stacks/paths/framework echo). Internal reasons audit-only.

## 8. Bounds & audit

### 8.1 Numeric bounds (Phase 1; a row without a number is a failed gate)

| Surface | Bound |
|---|---|
| Pairing exchange attempts | 5 failures burn secret; backoff 1 s→32 s (§3.2) |
| Pairing status polls | ≤30/min per receipt, ≤60/min per listener-global bucket |
| Auth failures | ≤60/min/IP on the direct listener; behind Serve: one global 300/min bucket (source IP is loopback — stated limitation) |
| Admin login | 5 fails ⇒ 15 min lockout doubling to 4 h; ≤10 attempts/min loopback |
| `/health` | ≤600/min global |
| `list` | ≤120/min/device; pagination ≤1,000/page; scan ≤10,000 candidates and a 2 s between-call budget, otherwise return `413 TOO_LARGE` without an incomplete page |
| `search` | ≤20/min/device; concurrency 1/device; ≤100 results; ≤10,000 visited; 2 s timeout ⇒ **partial result with `partial:true, visited:n`** (not an error); literal escaped substring ≥2 chars; never descends reparse/`.git`/`node_modules`/denylisted |
| `file` reads | ≤4 concurrent/device; ≤120/min/device |
| PUT | ≤30/min/device; transport 8 MiB; decoded-content cap §6.2 |
| Bridge tickets | mint ≤30/min/device; socket 64 KB max frame; control frames ≤60/min/socket; heartbeat ping 20 s, reap after 90 s silence; max socket age 1 h; ≤2 sockets/device |
| Timeouts | TLS handshake 10 s; request 30 s (PUT 120 s, streaming-aware); header 10 s |
| Audit | §8.2 |

Cursor: keyset on (name) within a snapshot-consistent page sequence is **not**
guaranteed under concurrent PC edits — documented caveat; clients tolerate
duplicates/skips across pages (refetch on `file.changed`).

### 8.2 Audit authority and logs (state dir, owner-only ACL)

In the new security-state format, authenticated security audit rows share the
authority transaction; JSONL security exports are non-authoritative. Existing
JSONL read auditing and separately quota-bound unauthenticated flood summaries
remain in force. Database, rollback journal, staging and retained evidence need
explicit aggregate bounds/headroom; stop admission rather than evict unresolved
decisions. Physical JSONL rotation limits below do not bound SQLite storage.
SQLite synchronization settings and process-kill tests alone are not a claim of
Windows/storage power-loss durability. The new-format integration gate must
qualify those assumptions before claiming that guarantee.
The existing per-record authenticated-chain requirement applies to authoritative
SQLite security audit rows as well as retained JSONL audit streams; SQLite
integrity checks do not replace it. Physical file rotation applies to JSONL,
not database rows. The target below remains five 20-MB files per JSONL stream;
the legacy implementation currently uses an active file plus five rotations
and 20-MiB thresholds. That retention discrepancy remains an open gate item,
not an approved expansion or a change made by this contract amendment.

- **Intent-before-commit:** security-state operations (pairing lifecycle,
  device/grant changes and root/epoch registration) first durably commit a
  redacted authenticated intent. A subsequent single SQLite transaction commits
  the state change and authenticated terminal audit decision together. Before
  decision commit, failures grant no access. An uncertain commit latches
  authorization and credential delivery blocked until verified recovery; it is
  **unknown**, not proof of rollback. A confirmed commit remains committed if
  export or notification fails; block access or stop serving when enforcement
  cannot be maintained. No raw tokens, receipts, pairing secrets, correlation
  codes or shared secrets enter the authority; established verifier hashes
  remain private state, never public audit payloads. File PUT/replace and execute
  retain their separate intent-before-commit and fail-closed requirements; this
  security-state transaction contract does not establish their atomicity.
  Reads are audited before the response is released (append+fsync
  batched ≤250 ms); sustained audit failure (>5 s) fails closed **and** raises a
  PC-side alarm — reads do not silently continue unlogged.
- **Priority quotas:** security events (pairing, approval, writes, revocations,
  denials of privileged ops) live in a **separate stream** from unauthenticated
  flood summaries. Unauth events are coalesced by key
  `{event, reason, srcClass}` over 60 s windows (≤100 summaries/min/key-stream);
  flood summaries can never evict security events. Rotation: 5 files × 20 MB per
  stream, overflow marker records appended on rotation.
- **Hash chain (Phase 1 control, not deferred):** each record carries
  `HMAC-SHA256(auditKey, prevMac || canonical(record))`; `auditKey` derived from
  `pepper.bin`. Chain verification is part of the restore drill and a
  `bfe audit verify` command. Honest limit: tamper *evidence* against same-user
  processes only (§11).
- Catalogue includes successful reads (`deviceId, rootId, relPath, size, hash`).
  Control/bidi chars stripped from every logged string. Never logged: tokens,
  receipts, tickets, pairing secrets, query strings, file contents. Canary test:
  plant canary token/ticket/secret strings, exercise all log sinks (audit,
  Fastify access log with ticket-param redaction, Serve-side console), grep all —
  must be empty. Access logging for `/bridge` and pairing paths is **off** by default.

## 9. Platform hardening

### 9.1 Android / WebView / drafts (see README.md for build mechanics)

Launcher activity only exported; zero BROWSABLE/deep links; plugin allowlist
pinned (native transport handwritten, OkHttp pinned, barcode scanner pinned);
no filesystem/media/live-update/generic-HTTP plugins. Capacitor: `androidScheme
='https'`, `allowNavigation=[]`, cleartext false globally (native per-origin
exceptions only in the plugin), live updates + service worker disabled in the
APK build. WebView: Safe Browsing on, mixed content never, file/content access
and universal-access-from-file-URLs off, window-opening/geolocation off.
Drafts: encrypted native storage (Keystore-wrapped key), ops via the typed
plugin (`draftPut/Get/List` — content necessarily transits JS for editing, so
at-rest encryption protects backups/extraction, not live JS; stated in §11).
Quotas: ≤20 drafts and ≤20 MiB total per saved server; eviction skips drafts
for dirty buffers with a user warning; purge on revoke, on server-removal, and
on next contact when the server `securityEpoch`/rights epoch has moved past the
draft's recorded epoch (offline purge is impossible — stated, and the epoch
check on reconnect is the enforcement point).

### 9.2 QR / Connect input

Strict schema (≤2 KB; https except loopback-dev; no userinfo/fragment/control
chars; unknown fields rejected). QR content is data shown on a **native**
confirmation (normalized origin, fingerprint short-compare friendly grouping,
server label). Pasted payloads: warn that the secret is in the clipboard and
clear the clipboard after `pairBegin` consumes it (Android foreground clipboard
access). Editing a saved origin deletes its token + drafts and forces re-pair.

### 9.3 Supply chain (incl. native components)

Versions **and binary/source hashes** for koffi (or helper), OkHttp, barcode
plugin, Argon2 implementation are pinned in the lock table; prebuilds are
verified against hashes before first use. `argon2` (native prebuild) is a named
exception to `--ignore-scripts` for the server tree — recorded with its hash;
no other install-script exceptions without a DECISIONS entry. Gates: `npm ci`,
`npm audit --audit-level=high`, Gradle dependency verification
(`gradle --verification-metadata` generated at Step 2), secret scan
(pinned Gitleaks). FFI marshalling gets fuzz/golden tests (Step 4).

### 9.4 Side-by-side Tailnet deployment (confirmed target)

| | Direct APK profile (Steps 9A–13) | Serve browser profile (Step 8) |
|---|---|---|
| Server bind | Explicit PC Tailnet IP, pinned HTTPS on the configured API port (default 4700) | Separate `127.0.0.1` HTTP backend behind Serve; backend port to be recorded before rollout |
| Phone-facing origin | `https://<pc-tailnet-ip>:<api-port>` (SPKI-pinned) | `https://<host>.<tailnet>.ts.net` (**443**, system-trust HTTPS) |
| Effective ACL | Approved phone to the PC's direct APK port only | Approved phone to the PC's Serve HTTPS port only; remove any broader grants that defeat either restriction |
| Host allowlist | Exact configured Tailnet IP and API port | Exactly the forwarded Serve hostname (recorded at Step 8; §2.5), except loopback `/health` |
| Credential boundary | APK pairing and APK-class credentials only | Browser pairing and browser-class read-only credentials only |
| Rate-limit/audit source | Real source IP | Loopback for all clients → global buckets + deviceId post-auth (§8.1); approval screen shows "via Tailscale Serve" |

AC-015 verifies the Serve path at Step 8 and both origins on one deployment at
Steps 13–14. Non-tailnet hosts and unauthorized Tailnet devices cannot reach
either surface. Only the approved phone can reach the direct APK port and Serve
443. Admin and raw Serve backend are unreachable over the Tailnet or physical
LAN. Home Wi-Fi is the APK demo test setting, not a network security control.

Open design before rollout: the exact backend port, listener integration,
pairing and ticket binding to the intended surface, and effective phone
selector/grants. Do not duplicate mutable authorization state between listeners
or expose the backend as a direct network listener.

**Serve-loopback local reachability (stated residual, §11.12):** the loopback
HTTP backend is dialable by any local process and by websites in the owner's PC
browser — the tailnet ACL does not apply on that path and Host checks are not
authentication. Token/pairing-secret auth still gates *use*, but a local caller
can burn a pairing secret (5-failure rule), exhaust the global Serve auth bucket,
and sniff Bearer/pairing traffic in cleartext loopback transit (same-user
privilege). Mitigations frozen here: exact Serve-hostname Host allowlist (§2.5),
`Origin` rejection rule (§2.5), pairing burn/audit alerts. This is accepted
same-user exposure in Serve mode — it is the price of the loopback backend and
is listed in §11, not hidden.

### 9.5 Execute (Phase 6 — server-built argv, ADR freezes the rest)

Client sends only `{rootId, path, expectedHash}` (server-generated `runId`,
namespaced per device). Server maps extension → canonical pinned interpreter
with fixed flags (e.g. PowerShell `-NoProfile -NonInteractive -File`); basenames
starting with `-` rejected; no extra args v1; `.bat/.cmd` excluded absent a
specific analysis; argv-array only; stdin closed; sanitized child env (pinned
PATH, no server secrets); cwd = script folder; **Windows Job Object** enforces
timeout/output-cap process-tree kill; revalidation of the script handle+hash
immediately before spawn (residual swap window documented). Confirmation is a
**native** dialog (canonical path, SHA-256, size, exact server-built argv,
interpreter path) gated by biometric/keyguard re-auth minting a ≤5 min
single-run authorization bound to `{deviceId, runId, scriptHash}`. Live rights
recheck at create and at spawn. Recorded in the ADR: Phase 6 = full owner-rights
execution; cwd/denylist do not sandbox it.

## 10. Browser surface (explicit matrix)

| | APK | Browser |
|---|---|---|
| Token class | `apk`: ≤12 mo, per-root rights as minted | `browser`: **read-only enforced**, ≤12 h, minted only via §3.6 |
| Custody | Native Keystore, non-exportable, no JS getter | `sessionStorage` (XSS-exposed within its window — accepted, stated) |
| Transport | Native pinned plugin on direct Tailnet IP for the demo | Same-origin system-trust HTTPS via Serve; loopback HTTP dev only; self-signed direct listener unsupported |
| Pairing | QR scan native + correlation code | Paste payload + correlation code in UI (weaker, read-only blast radius) |
| Bridge ticket | Minted inside plugin, never in JS/URL query visible to page | URL ticket **browser-only**, with log-redaction canary test across Fastify + Serve logs |
| SW/cache | Disabled in APK build | No service worker registered in either target (v1 decision); `index.html` no-cache (§2.6) |

Build targets frozen: `build:browser` (base `/`, server-hosted) and
`build:apk` (base `./`, Capacitor) — `npm run build` alone is not used in
runbooks. Dev: Vite proxy to the loopback API (no CORS wall to "fix" later);
dev-loopback CORS origin exists only in the dev profile (§2.5).

## 11. Residual risks (honest list — read this before trusting BF&E)

1. XSS/supply-chain JS can still *invoke* authorized reads and may trick
   confirmations within token rights; native custody prevents persisting the
   token, not using it. JS supply chain is permanently in the TCB.
2. Edit scope is deferred code execution; read scope is bulk exfiltration of
   any secret no denylist enumerates. Root choice is the real boundary.
3. Unlocked phone / PC malware watching screens needs no vulnerability;
   revocation cannot recall copied data. Pairing QRs live ≤120 s on screen —
   optical capture + approval fatigue are mitigated by the correlation code,
   not eliminated.
4. Pre-auth surface (Node/TLS parsing, WebView, any FFI/helper) is reachable by
   LAN/tailnet devices before authentication; DoS can be blunted, not prevented.
   The FFI/helper component parses attacker-influenced paths in an owner-rights
   process — its bugs bypass every higher-level control; it is in the TCB (§9.3).
5. Identity-change/re-pair ceremonies are recurring social-engineering targets
   whenever they fire; key-preserving SAN reissue keeps them rare. Treat any
   unexpected ceremony as an alarm, not a chore.
6. Loopback admin is reachable by *any* local process/browser context; Host
   validation + Argon2id + lockout raise the bar, but same-user malware is
   outside the model (hash chain = evidence, not prevention). Audit floods can
   still stress availability despite priority streams.
7. Filesystem races (sync/AV/editors) and execute-by-path re-opening are
   reducible, not eliminable. Hardlink denial covers links>1 at open time;
   a link created after verification is a same-user race (§4).
8. Tailscale is a trusted third party; ACL/tagging mistakes silently widen
   reachability. Verify effective policy, not intentions.
9. Backups concentrate secrets (pepper, TLS key, hashes, admin hash) inside
   ciphertext — passphrase escrow is now part of the security perimeter.
10. Metadata/timing side channels (LAN traffic analysis, page-fill patterns,
    TLS record sizes) can leak activity patterns to LAN observers regardless
    of tokens. Opacity (no totals, filtered-before-paginate) reduces, not removes.
11. Browser tokens in `sessionStorage` are extractable by XSS within their
    12 h read-only window; stale bridge sockets/drafts are bounded by epochs
    and 1 h socket age, not instantly recalled while offline.
12. Serve-mode loopback backend (§9.4): local processes and PC-browser
    drive-by requests can reach the configured loopback Serve backend directly — pairing-burn and
    global-bucket exhaustion by a local caller, and cleartext loopback transit
    visible to same-user sniffers. Host/Origin rules mitigate; they are not
    authentication. Same-user local compromise remains outside the model (#6).
13. PUT prompt fatigue: the native confirmation rate limit (≤1 pending,
    6 s spacing) bounds spam, but a user who saves often can be trained to
    tap Approve reflexively — the dialog shows path/size/hashes/line-delta,
    never full content, so a malicious *proposal* (not substitution — bytes are
    plugin-held) can still be approved by a careless user.
14. Audit retention window: 5 × 20 MB per stream rolls old records off; the
    HMAC chain proves tampering *within* the retained window and overflow
    markers prove a rollover happened — events older than the window are gone
    by design. Export/verify cadence is an operations choice, not a control.
15. **Post-quantum limits (honest):** transport confidentiality is PQ-hybrid
    (ML-KEM-768 key exchange, TLS 1.3) and symmetric/hash components
    (AES-256-GCM, SHA-256/HMAC, Argon2id) retain ~128-bit quantum security via
    Grover bounds — but **authentication signatures are the remaining classical
    surface**: ML-DSA-65 certs are the default yet Android-stack parsing is
    unproven (fallback EC-P256 cert = classical signature), and APK signing
    remains ECDSA (platform constraint). A future CRQC could forge those
    signatures; fingerprint pinning + ceremony codes raise the bar (attacker
    must also pass the QR/approval ceremony), not eliminate it. ML-KEM
    client-side availability on Android (SDK 37) is likewise a spike gate —
    builders must not hand-roll ML-KEM.
16. **Harvest-now-decrypt-later is mitigated only where hybrid groups are enforced:**
    any profile/client path that negotiates a classical group (fallback config,
    loopback dev HTTP) reopens recorded-traffic decryption. Production profiles
    have no classical fallback; dev-loopback never leaves the machine.
