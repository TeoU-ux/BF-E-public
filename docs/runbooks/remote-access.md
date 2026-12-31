# Runbook — Phone browser via Serve and APK via direct Tailnet IP

This is the deployment acceptance plan. The [current checkout](../../README.md)
does not yet prove these flows. This runbook is not authorization to modify a
live Tailnet. No public Funnel, port forwarding or wildcard listener.

| Surface | Phone-facing origin | Backend and access boundary |
|---|---|---|
| Phone browser, Step 8 | `https://<pc>.<tailnet>.ts.net` (443) | Tailscale Serve proxies to a dedicated loopback browser backend. Same-origin, read-only browser class and no admin routes. |
| Signed APK, Steps 9A–13 | `https://<pc-tailnet-ip>:<api-port>` (default 4700) | Pinned hybrid TLS on the explicit Tailnet IP, approved phone only, APK-class enrollment and credentials. |
| PC admin | `http://127.0.0.1:4701` | PC only; never proxied by Serve or reachable directly from the Tailnet. |

Use the approved Tailnet policy for each port; remove broader grants that
would expose either surface. Record the approved phone selector, PC identity,
backend port, expected Host/Origin checks and effective grants before enabling
the listeners. Home Wi-Fi is the APK demo test setting, not an access control.

## 1. First milestone: polished phone browser

1. Prepare the browser-only loopback backend and deploy the actual browser
   bundle, including lazy chunks. Confirm the Serve forwarding target is
   loopback and cannot serve admin or APK-only routes. Use `tailscale serve status`
   to check the HTTPS origin and backend mapping.
2. On the approved real phone, open the Serve hostname using normal system
   trust. Paste a browser pairing payload minted for that exact origin and
   approve on the PC only if the correlation codes match. Use the resulting
   browser credential to browse, search, preview and refresh after a PC edit.
3. Check layout on the recorded phone and browser floor. Interrupt and restore
   connectivity; offline, reconnect, retry and error states must explain what the
   user can do next. Verify read-only enforcement and no access from unauthorized
   Tailnet or non-Tailnet devices. Record AC-020 and the Serve portion of AC-015.

## 2. First Android demo: direct Tailnet IP without replacing Serve

1. Keep the approved browser deployment running. Add the APK-only HTTPS listener
   on the PC's Tailnet IP. Scope Windows firewall and Tailnet access to the
   approved phone path. Keep the raw Serve backend and admin on loopback.
2. On home Wi-Fi, use the signed APK and a direct-origin pairing payload with
   its certificate pin. Verify the signed app negotiated the required hybrid TLS
   group before proceeding; failed negotiation must refuse the connection.
   Serve's browser HTTPS is not evidence that the APK passed that gate.
3. Pair on the PC, then use an approved scratch root for edit/save, blank file and
   folder creation, file rename and same-root move. Verify that APK delete sends
   the file to the Windows Recycle Bin and leaves it in place if recycling fails.
   Permanent deletion is PC-only for the first demo.
4. Reopen or refresh the phone browser while the APK is connected. Both must
   work without rebinding, switching configuration or re-pairing the other
   client. Before passing the demo, verify wrong-listener refusals in both
   directions with scratch credentials: enrollment payload, device token on a
   read route, and WebSocket bridge ticket. The wrong surface must not accept
   or consume those credentials or expose file data.

## 3. Side-by-side rollout checks

| Check | Expected result |
|---|---|
| Approved phone uses the Serve hostname and then the signed APK direct origin | Both reach their own surfaces on the same deployment. |
| Unauthorized Tailnet device and non-Tailnet device | Neither can use the phone-facing surfaces; neither can reach admin or the raw backend. |
| Browser class on a filesystem mutation | Refused by the server; verify all defined mutation routes. |
| Pairing payload, read token or bridge ticket on the other listener | Refused in both directions; no enrollment, file data or socket. |
| Changed certificate identity or trust mode | Saved identity refuses; follow the PC recovery ceremony. An unexpected change is not resolved by accepting a new QR. |
| Server restart and authorization change | Authorized clients recover according to policy; revoked clients, tickets and stale rights cannot resume access. |

Record Step 14 evidence, including the effective Tailnet policy, intended ports,
two-origin positive checks, unauthorized checks, and key expiry/re-authentication
procedure. If the Tailnet or any surface is unverified, leave that surface disabled.
