/// <reference types="vite/client" />
import {
  PROTOCOL_VERSION, SECURITY_EPOCH, supportsPairingVersion, type PairingExchangeRequest, type QrPairingPayload,
} from "@bfe/protocol";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";

type Identity = Pick<QrPairingPayload, "serverId" | "url" | "securityEpoch">;
type Session = Identity & { token: string; expiresAt: number };
const storageKey = "bfe.browser.session";
const lifetime = 12 * 60 * 60 * 1000;
const uuid = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/i;
const text = new TextEncoder();
let active: Session | null = null;
let pending: AbortController | null = null;
let suspendedUntil = 0;

class VerificationUnavailable extends Error {}
class VersionMismatch extends Error {
  readonly status = 426;
  constructor() { super("Pairing failed"); }
}

function check(valid: unknown): asserts valid {
  if (!valid) throw new Error("Invalid session");
}

function browserOrigin(): string {
  // The APK target uses a relative base and may present an HTTPS localhost origin.
  check(import.meta.env?.BASE_URL !== "./" && !("Capacitor" in window) && !("androidBridge" in window));
  const { protocol, hostname, origin } = window.location;
  check(protocol === "https:" || (protocol === "http:" && hostname === "127.0.0.1"));
  return origin;
}

function isSecret(value: unknown): value is string {
  // Canonical unpadded base64url of exactly 32 bytes.
  return typeof value === "string" && /^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/.test(value);
}

function checkIdentity(identity: Identity): void {
  check(identity.url === browserOrigin() && typeof identity.serverId === "string" && uuid.test(identity.serverId));
  check(Number.isSafeInteger(identity.securityEpoch) && identity.securityEpoch >= SECURITY_EPOCH);
}

function checkVersion(value: unknown): number {
  if (!supportsPairingVersion(value)) throw new VersionMismatch();
  return value.minor;
}

function parsePayload(payload: string): QrPairingPayload {
  check(payload.length <= 2048 && text.encode(payload).length <= 2048);
  const parsed = JSON.parse(payload);
  // The CLI prints the QR object inside the server's mint response.
  if (Object.hasOwn(parsed, "qr")) {
    check(Object.keys(parsed).length === 2 && typeof parsed.expiresAt === "string" &&
      new Date(parsed.expiresAt).toISOString() === parsed.expiresAt);
  }
  const qr: QrPairingPayload = parsed.qr ?? parsed;
  check(Object.keys(qr).length === 8 && qr.v === 1 && qr.fp === null && isSecret(qr.pair));
  check(Number.isInteger(qr.ttlSeconds) && qr.ttlSeconds > 0 && qr.ttlSeconds <= 120);
  checkIdentity(qr);
  checkVersion(qr.proto);
  return qr;
}

async function request(
  path: string, signal: AbortSignal, headers: Record<string, string> = {}, body?: object,
): Promise<Record<string, unknown>> {
  signal.throwIfAborted();
  const response = await fetch(`${browserOrigin()}/api/v1/${path}`, {
    method: body ? "POST" : "GET",
    headers: body ? { ...headers, "Content-Type": "application/json" } : headers,
    body: body && JSON.stringify(body),
    signal, mode: "same-origin", redirect: "error", cache: "no-store", credentials: "omit",
  }).catch(() => { throw new VerificationUnavailable(); });
  if (!response.ok && !(path === "info" && response.status === 401)) {
    // An unauthenticated health response cannot revoke a browser session.
    if (response.status === 401) throw new VerificationUnavailable();
    if (response.status === 426) throw new VersionMismatch();
    throw Object.assign(new VerificationUnavailable(), { status: response.status });
  }
  check(response.ok && !response.redirected);
  const data = await response.json().catch(() => { throw new VerificationUnavailable(); });
  signal.throwIfAborted();
  return data;
}

async function health(signal: AbortSignal): Promise<number> {
  const result = await request("health", signal);
  if (result.status !== "ok") throw new VerificationUnavailable();
  return checkVersion(result.protocolVersion);
}

async function verify(session: Session, minor: number, signal: AbortSignal): Promise<void> {
  const info = await request("info", signal, { Authorization: `Bearer ${session.token}` });
  check(info.serverId === session.serverId && info.securityEpoch === session.securityEpoch);
  if (checkVersion(info.protocolVersion) !== minor || !Array.isArray(info.supportedMajors) ||
      !info.supportedMajors.includes(PROTOCOL_VERSION.major)) throw new VersionMismatch();
}

async function exchange(qr: QrPairingPayload, deviceName: string, signal: AbortSignal) {
  const { publicKey, secretKey } = ml_kem768.keygen();
  try {
    // Fixed DER SubjectPublicKeyInfo header for id-alg-ml-kem-768 + 1184 raw key bytes.
    const spki = atob("MIIEsjALBglghkgBZQMEBAIDggShAA==") + String.fromCharCode(...publicKey);
    const body: PairingExchangeRequest = {
      pairingToken: qr.pair, deviceName, tokenClass: "browser", protocolVersion: PROTOCOL_VERSION,
      ephemeralPublicKeyB64: btoa(spki).replaceAll("+", "-").replaceAll("/", "_"),
    };
    const { status, receipt, ciphertextB64, pendingId } = await request("pairing/exchange", signal, {}, body);
    check(status === "pending" && isSecret(receipt) && typeof pendingId === "string" && uuid.test(pendingId));
    check(typeof ciphertextB64 === "string" && /^[A-Za-z0-9_-]{1450}[AEIMQUYcgkosw048]$/.test(ciphertextB64));
    const raw = atob(ciphertextB64.replaceAll("-", "+").replaceAll("_", "/"));
    const shared = ml_kem768.decapsulate(Uint8Array.from(raw, c => c.charCodeAt(0)), secretKey);
    try {
      const key = await crypto.subtle.importKey("raw", shared, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
      const mac = await crypto.subtle.sign("HMAC", key, text.encode("bfe-pair-code"));
      return { receipt, code: String(new DataView(mac).getUint32(0) % 1_000_000).padStart(6, "0") };
    } finally {
      shared.fill(0);
    }
  } finally {
    secretKey.fill(0);
  }
}

function waitForPoll(signal: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    signal.throwIfAborted();
    const timer = setTimeout(() => {
      signal.removeEventListener("abort", cancel);
      resolve();
    }, 2_000);
    function cancel() {
      clearTimeout(timer);
      reject(signal.reason);
    }
    signal.addEventListener("abort", cancel, { once: true });
  });
}

export async function pair(
  payload: string, deviceName: string, onCode: (code: string) => void, signal: AbortSignal,
): Promise<void> {
  const operation = new AbortController();
  const stop = AbortSignal.any([signal, operation.signal, AbortSignal.timeout(600_000)]);
  let stored = false;
  try {
    check(!pending && !getToken());
    pending = operation;
    const qr = parsePayload(payload);
    const name = deviceName.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, "").trim();
    check(name.length > 0 && name.length <= 32);
    if (await health(stop) !== qr.proto.minor) throw new VersionMismatch();
    const expiresAt = Date.now() + lifetime;
    const { receipt, code } = await exchange(qr, name, stop);
    stop.throwIfAborted();
    onCode(code);
    const headers = { "X-BFE-Receipt": receipt };
    let delivery = await request("pairing/status", stop, headers);
    while (delivery.status === "pending") {
      await waitForPoll(stop);
      delivery = await request("pairing/status", stop, headers);
    }
    const { token, deliveryId } = delivery;
    check(delivery.status === "approved" && isSecret(token) && typeof deliveryId === "string" && uuid.test(deliveryId));
    const session = { url: qr.url, serverId: qr.serverId, securityEpoch: qr.securityEpoch, token, expiresAt };
    await verify(session, qr.proto.minor, stop);
    stop.throwIfAborted();
    window.sessionStorage.setItem(storageKey, JSON.stringify(session));
    stored = true;
    const ack = await request("pairing/ack", stop, headers, { deliveryId });
    stop.throwIfAborted();
    check(ack.status === "acked");
    active = session;
  } catch (error) {
    const cancelled = signal.aborted || operation.signal.aborted;
    if (stored && pending === operation) disconnect();
    if (cancelled) throw new DOMException("Pairing cancelled", "AbortError");
    if (error instanceof VersionMismatch) throw error;
    throw new Error("Pairing failed");
  } finally {
    if (pending === operation) pending = null;
  }
}

export async function resume({ reuseVerified = false } = {}): Promise<boolean> {
  if (reuseVerified && getToken()) return true;
  if (pending) return false;
  active = null;
  const operation = new AbortController();
  pending = operation;
  try {
    browserOrigin();
    const raw = window.sessionStorage.getItem(storageKey);
    if (!raw) {
      suspendedUntil = 0;
      return false;
    }
    const session: Session = JSON.parse(raw);
    checkIdentity(session);
    check(isSecret(session.token) && Number.isSafeInteger(session.expiresAt));
    check(session.expiresAt > Date.now() && session.expiresAt <= Date.now() + lifetime);
    suspendedUntil = session.expiresAt;
    const signal = AbortSignal.any([operation.signal, AbortSignal.timeout(15_000)]);
    await verify(session, await health(signal), signal);
    signal.throwIfAborted();
    check(session.expiresAt > Date.now());
    suspendedUntil = 0;
    active = session;
    return true;
  } catch (error) {
    if (pending !== operation) return false;
    if (suspendedUntil > Date.now() && (error instanceof VerificationUnavailable ||
        (error instanceof DOMException && error.name === "TimeoutError"))) throw error;
    disconnect();
    if (error instanceof VersionMismatch) throw error;
    return false;
  } finally {
    if (pending === operation) pending = null;
  }
}

export function disconnect(): void {
  suspendedUntil = 0;
  pending?.abort();
  pending = null;
  active = null;
  try {
    browserOrigin();
    window.sessionStorage.removeItem(storageKey);
  } catch {
    // Storage can be disabled by browser policy.
  }
}

// A temporarily unavailable token must not become a synthetic 401 in the API client.
export function requestToken(): string | null {
  if (suspendedUntil > Date.now()) throw new VerificationUnavailable();
  return getToken();
}

export function getToken(): string | null {
  try {
    if (active && active.url === browserOrigin() && active.expiresAt > Date.now()) return active.token;
  } catch {
    // Credentials must never be exposed to a native WebView.
  }
  return null;
}
