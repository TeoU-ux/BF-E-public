/** BF&E protocol contract — single source of truth (docs/PROTOCOL.md). */

export const PROTOCOL_VERSION = { major: 1, minor: 2 } as const;
export const SUPPORTED_MAJORS = [1] as const;
export const SECURITY_EPOCH = 1 as const;
export const APK_RIGHTS_HEADER = "X-BFE-Rights-Epoch";

export { BROWSER_API, type Root, type Entry, type SearchResult, type FilePreview } from "./browser.js";

/** QR pairing payload (docs/PROTOCOL.md §QR pairing payload). */
export interface QrPairingPayload {
  v: 1;
  serverId: string;
  url: string;
  /** base64url SHA-256(SPKI) for lan-tls; null for serve-loopback (system trust). */
  fp: string | null;
  /** 256-bit one-time pairing secret, base64url. */
  pair: string;
  proto: { major: number; minor: number };
  securityEpoch: number;
  ttlSeconds: number;
}

export interface PairingExchangeRequest {
  pairingToken: string;
  deviceName: string;
  protocolVersion: QrPairingPayload["proto"];
  ephemeralPublicKeyB64: string;
  tokenClass?: "apk" | "browser";
}

export function supportsPairingVersion(value: unknown): value is PairingExchangeRequest["protocolVersion"] {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const { major, minor } = value as { major?: unknown; minor?: unknown };
  return Object.keys(value).length === 2 && major === PROTOCOL_VERSION.major &&
    typeof minor === "number" && Number.isSafeInteger(minor) && minor >= PROTOCOL_VERSION.minor;
}

export const ERROR_CODES = [
  "FORBIDDEN",
  "AUTH_REQUIRED",
  "EPOCH_REVOKED",
  "PAIRING_INVALID",
  "NOT_FOUND",
  "BINARY",
  "TOO_LARGE",
  "UNSUPPORTED_ENCODING",
  "CONFLICT",
  "CREATE_EXISTS",
  "LOCKED",
  "READ_ONLY",
  "ENCRYPTED_FILE",
  "LINK_DENIED",
  "VERSION_MISMATCH",
  "RATE_LIMITED",
  "VALIDATION",
  "INTERNAL",
] as const;

export type ErrorCode = (typeof ERROR_CODES)[number];
