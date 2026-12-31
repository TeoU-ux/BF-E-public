import { join } from "node:path";
import { isIP } from "node:net";
import { spawnSync } from "node:child_process";
import { linkSync, lstatSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { createHash, createPrivateKey, randomUUID, X509Certificate } from "node:crypto";
import { stateDirectory } from "./state-inventory.js";
import { assertPrivateFiles, ensurePrivateDirectory } from "./windows-state-acl.js";

/** OpenSSL binary — pinned to Git for Windows bundle (3.5.9, recorded in lock table).
 *  Forward slashes avoid string-escape issues on Windows. */
const OPENSSL = "C:/Program Files/Git/usr/bin/openssl.exe";

export type TlsKeyAlgorithm = "ML-DSA-65" | "EC-P256";

export interface VerifyResult {
  ok: boolean;
  reason?: string;
}

function canonicalHost(host: string): string | undefined {
  const ipVersion = isIP(host);
  if (ipVersion === 4) return host;
  if (ipVersion === 6 && !host.includes("%")) {
    return new URL(`http://[${host}]/`).hostname.slice(1, -1);
  }
  if (host.length <= 253 && host.split(".").every(
    (label) => /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/.test(label),
  )) return host.toLowerCase();
}

function sanHosts(bindHosts: string[]): string[] {
  if (bindHosts.length === 0) throw new Error("At least one TLS SAN is required");
  return [...new Set(bindHosts.map((host) => {
    const canonical = canonicalHost(host);
    if (!canonical) throw new Error("Invalid SAN host");
    return canonical;
  }))];
}

function hasSan(cert: X509Certificate, host: string): boolean {
  return isIP(host)
    ? cert.checkIP(host) !== undefined
    : cert.checkHost(host, { subject: "never", wildcards: false }) !== undefined;
}

function hasExactSans(cert: X509Certificate, hosts: string[]): boolean {
  // Node separates displayed entries with ", ". Every allowed configured SAN
  // is comma-free; typed checks prove each match, and the count excludes extras.
  return cert.subjectAltName?.split(", ").length === hosts.length &&
    hosts.every((host) => hasSan(cert, host));
}

function validityError(cert: X509Certificate): string | undefined {
  const start = cert.validFromDate.getTime();
  const end = cert.validToDate.getTime();
  const now = Date.now();
  if (!Number.isFinite(start) || !Number.isFinite(end) || start >= end) {
    return "invalid certificate validity window";
  }
  if (now < start) return "certificate not yet valid";
  if (now >= end) return "certificate expired";
}

function fingerprint(cert: X509Certificate): string {
  const der = cert.publicKey.export({ type: "spki", format: "der" });
  return `sha256-${createHash("sha256").update(der).digest("hex")}`;
}

function identityFileExists(path: string): boolean {
  try {
    const entry = lstatSync(path);
    if (!entry.isFile() || entry.nlink !== 1) throw new Error("TLS identity entries must be regular files with one link");
    return true;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return false;
    throw error;
  }
}

/**
 * TLS identity — post-quantum: ML-DSA-65 key + self-signed cert via pinned OpenSSL
 * (EC-P256 fallback kept for Android-interop spikes). Reissue preserves the key,
 * so the SPKI fingerprint is unchanged when SANs change.
 */
export class TlsIdentity {
  #stateDir: string;
  #bindHosts: string[];
  #keyPath: string;
  #crtPath: string;
  #metadataPath: string;
  #algorithm: TlsKeyAlgorithm;
  #validityDays: number;

  constructor(opts?: {
    stateDir?: string;
    bindHosts?: string[];
    algorithm?: TlsKeyAlgorithm;
    validityDays?: number;
  }) {
    this.#stateDir = opts?.stateDir ?? stateDirectory();
    this.#bindHosts = opts?.bindHosts ?? ["127.0.0.1"];
    this.#algorithm = opts?.algorithm ?? "ML-DSA-65";
    this.#validityDays = opts?.validityDays ?? 397;
    this.#keyPath = join(this.#stateDir, "identity.key");
    this.#crtPath = join(this.#stateDir, "identity.crt");
    this.#metadataPath = join(this.#stateDir, "identity.json");
  }

  async initialize(): Promise<void> {
    const hosts = sanHosts(this.#bindHosts);
    ensurePrivateDirectory(this.#stateDir);
    if ([this.#keyPath, this.#crtPath, this.#metadataPath].every((file) => !identityFileExists(file))) {
      this.#generate(hosts);
      return;
    }
    this.#replaceCertIfNeeded(this.#readIdentity(), hosts);
  }

  #readIdentity(): X509Certificate {
    const files = [this.#keyPath, this.#crtPath, this.#metadataPath];
    if (!files.every(identityFileExists)) {
      throw new Error("Incomplete TLS identity; key, certificate and metadata are required");
    }
    assertPrivateFiles(files);
    const cert = this.#readCertificate(this.#keyPath, this.#crtPath);
    const metadata = JSON.parse(readFileSync(this.#metadataPath, "utf8")) as {
      serverId?: unknown;
      fp?: unknown;
    } | null;
    if (typeof metadata?.serverId !== "string" || metadata.serverId.trim() === "" ||
        metadata.fp !== fingerprint(cert)) {
      throw new Error("TLS identity metadata does not match the certificate");
    }
    return cert;
  }

  #readCertificate(keyPath: string, certPath: string): X509Certificate {
    const cert = new X509Certificate(readFileSync(certPath));
    const pubKey = cert.publicKey;
    const expectedAlgorithm = this.#algorithm === "ML-DSA-65"
      ? pubKey.asymmetricKeyType === "ml-dsa-65"
      : pubKey.asymmetricKeyType === "ec" && pubKey.asymmetricKeyDetails?.namedCurve === "prime256v1";
    if (!expectedAlgorithm) throw new Error(`TLS identity requires a ${this.#algorithm} certificate`);
    const key = createPrivateKey(readFileSync(keyPath));
    if (!cert.checkPrivateKey(key)) throw new Error("TLS certificate does not match the private key");
    if (!cert.checkIssued(cert) || !cert.verify(pubKey)) {
      throw new Error("TLS identity certificate is not self-signed");
    }
    const invalid = validityError(cert);
    if (invalid) throw new Error(invalid);
    return cert;
  }

  /** Reissue cert with new SANs, preserving the original key (same SPKI pin). */
  async reissue(bindHosts: string[]): Promise<void> {
    const hosts = sanHosts(bindHosts);
    ensurePrivateDirectory(this.#stateDir);
    this.#replaceCertIfNeeded(this.#readIdentity(), hosts);
    this.#bindHosts = hosts;
  }

  #replaceCertIfNeeded(cert: X509Certificate, hosts: string[]): void {
    if (hasExactSans(cert, hosts)) return;
    const stage = join(this.#stateDir, `.identity-${randomUUID()}`);
    ensurePrivateDirectory(stage);
    try {
      const crtPath = join(stage, "identity.crt");
      const replacement = this.#generateCert(this.#keyPath, crtPath, hosts);
      if (fingerprint(replacement) !== fingerprint(cert)) {
        throw new Error("TLS certificate reissue changed the fingerprint");
      }
      renameSync(crtPath, this.#crtPath);
    } finally {
      rmSync(stage, { recursive: true, force: true });
    }
  }

  /** SHA-256 fingerprint of the subject public key info (SPKI), hex, `sha256-` prefixed. */
  async getFingerprint(): Promise<string> {
    return TlsIdentity.spkiFingerprint(this.#crtPath);
  }

  static spkiFingerprint(certPath: string): string {
    return fingerprint(new X509Certificate(readFileSync(certPath)));
  }

  static async verify(opts: {
    certPath: string;
    pin: string;
    host: string;
  }): Promise<VerifyResult> {
    try {
      const cert = new X509Certificate(readFileSync(opts.certPath));
      const invalid = validityError(cert);
      if (invalid) return { ok: false, reason: invalid };
      const host = canonicalHost(opts.host);
      if (!host || !hasSan(cert, host)) {
        return { ok: false, reason: "SAN mismatch" };
      }
      if (fingerprint(cert) !== opts.pin.toLowerCase()) {
        return { ok: false, reason: "pin mismatch" };
      }
      return { ok: true };
    } catch {
      return { ok: false, reason: "invalid or unreadable certificate" };
    }
  }

  #generate(hosts: string[]): void {
    const stage = join(this.#stateDir, `.identity-${randomUUID()}`);
    ensurePrivateDirectory(stage);
    try {
      const keyPath = join(stage, "identity.key");
      const crtPath = join(stage, "identity.crt");
      const metadataPath = join(stage, "identity.json");
      writeFileSync(keyPath, "", { flag: "wx" });
      assertPrivateFiles([keyPath]);
      this.#generateKey(keyPath);
      if (!identityFileExists(keyPath)) throw new Error("OpenSSL TLS key was not created");
      const cert = this.#generateCert(keyPath, crtPath, hosts);
      writeFileSync(metadataPath, JSON.stringify({ serverId: randomUUID(), fp: fingerprint(cert) }, null, 2), { flag: "wx" });
      assertPrivateFiles([metadataPath]);
      // Publish only validated files; never replace any existing identity member.
      linkSync(keyPath, this.#keyPath);
      linkSync(crtPath, this.#crtPath);
      linkSync(metadataPath, this.#metadataPath);
    } finally {
      rmSync(stage, { recursive: true, force: true });
    }
  }

  #generateKey(keyPath: string): void {
    const args =
      this.#algorithm === "ML-DSA-65"
        ? ["genpkey", "-algorithm", "ML-DSA-65", "-out", keyPath]
        : ["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", keyPath];

    const result = spawnSync(OPENSSL, args, { encoding: "utf8" });
    if (result.status !== 0) throw new Error("OpenSSL TLS key generation failed", { cause: result.error });
  }

  #generateCert(keyPath: string, crtPath: string, hosts: string[]): X509Certificate {
    assertPrivateFiles([keyPath]);
    const san = hosts.map((host) => `${isIP(host) ? "IP" : "DNS"}:${host}`).join(",");
    const result = spawnSync(
      OPENSSL,
      [
        "req", "-new", "-x509", "-key", keyPath,
        "-sha256", "-days", String(this.#validityDays),
        "-subj", "/CN=BF&E",
        "-addext", `subjectAltName=${san}`,
        "-out", crtPath,
      ],
      { encoding: "utf8" },
    );
    if (result.status !== 0) {
      throw new Error("OpenSSL TLS certificate generation failed", { cause: result.error });
    }
    assertPrivateFiles([crtPath]);
    const cert = this.#readCertificate(keyPath, crtPath);
    if (!hasExactSans(cert, hosts)) throw new Error("Generated TLS certificate SAN mismatch");
    return cert;
  }
}
