import {
  createHmac,
  createPrivateKey,
  createPublicKey,
  decapsulate,
  encapsulate,
  generateKeyPairSync,
} from "node:crypto";

/**
 * Post-quantum pairing correlation code (docs/SECURITY.md §3.2.3, v4.1+):
 * the phone generates an ephemeral ML-KEM-768 keypair, the server encapsulates
 * to its public key, and both sides derive the 6-digit code from the shared
 * secret — a photographed QR cannot reproduce it from a different device.
 *
 * Encodings (frozen): public keys are SPKI DER base64url; private keys are
 * PKCS#8 DER base64url; ciphertexts are raw ML-KEM-768 bytes (1088 B) base64url;
 * the shared secret is the raw 32-byte ML-KEM output.
 */

export interface MlkemKeyPair {
  publicKeySpkiB64: string;
  privateKeyPkcs8B64: string;
}

export function generateMlkemKeyPair(): MlkemKeyPair {
  const { publicKey, privateKey } = generateKeyPairSync("ml-kem-768");
  const der = privateKey.export({ format: "der", type: "pkcs8" });
  try {
    return {
      publicKeySpkiB64: publicKey.export({ format: "der", type: "spki" }).toString("base64url"),
      privateKeyPkcs8B64: der.toString("base64url"),
    };
  } finally {
    der.fill(0);
  }
}

/** The pairing service owns the returned sharedKey and wipes it on disposal. */
export function encapsulateForPairing(publicKeySpkiB64: string) {
  // Node's decoders accept alternate alphabets, padding and trailing DER data.
  if (publicKeySpkiB64.length !== 1608) throw new Error("Invalid ML-KEM-768 SPKI");
  const publicKey = createPublicKey({
    key: Buffer.from(publicKeySpkiB64, "base64url"),
    format: "der",
    type: "spki",
  });
  if (
    publicKey.asymmetricKeyType !== "ml-kem-768" ||
    publicKey.export({ format: "der", type: "spki" }).toString("base64url") !== publicKeySpkiB64
  ) {
    throw new Error("Invalid ML-KEM-768 SPKI");
  }
  return encapsulate(publicKey);
}

export function encapsulateForPublicKey(publicKeySpkiB64: string): {
  ciphertextB64: string;
  sharedSecretB64: string;
} {
  const { ciphertext, sharedKey } = encapsulateForPairing(publicKeySpkiB64);
  try {
    return {
      ciphertextB64: ciphertext.toString("base64url"),
      sharedSecretB64: sharedKey.toString("base64url"),
    };
  } finally {
    sharedKey.fill(0);
  }
}

export function decapsulateForPrivateKey(
  privateKeyPkcs8B64: string,
  ciphertextB64: string,
): Buffer {
  const key = Buffer.from(privateKeyPkcs8B64, "base64url");
  try {
    const privateKey = createPrivateKey({ key, format: "der", type: "pkcs8" });
    return decapsulate(privateKey, Buffer.from(ciphertextB64, "base64url"));
  } finally {
    key.fill(0);
  }
}

/** Frozen derivation: zeroPad6(uint32BE(HMAC-SHA256(shared, "bfe-pair-code")[0..4]) mod 1_000_000). */
export function deriveCorrelationCode(sharedSecret: Buffer): string {
  const mac = createHmac("sha256", sharedSecret).update("bfe-pair-code").digest();
  const code = mac.readUInt32BE(0) % 1_000_000;
  mac.fill(0);
  return String(code).padStart(6, "0");
}
