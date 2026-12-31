import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { test, describe } from "node:test";
import {
  generateMlkemKeyPair,
  encapsulateForPublicKey,
  decapsulateForPrivateKey,
  deriveCorrelationCode,
} from "../dist/pairing-crypto.js";

describe("pairing-crypto (ML-KEM-768)", () => {
  test("only canonical unpadded base64url of exactly one ML-KEM-768 SPKI is accepted", () => {
    const key = generateMlkemKeyPair().publicKeySpkiB64;
    const der = Buffer.from(key, "base64url");
    assert.equal(der.length, 1206);
    const trailing = Buffer.concat([der, Buffer.alloc(3)]).toString("base64url");
    for (const invalid of [key + "=", "\n" + key, key.slice(1), trailing, key.replace(/[-_]/, "+")]) {
      if (invalid !== key) assert.throws(() => encapsulateForPublicKey(invalid));
    }
    for (const algorithm of ["ml-kem-512", "ml-kem-1024", "x25519"]) {
      const { publicKey } = generateKeyPairSync(algorithm);
      const wrong = publicKey.export({ format: "der", type: "spki" }).toString("base64url");
      assert.throws(() => encapsulateForPublicKey(wrong));
    }
  });

  test("encapsulate/decapsulate agree on a 32-byte shared secret", () => {
    const phone = generateMlkemKeyPair();
    const { ciphertextB64, sharedSecretB64 } = encapsulateForPublicKey(phone.publicKeySpkiB64);
    const decapsulated = decapsulateForPrivateKey(phone.privateKeyPkcs8B64, ciphertextB64);

    assert.equal(Buffer.from(sharedSecretB64, "base64url").length, 32);
    assert.equal(Buffer.from(ciphertextB64, "base64url").length, 1088);
    assert.equal(decapsulated.toString("base64url"), sharedSecretB64);
  });

  test("correlation codes match for the legitimate phone and differ for a wrong key", () => {
    const phone = generateMlkemKeyPair();
    const attacker = generateMlkemKeyPair();
    const { ciphertextB64, sharedSecretB64 } = encapsulateForPublicKey(phone.publicKeySpkiB64);

    const serverCode = deriveCorrelationCode(Buffer.from(sharedSecretB64, "base64url"));
    const phoneSecret = decapsulateForPrivateKey(phone.privateKeyPkcs8B64, ciphertextB64);
    const phoneCode = deriveCorrelationCode(phoneSecret);
    const attackerSecret = decapsulateForPrivateKey(attacker.privateKeyPkcs8B64, ciphertextB64);
    const attackerCode = deriveCorrelationCode(attackerSecret);

    assert.match(serverCode, /^\d{6}$/);
    assert.equal(phoneCode, serverCode);
    assert.notEqual(attackerCode, serverCode);
  });
});
