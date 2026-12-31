package app.bfe.client.pq

import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.ASN1Primitive
import org.bouncycastle.asn1.DERBitString
import org.bouncycastle.asn1.DEROctetString
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x509.Certificate as Asn1Certificate
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.Extensions
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralNames
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.asn1.x509.TBSCertificate
import org.bouncycastle.asn1.x509.Time
import org.bouncycastle.asn1.x509.Validity
import org.bouncycastle.jcajce.spec.MLDSAParameterSpec
import org.bouncycastle.jcajce.spec.MLKEMParameterSpec
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.tls.NamedGroup
import org.bouncycastle.tls.crypto.impl.bc.BcTlsCrypto
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test
import java.io.ByteArrayInputStream
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.PublicKey
import java.security.Security
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import java.util.Date
import javax.crypto.KEM
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * Track A (host JVM) — PQ interop spike, ANDROID_APK.md gates (a)/(b)/(c):
 * ML-KEM-768 pairing interop with Node pairing-crypto.ts, ML-DSA-65 leaf
 * parse/pin, fail-closed hybrid-group gate. Spike-local verifier mirrors
 * tls-identity.ts (pin + validity + SAN); production verifier is Step 9A.
 * BC pinned in app/build.gradle — never hand-roll ML-KEM.
 *
 * Golden vector: generated with Node node:crypto ml-kem-768 using the exact
 * pairing-crypto.ts encodings (SPKI DER pub 1206 B, PKCS#8 DER seed priv,
 * raw ciphertext 1088 B, raw 32 B shared secret) + frozen code derivation.
 */
class PqInteropTest {

    @Before
    fun ensureBc() {
        if (Security.getProvider("BC") == null) Security.addProvider(BouncyCastleProvider())
    }

    private fun b64url(s: String): ByteArray = Base64.getUrlDecoder().decode(s)

    /** Frozen derivation, pairing-crypto.ts deriveCorrelationCode. */
    private fun deriveCorrelationCode(shared: ByteArray): String {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(shared, "HmacSHA256"))
        val out = mac.doFinal("bfe-pair-code".toByteArray(Charsets.UTF_8))
        val v = ((out[0].toInt() and 0xff).shl(24) or (out[1].toInt() and 0xff).shl(16) or
            (out[2].toInt() and 0xff).shl(8) or (out[3].toInt() and 0xff)).toLong() and 0xffff_ffffL
        return (v % 1_000_000L).toString().padStart(6, '0')
    }

    /** tls-identity.ts spkiFingerprint: sha256-<hex SHA-256(SPKI DER)>. */
    private fun spkiPin(cert: X509Certificate): String =
        "sha256-" + MessageDigest.getInstance("SHA-256").digest(cert.publicKey.encoded)
            .joinToString("") { "%02x".format(it) }

    /** Spike-local 3-part verifier (SECURITY §2.2): validity AND pin AND SAN. */
    private fun verifyPinned(cert: X509Certificate, expectedPin: String, dialedHost: String): Boolean {
        try { cert.checkValidity() } catch (e: Exception) { return false }
        if (!spkiPin(cert).equals(expectedPin, ignoreCase = true)) return false
        val sans = cert.subjectAlternativeNames ?: return false
        return sans.any { entry -> entry.getOrNull(1)?.toString()?.equals(dialedHost, ignoreCase = true) == true }
    }

    private fun mlDsaKeyPair(): KeyPair {
        val g = KeyPairGenerator.getInstance("ML-DSA-65", "BC")
        g.initialize(MLDSAParameterSpec.ml_dsa_65)
        return g.generateKeyPair()
    }

    /** Self-signed ML-DSA-65 cert via bcprov ASN.1 primitives (no bcpkix dep). */
    private fun mlDsaCert(kp: KeyPair, notBeforeMs: Long, notAfterMs: Long, ipSan: String): X509Certificate {
        val algId = AlgorithmIdentifier(ASN1ObjectIdentifier("2.16.840.1.101.3.4.3.18")) // ML-DSA-65
        val name = X500Name("CN=BF&E")
        val spki = SubjectPublicKeyInfo.getInstance(ASN1Primitive.fromByteArray(kp.public.encoded))
        val sans = GeneralNames(GeneralName(GeneralName.iPAddress, ipSan))
        val exts = Extensions(arrayOf(Extension(Extension.subjectAlternativeName, false, DEROctetString(sans.encoded))))
        val tbs = TBSCertificate(
            ASN1Integer(2), ASN1Integer(1), algId, name,
            Validity(Time(Date(notBeforeMs)), Time(Date(notAfterMs))),
            name, spki, null, null, exts,
        )
        val sig = Signature.getInstance("ML-DSA-65", "BC")
        sig.initSign(kp.private); sig.update(tbs.encoded)
        val cert = Asn1Certificate(tbs, algId, DERBitString(sig.sign()))
        val cf = CertificateFactory.getInstance("X.509", "BC")
        return cf.generateCertificate(ByteArrayInputStream(cert.encoded)) as X509Certificate
    }

    @Test
    fun goldenVector_nodeDecapsulate_sharedSecretAndCodeMatch() {
        val kf = KeyFactory.getInstance("ML-KEM-768", "BC")
        val priv: PrivateKey = kf.generatePrivate(PKCS8EncodedKeySpec(b64url(GOLDEN_PRIV)))
        val ct = b64url(GOLDEN_CT)
        val ss = KEM.getInstance("ML-KEM", "BC").newDecapsulator(priv).decapsulate(ct).encoded
        assertArrayEquals("Node golden shared secret", b64url(GOLDEN_SS), ss)
        assertEquals(GOLDEN_CODE, deriveCorrelationCode(ss))
        assertEquals(32, ss.size); assertEquals(1088, ct.size)
    }

    @Test
    fun goldenVector_encapsulateToNodePub_decapsulatesWithNodePriv() {
        val kf = KeyFactory.getInstance("ML-KEM-768", "BC")
        val pub: PublicKey = kf.generatePublic(X509EncodedKeySpec(b64url(GOLDEN_PUB)))
        val priv: PrivateKey = kf.generatePrivate(PKCS8EncodedKeySpec(b64url(GOLDEN_PRIV)))
        val kem = KEM.getInstance("ML-KEM", "BC")
        val enc = kem.newEncapsulator(pub).encapsulate()
        assertEquals(1088, enc.encapsulation().size)
        assertArrayEquals(enc.key().encoded, kem.newDecapsulator(priv).decapsulate(enc.encapsulation()).encoded)
    }

    @Test
    fun mlkem768_roundtrip_andWrongKeyCodeDiffers() {
        fun gen(): KeyPair {
            val g = KeyPairGenerator.getInstance("ML-KEM-768", "BC")
            g.initialize(MLKEMParameterSpec.ml_kem_768); return g.generateKeyPair()
        }
        val kp = gen(); val kem = KEM.getInstance("ML-KEM", "BC")
        val enc = kem.newEncapsulator(kp.public).encapsulate()
        val ss = kem.newDecapsulator(kp.private).decapsulate(enc.encapsulation()).encoded
        assertArrayEquals(enc.key().encoded, ss)
        val wrong = kem.newDecapsulator(gen().private).decapsulate(enc.encapsulation()).encoded
        assertNotEquals(deriveCorrelationCode(ss), deriveCorrelationCode(wrong))
    }

    @Test
    fun mlDsa65_certParsesVerifiesAndPins() {
        val kp = mlDsaKeyPair(); val now = System.currentTimeMillis()
        val cert = mlDsaCert(kp, now - 3_600_000, now + 397L * 86_400_000, "127.0.0.1")
        cert.verify(cert.publicKey, "BC")
        assertEquals("ML-DSA-65", cert.publicKey.algorithm)
        assertTrue(spkiPin(cert).startsWith("sha256-"))
        assertTrue(verifyPinned(cert, spkiPin(cert), "127.0.0.1"))
    }

    @Test
    fun mlDsa65_negativeFixtures_allRefuse() {
        val kp = mlDsaKeyPair(); val now = System.currentTimeMillis()
        val pin = spkiPin(mlDsaCert(kp, now - 3_600_000, now + 86_400_000, "127.0.0.1"))
        val expired = mlDsaCert(kp, now - 7_200_000, now - 3_600_000, "127.0.0.1")
        assertFalse("expired must refuse", verifyPinned(expired, pin, "127.0.0.1"))
        val wrongSan = mlDsaCert(kp, now - 3_600_000, now + 86_400_000, "192.0.2.99")
        assertEquals("same key => same pin", pin, spkiPin(wrongSan))
        assertFalse("wrong-IP SAN must refuse", verifyPinned(wrongSan, pin, "127.0.0.1"))
        val good = mlDsaCert(kp, now - 3_600_000, now + 86_400_000, "127.0.0.1")
        assertFalse("wrong pin must refuse", verifyPinned(good, "sha256-" + "00".repeat(32), "127.0.0.1"))
    }

    @Test
    fun hybridGroupGate_failsClosedIfUnavailable() {
        // Gate (a): BC must advertise X25519MLKEM768 (4588, SECURITY §2.2 server
        // groups). 1.80.2 lacked the constant; pinned 1.81 defines it. If
        // BcTlsCrypto does not advertise it, PQ transport FAILS CLOSED (no
        // classical downgrade) and this test stays red until a JSSE/platform
        // path is proven. Host probe 2026-12-20: hasNamedGroup=false.
        assertEquals(4588, NamedGroup.X25519MLKEM768)
        if (!BcTlsCrypto(SecureRandom()).hasNamedGroup(NamedGroup.X25519MLKEM768)) {
            fail("FAIL-CLOSED GATE: BC BcTlsCrypto does not advertise X25519MLKEM768; " +
                "Android PQ transport not proven — do not silently downgrade to classical.")
        }
    }

    @Test
    fun bcProviderRegistered() {
        val p = Security.getProvider("BC")!!
        assertTrue(p.services.any { it.algorithm == "ML-KEM-768" })
        assertTrue(p.services.any { it.algorithm == "ML-DSA-65" })
        assertEquals("ML-KEM-768", MLKEMParameterSpec.ml_kem_768.name)
        assertEquals("ML-DSA-65", MLDSAParameterSpec.ml_dsa_65.name)
    }

    private companion object {
        const val GOLDEN_PUB = "MIIEsjALBglghkgBZQMEBAIDggShALVVzieZk-8Ll0wUxclRoFhxkuhIP9diwdZjdqeEefWCSC3BnQIbkWO6G91oMrzJETiarpV3BxGsbarmK0sguTeSEO6YxiuUZoyLEZ7TbjsDF1k2dcR4ib8bBbrKS4hkxdLLY20TndMCpn6jUz-KP7szJOvxuQXctkjoNyUihbSThz-qIIPBRzhKZZgXiAiXnxbrdog0NRAwzWmKDKDrDNDzm6X5zSy0tovCvrbzUOCCziDWH0pWiqU2pWoYsifBoTiUPBRleD55V0FswiALhrMQCVQ4U7rAlL0MvqqVHOLiUSASOC8HjybVgnLAm-ILnYxoIeEcMcpUCHTBvbK6jGZHdXSULCpVFNtjfw3nUjYDYQhppH8UCrk7JkuBt_0CW5JBSfjpAYuBgZ2KQ1nDgTyrpiU2Tn_HrhDEN_plZH6xQwbRYPAaa_dTReN8w4wiRDnKtzTrdoXLqEuzexsHeDzBl1CbAxIUvnuxI1xUenQ2PJ0kPoDceE1JkKHKV6-5ZZRYeas3rUkio496GF_ReJFsAd7nNz6zOIYMWN-LJG-wxslhjYmhUS9wq9N5lxlQXtVTPzLYmpg8GMOYcY7IaJQyoCAxYbDjOGhQDSTCeE2FJTNnRp3SzqXgY6RScBWWdOWlle5mZjR0OYShrqyVGVClyECRXFo0h_ApF5cwhmzKDI8cAItwYAWUfdDYrqF0a-0sT71gd7eCNZNmyZebpa9DRuZ8C1prpMJ0i67cHVMWHwKCqcHkMiPxNR-WvhDsKrVcaLS2KSUFCNRENIWUyx5xqGOiQGlIPyo4Gzy2Nht6idhAGehZUvorE7uUvFHBMK4nmHTVrDOoZe1UfMVzScZ5f6fUi5FHUH1QGR70N03VXY2qlQ-hL61jGLARKqrBNCYVhX9EDmnhA6khs158dRFrUWMWQROXNy2IYLtpePo6ukvxywQqxWOZNy7brUf4XzS3cWgIUNCkQ5ThByz3L6bCtudKSPo8tZpqOtOYlWp2V8HxaDEEyQ_JqceYFNOHrqm2vcxHy1G6NLL4w1vFMU41Rn-yNWQAGWSxpG8IqLwwv48WRF-qsqMaRJThfWgSTk9qbWeKNjijZOTAjzalaWo2bEi1TL0seC2JTrXaYIvUs2ziwoRiz4KlZGf2lZ24c38wZJDob5AbvOKzv17TT3EjFpllzkqmO_62W86kBPkhv9mXmwKRVdnTOcY4j9a4KGjLOffIFZDjgYfgKy9mUd0UFOOkXx4TNIoAMHgxqWgLsxSSzmQ3fHrkGdmjaFmpcu_adTWXx31mnWdRXvqxp0Ghf3ziBzfIMc-QWy2xWExsg2DVhskrMatolVeRlplGb1EWFSYKmWb0FfBXuHtlhV42wZrrNveXtupTqbwLpt0rciMHDkmpw6FZp2D1Uj7ze5pRor26x1_4V6tiU-AHU9sJqXQIjoUrePHKrBNgeeuKy7enH2pWJyriTympPdHltcoSvXbmK5QUE-cKkVU4DSLUKBqbl8jjKAn3W-1DFywLHdLHjUa8rLd2GqW1enY1A-lTgQ4eOpOwBrqkmm98BWJ204wobA_rldBWUl48FFZH"
        const val GOLDEN_PRIV = "MFQCAQAwCwYJYIZIAWUDBAQCBEKAQJPtsCR2slzRsa8yvEPcEEwLLOhz-q0-Ly5_CKgYYSX8SZAGTqcKKMfQJe3ZU_kNJRKwKol2vtM9m7v_SnR0NmE"
        const val GOLDEN_CT = "TKqAknzWYWDrp7Vt2on9QTUFQLd5iB7Kwcwc_ZAsyNgBH41BSR5eDHI70aLEy5JMOmiG8j73wiirlluElCYJHRV33KN3eGvrgnHso2F4RwVtj-3SJrDBj0-8M_UHxbWp2sATVECIzqftCWl-Ssn6FVitoZ_8yZz627H4lCih7rCKNISBLy9G9kBXbYH2jRbMQaVGs7_k-9cD5U3FCAgdl00XLd4NP09qsBciRBGZ66JrbAPljqgphuGqJEsaXrnvAAsVcBeyJ-ZR2aHT0vJjsKhRSKtj9AvcTLMbCZ0GckOxY6rQir1gITlvkAlRPypsRdgV0ZzKXyO5ENE8R92ClCmzbiINaXXg6YGv3dLcRjZMBFrudfYXnwfcu22tfsaCb95Bi9UxTdZzgo5WoCWfvG18S8gZ-9kUdjKyNJeVBjk0Z4_fL84n6O4dr7BgQBsJbHqyf-MmQvD-ZaJw5ORGAJLO1MwHH37UNkLUlQkdd5CD5QrgzZCp8554BVLo3p2V5LTiyBgSgRDAMlAFWyMgykH562fNzcl-I5R8CS6mLpfN92O1Z4LLxBWNZ-0GPNy3PYfdfqfuYZ7GPagleMEh94AkY14mAVXwTGGvikg-ubRLiuhot6q3d0LZNuzuSsHLZMExNmoVz0-tFmToCVl-iyflAB7XEHLNl7Q3XUT2V4tsVHBxADNbupHg1m3CCKjG1zLb3MZB5EstRGd1bn2FOcXhkACh9b0DWom44iRN5aEGH8GQbWbdzpXxAiik8MAZQ8-P3nrFb2BKPzNczcvSOi7aOxv5Z6-TVYfBfOGXCvdKRddW283zRm6kskcggU5YY2-6-gCyvH76lF3w5vfhRefmZTbGF9V18R0psECa4WXBXYlg23Va7SPjYjWg07k9oz-GYL5OmJCaCPj1ImVmWw1b5isMy7KFj7dkZhFNDbn8j2fShDIZth54K16LFxWZbcWhtY-iT1gZJjgam2lZI92CorKpTU3edtkZ9Awa81O2qEl6ITbjI2zH5AjniVFdaNPFDJwQ1TrhoP1cH-OlTdxFScf5BoxtsGEV8t1ta6xOKXMFRII4jfYpdF_IQZP2OuzBr_EKHq9RUsatH9VbmcobDQYUw2ARh1Fxr5YTE22pqJbDvwCovQ9F2wTo2xpfE3rWrsckN-KQSeaVkP1WGw7XETXGdOQkyFlekGa_T4adlBcT6cX82rIW_95LI-6DqNSTu-TnvPQ5LwJoAojyuZvycAI3_zq8tSbo7V52h0GD7ln0BRguqg5lopnt1F69iSRjf0DK0pfbYuCFv-kbm5wtMBmiiRG8bLD2lEGWo5jkeX32vnMAXAQ6dFJZ6HFOl6g3zaOiO052q6IC5SfvRGgVkpVodj1JjV5ls5r_bomWH7mq8NAk55tihA2XcLp7pm4M200Dr0zgEMhfVikZiF85KkX_gy8cidEKFSafXpY"
        const val GOLDEN_SS = "3KWf9kP8kf4gIKWu5_poCXrgdAjl5g_ZGT72TJD8Q9k"
        const val GOLDEN_CODE = "904332"
    }
}
