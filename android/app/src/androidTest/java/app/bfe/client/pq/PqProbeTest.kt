package app.bfe.client.pq

import android.util.Log
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.jsse.provider.BouncyCastleJsseProvider
import org.bouncycastle.tls.NamedGroup
import org.bouncycastle.tls.crypto.impl.bc.BcTlsCrypto
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.security.Security
import java.security.SecureRandom
import javax.crypto.KeyAgreement
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocketFactory

/** Track B diagnostic probe (new 2026-12-20): enumerates hybrid-group/KEM
 *  availability on SDK 37. Logs findings, always passes so the connected
 *  run does not mask Track B results. No keys/secrets logged. */
@RunWith(AndroidJUnit4::class)
class PqProbeTest {

    private fun log(msg: String) {
        System.err.println("PQ_PROBE $msg")
        Log.e("PQ_PROBE", msg)
    }

    private fun reflectNamedGroups(obj: Any, label: String): String {
        val out = StringBuilder()
        var cls: Class<*>? = obj.javaClass
        while (cls != null) {
            for (m in cls.declaredMethods) {
                if (m.name.contains("NamedGroup", ignoreCase = true) || m.name.contains("Group", ignoreCase = true)) {
                    try {
                        m.isAccessible = true
                        val r = m.invoke(obj)
                        out.append(" $label.${m.name}=").append(
                            when (r) {
                                null -> "null"
                                is Array<*> -> r.joinToString(",") { it.toString() }
                                is Collection<*> -> r.joinToString(",") { it.toString() }
                                else -> r.toString()
                            })
                    } catch (e: Exception) {
                        out.append(" $label.${m.name}=EXC:").append(e.javaClass.simpleName).append(":").append(e.cause?.toString() ?: e.message)
                    }
                }
            }
            cls = cls.superclass
        }
        return if (out.isEmpty()) " $label.<no group-like methods>" else out.toString()
    }

    @Test
    fun probePlatform() {
        val sb = StringBuilder("platform:")
        try {
            val factory: SSLSocketFactory = SSLContext.getDefault().socketFactory
            sb.append(" factory=").append(factory.javaClass.name)
            sb.append(" defaultSuites=").append(factory.defaultCipherSuites.joinToString(","))
            sb.append(" supportedSuites=").append(factory.supportedCipherSuites.joinToString(","))
        } catch (e: Exception) { sb.append(" factoryEXC=").append(e.toString()) }
        try {
            val engine = SSLContext.getDefault().createSSLEngine()
            sb.append(" engine=").append(engine.javaClass.name)
            sb.append(" supported=").append(engine.supportedCipherSuites.joinToString(","))
            sb.append(" enabled=").append(engine.enabledCipherSuites.joinToString(","))
            sb.append(" protocols=").append(engine.sslParameters.protocols?.joinToString(","))
            sb.append(reflectNamedGroups(engine.sslParameters, "SSLParameters"))
            sb.append(reflectNamedGroups(engine, "SSLEngine"))
        } catch (e: Exception) { sb.append(" engineEXC=").append(e.toString()) }
        sb.append(" providers=").append(Security.getProviders().joinToString(",") { it.name })
        log(sb.toString())
        assertTrue(true)
    }

    @Test
    fun probeBcjsse() {
        val sb = StringBuilder("bcjsse:")
        val bc = BcTlsCrypto(SecureRandom())
        try {
            val fields = NamedGroup::class.java.fields.filter { it.type == Int::class.javaPrimitiveType || it.type.name == "int" }
            val hybrid = fields.filter { it.name.contains("MLKEM", ignoreCase = true) || it.name.contains("ML_KEM", ignoreCase = true) }
            sb.append(" hybridFields=").append(hybrid.joinToString(",") { f ->
                val v = f.getInt(null); "${f.name}=$v has=${bc.hasNamedGroup(v)}"
            })
            sb.append(" X25519MLKEM768=").append(NamedGroup.X25519MLKEM768)
                .append(" has4588=").append(bc.hasNamedGroup(4588))
                .append(" hasKemAgreement=").append(bc.hasKemAgreement())
        } catch (e: Exception) { sb.append(" bcTlsEXC=").append(e.toString()) }
        try {
            Security.addProvider(BouncyCastleProvider())
            val jsse = BouncyCastleJsseProvider()
            Security.addProvider(jsse)
            sb.append(" jsseProvider=").append(jsse.name)
            sb.append(" services=").append(jsse.services.joinToString(",") { "${it.type}/${it.algorithm}" })
            for (proto in listOf("TLS", "TLSv1.3", "BCJSSE")) {
                try {
                    val ctx = SSLContext.getInstance(proto, jsse)
                    ctx.init(null, null, SecureRandom())
                    val engine = ctx.createSSLEngine()
                    sb.append(" [$proto BCJSSE engine=").append(engine.javaClass.name)
                    sb.append(" supported=").append(engine.supportedCipherSuites.take(8).joinToString(",")).append("...")
                    sb.append(reflectNamedGroups(engine.sslParameters, "BCSSLParameters"))
                    sb.append("]")
                } catch (e: Exception) { sb.append(" [$proto EXC=").append(e.toString()).append("]") }
            }
        } catch (e: Exception) { sb.append(" jsseEXC=").append(e.toString()) }
        log(sb.toString())
        assertTrue(true)
    }

    @Test
    fun probeKem() {
        // Reflective only: a direct javax.crypto.KEM reference fails class
        // resolution on ART if the class is absent (observed SDK 37).
        val sb = StringBuilder("kem:")
        val bcNow = Security.getProvider("BC")
        sb.append(" existingBC=").append(bcNow?.javaClass?.name)
            .append(" bcServicesHasMLKEM=false")
        if (bcNow != null) {
            sb.append(" existingBC.hasML-KEM-768=").append(bcNow.services.any { it.algorithm.contains("ML-KEM", true) })
        }
        sb.append(" providers=").append(Security.getProviders().joinToString(",") { p ->
            p.name + "[" + p.services.filter { it.algorithm.contains("KEM", true) || it.algorithm.contains("ML-KEM", true) }.joinToString(",") { it.type + "/" + it.algorithm } + "]"
        })
        try {
            val kemClass = Class.forName("javax.crypto.KEM")
            sb.append(" javax.crypto.KEM class=present")
            for (alg in listOf("ML-KEM", "ML-KEM-768")) {
                try {
                    kemClass.getMethod("getInstance", String::class.java).invoke(null, alg)
                    sb.append(" KEM.").append(alg).append("=OK")
                } catch (e: Exception) { sb.append(" KEM.").append(alg).append("=EXC:").append(e.cause?.javaClass?.simpleName ?: e.javaClass.simpleName).append(":").append(e.cause?.message ?: e.message) }
            }
        } catch (e: Throwable) {
            sb.append(" javax.crypto.KEM class=ABSENT ").append(e.javaClass.simpleName).append(":").append(e.message)
        }
        for (alg in listOf("ML-KEM", "ML-KEM-768")) {
            try {
                val g = java.security.KeyPairGenerator.getInstance(alg)
                sb.append(" KPG.").append(alg).append("=OK provider=").append(g.provider.name)
            } catch (e: Exception) { sb.append(" KPG.").append(alg).append("=EXC:").append(e.javaClass.simpleName).append(":").append(e.message) }
        }
        try {
            val ka = KeyAgreement.getInstance("X25519MLKEM768")
            sb.append(" KeyAgreement.X25519MLKEM768=OK ").append(ka.provider.name)
        } catch (e: Exception) { sb.append(" KeyAgreement.X25519MLKEM768=EXC:").append(e.javaClass.simpleName).append(":").append(e.message) }
        sb.append(" sdk=").append(android.os.Build.VERSION.SDK_INT).append(" release=").append(android.os.Build.VERSION.RELEASE)
        log(sb.toString())
        assertTrue(true)
    }

    @Test
    fun probeBcInsertedAt1() {
        // Spike ensureBc() only adds BC if absent, but Android ships a
        // built-in "BC" provider. Test bundled bcprov 1.81 explicitly.
        val sb = StringBuilder("bcInserted:")
        try {
            // Reuse bundled BC if a prior test already inserted it (dup guard).
            val bundled = Security.getProviders().firstOrNull {
                it.javaClass.name == "org.bouncycastle.jce.provider.BouncyCastleProvider" &&
                    it.services.any { s -> s.algorithm == "ML-KEM-768" }
            } ?: BouncyCastleProvider().also {
                try { Security.insertProviderAt(it, 1) } catch (e: SecurityException) { /* dup */ }
            }
            sb.append(" providerAt1=").append(Security.getProviders()[0].javaClass.name)
            sb.append(" servicesML=").append(bundled.services.filter { it.algorithm.contains("ML", true) }.joinToString(",") { it.type + "/" + it.algorithm })
            for (alg in listOf("ML-KEM-768", "ML-DSA-65")) {
                try {
                    val g = java.security.KeyPairGenerator.getInstance(alg, bundled)
                    sb.append(" KPG.").append(alg).append("=OK provider=").append(g.provider.name)
                    try {
                        if (alg == "ML-KEM-768") g.initialize(org.bouncycastle.jcajce.spec.MLKEMParameterSpec.ml_kem_768)
                        else g.initialize(org.bouncycastle.jcajce.spec.MLDSAParameterSpec.ml_dsa_65)
                        val kp = g.generateKeyPair()
                        sb.append(" genOK pubLen=").append(kp.public.encoded.size)
                    } catch (e: Exception) { sb.append(" genEXC=").append(e.javaClass.simpleName).append(":").append(e.message) }
                } catch (e: Exception) { sb.append(" KPG.").append(alg).append("=EXC:").append(e.javaClass.simpleName).append(":").append(e.message) }
            }
            try {
                val kf = java.security.KeyFactory.getInstance("ML-KEM-768", bundled)
                sb.append(" KF.ML-KEM-768=OK")
            } catch (e: Exception) { sb.append(" KF.EXC=").append(e.toString()) }
        } catch (e: Throwable) { sb.append(" EXC=").append(e.javaClass.simpleName).append(":").append(e.message) }
        log(sb.toString())
        assertTrue(true)
    }
}
