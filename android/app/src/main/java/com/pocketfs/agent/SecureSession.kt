package com.pocketfs.agent

import org.bouncycastle.crypto.agreement.X25519Agreement
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.params.HKDFParameters
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Mirror of crates/pocketfs-core/src/secure.rs. Pure JVM (no Android APIs) so it is
 * covered by a JVM unit test that checks the same fixed vector as the Rust test.
 */
object SecureSession {
    const val ROLE_PC = "pc"
    const val ROLE_PHONE = "phone"

    private val rng = SecureRandom()

    fun randomBytes(n: Int): ByteArray = ByteArray(n).also { rng.nextBytes(it) }

    class KeyPair(val priv: X25519PrivateKeyParameters) {
        val pub: ByteArray = priv.generatePublicKey().encoded
    }

    fun generateKeyPair(): KeyPair = KeyPair(X25519PrivateKeyParameters(rng))

    /** Returns null for an all-zero result (low-order / invalid peer key). */
    fun x25519(kp: KeyPair, peerPub: ByteArray): ByteArray? {
        if (peerPub.size != 32) return null
        val agreement = X25519Agreement()
        agreement.init(kp.priv)
        val out = ByteArray(32)
        return try {
            agreement.calculateAgreement(X25519PublicKeyParameters(peerPub, 0), out, 0)
            if (out.all { it.toInt() == 0 }) null else out
        } catch (_: IllegalStateException) {
            null
        }
    }

    fun commitment(pk: ByteArray, nonce: ByteArray): ByteArray {
        val md = MessageDigest.getInstance("SHA-256")
        md.update("pocketfs-commit-v1".toByteArray(StandardCharsets.UTF_8))
        md.update(pk)
        md.update(nonce)
        return md.digest()
    }

    fun transcriptHash(
        pcName: String,
        pcInfo: String,
        commit: ByteArray,
        phoneName: String,
        phoneInfo: String,
        pkPhone: ByteArray,
        nPhone: ByteArray,
        pkPc: ByteArray,
        nPc: ByteArray
    ): ByteArray {
        val md = MessageDigest.getInstance("SHA-256")
        md.update("pocketfs-hs-v1".toByteArray(StandardCharsets.UTF_8))
        fun add(b: ByteArray) {
            md.update(ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(b.size).array())
            md.update(b)
        }
        add(pcName.toByteArray(StandardCharsets.UTF_8))
        add(pcInfo.toByteArray(StandardCharsets.UTF_8))
        add(commit)
        add(phoneName.toByteArray(StandardCharsets.UTF_8))
        add(phoneInfo.toByteArray(StandardCharsets.UTF_8))
        add(pkPhone)
        add(nPhone)
        add(pkPc)
        add(nPc)
        return md.digest()
    }

    private fun hkdf(ikm: ByteArray, salt: ByteArray, info: String, len: Int): ByteArray {
        val gen = HKDFBytesGenerator(SHA256Digest())
        gen.init(HKDFParameters(ikm, salt, info.toByteArray(StandardCharsets.UTF_8)))
        val out = ByteArray(len)
        gen.generateBytes(out, 0, len)
        return out
    }

    fun sessionKey(shared: ByteArray, th: ByteArray): ByteArray =
        hkdf(shared, th, "pocketfs-session-v1", 32)

    private fun hmac(key: ByteArray, vararg parts: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        for (p in parts) mac.update(p)
        return mac.doFinal()
    }

    private fun utf8(s: String) = s.toByteArray(StandardCharsets.UTF_8)

    fun oneTimeCode(key: ByteArray, role: String): String {
        val d = hmac(key, utf8("pocketfs-code-"), utf8(role))
        val v = (((d[0].toLong() and 0xFF) shl 24) or ((d[1].toLong() and 0xFF) shl 16) or
            ((d[2].toLong() and 0xFF) shl 8) or (d[3].toLong() and 0xFF)) % 1_000_000L
        return String.format("%06d", v)
    }

    fun confirmMac(key: ByteArray, role: String): ByteArray =
        hmac(key, utf8("pocketfs-confirm-"), utf8(role))

    fun resumeMac(key: ByteArray, role: String, sid: String, cn: ByteArray, sn: ByteArray): ByteArray {
        val sidBytes = utf8(sid)
        val len = ByteBuffer.allocate(2).order(ByteOrder.LITTLE_ENDIAN).putShort(sidBytes.size.toShort()).array()
        return hmac(key, utf8("pocketfs-resume-"), utf8(role), len, sidBytes, cn, sn)
    }

    /** Returns (client->server key, server->client key). */
    fun connectionKeys(key: ByteArray, cn: ByteArray, sn: ByteArray): Pair<ByteArray, ByteArray> {
        val okm = hkdf(key, cn + sn, "pocketfs-conn-v1", 64)
        return okm.copyOfRange(0, 32) to okm.copyOfRange(32, 64)
    }

    fun ctEquals(a: ByteArray, b: ByteArray): Boolean = MessageDigest.isEqual(a, b)

    fun toHex(b: ByteArray): String = b.joinToString("") { "%02x".format(it) }

    fun fromHex(hex: String): ByteArray {
        val clean = hex.trim()
        require(clean.length % 2 == 0) { "odd hex length" }
        return ByteArray(clean.length / 2) { i -> clean.substring(i * 2, i * 2 + 2).toInt(16).toByte() }
    }
}

/** One direction of an AES-256-GCM record stream; nonce = 4 zero bytes || u64 LE counter. */
class CipherState(key: ByteArray) {
    private val keySpec = SecretKeySpec(key, "AES")
    private var counter = 0L

    private fun nextNonce(): ByteArray {
        val n = ByteBuffer.allocate(12).order(ByteOrder.LITTLE_ENDIAN)
        n.putInt(0)
        n.putLong(counter++)
        return n.array()
    }

    fun seal(plain: ByteArray): ByteArray {
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, keySpec, GCMParameterSpec(128, nextNonce()))
        return c.doFinal(plain)
    }

    /** Returns null on authentication failure (tampered, replayed or reordered). */
    fun open(ct: ByteArray): ByteArray? {
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.DECRYPT_MODE, keySpec, GCMParameterSpec(128, nextNonce()))
        return try {
            c.doFinal(ct)
        } catch (_: javax.crypto.AEADBadTagException) {
            null
        }
    }
}
