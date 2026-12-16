package com.pocketfs.agent

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Test

class SecureSessionTest {
    private fun fill(n: Int, v: Int) = ByteArray(n) { v.toByte() }

    /** Same fixed vector as secure::tests::cross_language_vector in Rust. */
    @Test
    fun crossLanguageVector() {
        val pkPc = fill(32, 1)
        val nPc = fill(16, 2)
        val pkPhone = fill(32, 3)
        val nPhone = fill(16, 4)
        val commit = SecureSession.commitment(pkPc, nPc)
        val th = SecureSession.transcriptHash("PC", "Windows", commit, "Phone", "Android 14", pkPhone, nPhone, pkPc, nPc)
        val k = SecureSession.sessionKey(fill(32, 5), th)
        assertEquals("a0a0b2e704f9aafcdaa2d52aa205652cb2e5c64be9ee1de3c43945cad52841b8", SecureSession.toHex(commit))
        assertEquals("331515c353291824d6a17ed1cad77d0196878e4f11ac9f1e906f3ceedccf6720", SecureSession.toHex(th))
        assertEquals("ec3a8ece55ed200dacb736c2808c4f624c87bd3d770dd961d51704bf63b34041", SecureSession.toHex(k))
        assertEquals("781267", SecureSession.oneTimeCode(k, SecureSession.ROLE_PC))
        assertEquals("903303", SecureSession.oneTimeCode(k, SecureSession.ROLE_PHONE))
        assertEquals(
            "b1d58acc2ef783ff0df370449867c11dcf36607c5edb4aeccd94aeb42b570beb",
            SecureSession.toHex(SecureSession.confirmMac(k, SecureSession.ROLE_PC))
        )
        assertEquals(
            "7d41b8480cf64c236863b429ed43babc21af3aeb64ad5aadbf327c495d135fab",
            SecureSession.toHex(SecureSession.resumeMac(k, "client", "adb", fill(16, 6), fill(16, 7)))
        )
        assertEquals(
            "e70f02f4542c20f16e6dbb9c937de52deeb70740d9adb38782301922f1a35dfb",
            SecureSession.toHex(SecureSession.connectionKeys(k, fill(16, 6), fill(16, 7)).first)
        )
    }

    @Test
    fun x25519AgreementMatches() {
        val a = SecureSession.generateKeyPair()
        val b = SecureSession.generateKeyPair()
        assertArrayEquals(SecureSession.x25519(a, b.pub), SecureSession.x25519(b, a.pub))
    }

    @Test
    fun lowOrderPointRejected() {
        val a = SecureSession.generateKeyPair()
        assertNull(SecureSession.x25519(a, ByteArray(32)))
    }

    @Test
    fun cipherDetectsTamperAndReplay() {
        val tx = CipherState(fill(32, 9))
        val rx = CipherState(fill(32, 9))
        val ct = tx.seal("hi".toByteArray())
        assertEquals("hi", String(rx.open(ct)!!))
        assertNull("replay must fail", rx.open(ct))
        val ct2 = tx.seal("x".toByteArray())
        ct2[0] = (ct2[0].toInt() xor 1).toByte()
        val rx2 = CipherState(fill(32, 9))
        assertEquals("hi", String(rx2.open(ct)!!))
        assertNull("tampered record must fail", rx2.open(ct2))
        assertNotEquals(SecureSession.oneTimeCode(fill(32, 1), "pc"), SecureSession.oneTimeCode(fill(32, 1), "phone"))
    }
}
