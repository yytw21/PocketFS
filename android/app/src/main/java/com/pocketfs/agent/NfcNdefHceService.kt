package com.pocketfs.agent

import android.nfc.cardemulation.HostApduService
import android.os.Bundle
import java.nio.charset.StandardCharsets

/**
 * Emulates an NFC Forum Type 4 Tag containing an NDEF URI record pointing to WebShareServer.
 * Any Android phone (without PocketFS installed) tapping this device via NFC automatically
 * receives the download URL and can open it in the system browser.
 */
class NfcNdefHceService : HostApduService() {
    private var selectedFile = 0

    override fun processCommandApdu(commandApdu: ByteArray, extras: Bundle?): ByteArray {
        if (commandApdu.size < 4) return SW_UNKNOWN

        // SELECT AID D2760000850101 (NDEF Tag Application)
        if (matchesSelectAid(commandApdu)) {
            // Only act as a tag while a share is actually running; otherwise stay silent
            // instead of handing out a stale or loopback URL.
            if (currentShareUrl == null || !WebShareServer.sessionActive) return SW_NOT_FOUND
            selectedFile = 0
            return SW_OK
        }

        // SELECT FILE (00 A4 00 0C 02 XX YY)
        if (commandApdu.size >= 7 &&
            commandApdu[0] == 0x00.toByte() &&
            commandApdu[1] == 0xA4.toByte() &&
            commandApdu[2] == 0x00.toByte() &&
            commandApdu[3] == 0x0C.toByte() &&
            commandApdu[4] == 0x02.toByte()
        ) {
            val fid = ((commandApdu[5].toInt() and 0xFF) shl 8) or (commandApdu[6].toInt() and 0xFF)
            return when (fid) {
                0xE103 -> {
                    selectedFile = 0xE103
                    SW_OK
                }
                0xE104 -> {
                    selectedFile = 0xE104
                    SW_OK
                }
                else -> SW_NOT_FOUND
            }
        }

        // READ BINARY (00 B0 offset_hi offset_lo le)
        if (commandApdu.size >= 5 &&
            commandApdu[0] == 0x00.toByte() &&
            commandApdu[1] == 0xB0.toByte()
        ) {
            val offset = ((commandApdu[2].toInt() and 0xFF) shl 8) or (commandApdu[3].toInt() and 0xFF)
            val leRaw = commandApdu[4].toInt() and 0xFF
            val le = if (leRaw == 0) 256 else leRaw

            val data = when (selectedFile) {
                0xE103 -> CC_FILE
                0xE104 -> buildNdefFile(currentShareUrl ?: return SW_NOT_FOUND)
                else -> return SW_NOT_FOUND
            }
            if (offset >= data.size) return SW_OK
            val end = minOf(data.size, offset + le)
            val slice = data.copyOfRange(offset, end)
            return slice + SW_OK
        }

        return SW_UNKNOWN
    }

    override fun onDeactivated(reason: Int) {
        selectedFile = 0
    }

    private fun matchesSelectAid(apdu: ByteArray): Boolean {
        if (apdu.size < 12) return false
        if (apdu[0] != 0x00.toByte() || apdu[1] != 0xA4.toByte() || apdu[2] != 0x04.toByte() || apdu[3] != 0x00.toByte()) {
            return false
        }
        val lc = apdu[4].toInt() and 0xFF
        if (lc != NDEF_AID.size || apdu.size < 5 + lc) return false
        for (i in NDEF_AID.indices) {
            if (apdu[5 + i] != NDEF_AID[i]) return false
        }
        return true
    }

    companion object {
        @Volatile
        var currentShareUrl: String? = null

        private val SW_OK = byteArrayOf(0x90.toByte(), 0x00.toByte())
        private val SW_NOT_FOUND = byteArrayOf(0x6A.toByte(), 0x82.toByte())
        private val SW_UNKNOWN = byteArrayOf(0x6F.toByte(), 0x00.toByte())

        private val NDEF_AID = byteArrayOf(
            0xD2.toByte(), 0x76.toByte(), 0x00.toByte(), 0x00.toByte(),
            0x85.toByte(), 0x01.toByte(), 0x01.toByte()
        )

        // Capability Container (Type 4 Tag v2.0, NDEF File E104 max 2048 bytes)
        private val CC_FILE = byteArrayOf(
            0x00, 0x0F, // CCLEN = 15
            0x20,       // Mapping Version 2.0
            0x00, 0xFF.toByte(), // MLe = 255
            0x00, 0xFF.toByte(), // MLc = 255
            0x04, 0x06, // NDEF File Control TLV
            0xE1.toByte(), 0x04, // NDEF File ID
            0x08, 0x00, // Max NDEF size = 2048
            0x00,       // Read access without security
            0xFF.toByte() // Write access disabled
        )

        fun buildNdefFile(url: String): ByteArray {
            val (prefixCode, body) = if (url.startsWith("http://")) {
                0x03.toByte() to url.removePrefix("http://")
            } else if (url.startsWith("https://")) {
                0x04.toByte() to url.removePrefix("https://")
            } else {
                0x00.toByte() to url
            }
            val bodyBytes = body.toByteArray(StandardCharsets.UTF_8)
            val payloadLen = 1 + bodyBytes.size
            // Short NDEF record: MB=1, ME=1, CF=0, SR=1, IL=0, TNF=1 (Well-Known) -> 0xD1
            val ndefRecord = ByteArray(4 + payloadLen)
            ndefRecord[0] = 0xD1.toByte()
            ndefRecord[1] = 0x01.toByte() // Type length = 1 ('U')
            ndefRecord[2] = payloadLen.toByte()
            ndefRecord[3] = 'U'.code.toByte()
            ndefRecord[4] = prefixCode
            System.arraycopy(bodyBytes, 0, ndefRecord, 5, bodyBytes.size)

            val file = ByteArray(2 + ndefRecord.size)
            file[0] = ((ndefRecord.size ushr 8) and 0xFF).toByte()
            file[1] = (ndefRecord.size and 0xFF).toByte()
            System.arraycopy(ndefRecord, 0, file, 2, ndefRecord.size)
            return file
        }
    }
}
