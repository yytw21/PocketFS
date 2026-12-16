package com.pocketfs.agent

import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.os.Build
import org.json.JSONObject
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.File
import java.io.FileInputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.charset.StandardCharsets
import java.security.MessageDigest

data class DiscoveredPeer(
    val id: String,
    val name: String,
    val ip: String,
    val port: Int
)

enum class SendOutcome {
    ACCEPTED_AND_SENT,
    REJECTED_BY_RECEIVER,
    BLOCKED_BY_RECEIVER,
    ERROR
}

data class SendResult(
    val outcome: SendOutcome,
    val message: String
)

object PeerTransfer {
    const val DISCOVERY_PORT = 19681
    const val TRANSFER_PORT = 19682
    private const val DISCOVER_MSG = "POCKETFS_DISCOVER_V1"

    fun discoverPeers(context: Context, timeoutMs: Int = 1200): List<DiscoveredPeer> {
        val localId = BlacklistStore.localPeerId(context)
        val found = linkedMapOf<String, DiscoveredPeer>()
        try {
            DatagramSocket().use { sock ->
                sock.broadcast = true
                sock.soTimeout = timeoutMs
                val req = DISCOVER_MSG.toByteArray(StandardCharsets.UTF_8)
                val targets = listOf(InetAddress.getByName("255.255.255.255"))
                for (t in targets) {
                    try {
                        sock.send(DatagramPacket(req, req.size, t, DISCOVERY_PORT))
                    } catch (_: Exception) {
                    }
                }
                val buf = ByteArray(1024)
                val deadline = System.currentTimeMillis() + timeoutMs
                while (System.currentTimeMillis() < deadline) {
                    try {
                        val pkt = DatagramPacket(buf, buf.size)
                        sock.receive(pkt)
                        val json = JSONObject(String(pkt.data, 0, pkt.length, StandardCharsets.UTF_8))
                        val id = json.optString("id")
                        if (id.isNotEmpty() && id != localId) {
                            val name = json.optString("name", pkt.address.hostAddress ?: "Android")
                            val port = json.optInt("port", TRANSFER_PORT)
                            found[id] = DiscoveredPeer(id, name, pkt.address.hostAddress ?: "", port)
                        }
                    } catch (_: Exception) {
                        break
                    }
                }
            }
        } catch (_: Exception) {
        }
        return found.values.toList()
    }

    fun sendFileToPeer(context: Context, peerIp: String, peerPort: Int, file: File): SendResult {
        if (!file.exists() || !file.isFile) {
            return SendResult(SendOutcome.ERROR, "File not found: ${file.name}")
        }
        val senderId = BlacklistStore.localPeerId(context)
        val senderName = "${Build.MANUFACTURER} ${Build.MODEL}"
        val mime = BluetoothShareHelper.mimeTypeFor(file)
        val sha256 = computeSha256(file)
        val (previewType, previewBytes) = buildPreview(file, mime)

        val meta = JSONObject()
            .put("senderId", senderId)
            .put("senderName", senderName)
            .put("fileName", file.name)
            .put("fileSize", file.length())
            .put("mimeType", mime)
            .put("sha256", sha256)
            .put("previewType", previewType)
            .toString()
            .toByteArray(StandardCharsets.UTF_8)

        return try {
            Socket().use { sock ->
                sock.connect(InetSocketAddress(peerIp, peerPort), 5000)
                sock.soTimeout = 130_000
                val out = DataOutputStream(BufferedOutputStream(sock.getOutputStream(), 65536))
                val inp = DataInputStream(BufferedInputStream(sock.getInputStream()))

                // Send OFFER metadata + preview ONLY (no file payload yet!)
                out.writeInt(meta.size)
                out.write(meta)
                out.writeInt(previewBytes.size)
                if (previewBytes.isNotEmpty()) {
                    out.write(previewBytes)
                }
                out.flush()

                // Wait for receiver decision
                val decisionLen = inp.readInt()
                val decisionBytes = ByteArray(decisionLen.coerceIn(0, 1024))
                inp.readFully(decisionBytes)
                val decision = String(decisionBytes, StandardCharsets.UTF_8)

                when (decision) {
                    "REJECT" -> SendResult(SendOutcome.REJECTED_BY_RECEIVER, "对方已拒绝接收该文件")
                    "BLOCKED" -> SendResult(SendOutcome.BLOCKED_BY_RECEIVER, "已被对方拉黑，传输已拦截")
                    "ACCEPT" -> {
                        FileInputStream(file).use { fis ->
                            val buf = ByteArray(65536)
                            while (true) {
                                val n = fis.read(buf)
                                if (n <= 0) break
                                out.write(buf, 0, n)
                            }
                            out.flush()
                        }
                        val statusLen = inp.readInt()
                        val statusBytes = ByteArray(statusLen.coerceIn(0, 1024))
                        inp.readFully(statusBytes)
                        val status = String(statusBytes, StandardCharsets.UTF_8)
                        if (status == "OK") {
                            SendResult(SendOutcome.ACCEPTED_AND_SENT, "对方已验证并成功接收: ${file.name}")
                        } else {
                            SendResult(SendOutcome.ERROR, "传输校验失败: $status")
                        }
                    }
                    else -> SendResult(SendOutcome.ERROR, "未知响应: $decision")
                }
            }
        } catch (e: Exception) {
            SendResult(SendOutcome.ERROR, "发送失败: ${e.message}")
        }
    }

    private fun buildPreview(file: File, mime: String): Pair<String, ByteArray> {
        val ext = file.extension.lowercase()
        if (mime.startsWith("text/") || ext in setOf("txt", "md", "log", "json", "xml", "csv", "ini", "conf")) {
            return try {
                val maxRead = minOf(file.length(), 4096L).toInt()
                val buf = ByteArray(maxRead)
                FileInputStream(file).use { it.read(buf) }
                "text" to buf
            } catch (_: Exception) {
                "none" to ByteArray(0)
            }
        }
        if (mime.startsWith("image/") || ext in setOf("jpg", "jpeg", "png", "webp")) {
            return try {
                val opts = BitmapFactory.Options().apply { inJustDecodeBounds = true }
                BitmapFactory.decodeFile(file.absolutePath, opts)
                var sample = 1
                while (opts.outWidth / sample > 480 || opts.outHeight / sample > 480) {
                    sample *= 2
                }
                val decodeOpts = BitmapFactory.Options().apply { inSampleSize = sample }
                val bmp = BitmapFactory.decodeFile(file.absolutePath, decodeOpts) ?: return "none" to ByteArray(0)
                val baos = ByteArrayOutputStream()
                bmp.compress(Bitmap.CompressFormat.JPEG, 70, baos)
                bmp.recycle()
                val bytes = baos.toByteArray()
                if (bytes.size <= 128 * 1024) "image" to bytes else "none" to ByteArray(0)
            } catch (_: Exception) {
                "none" to ByteArray(0)
            }
        }
        return "none" to ByteArray(0)
    }

    fun computeSha256(file: File): String {
        val md = MessageDigest.getInstance("SHA-256")
        val buf = ByteArray(65536)
        FileInputStream(file).use { fis ->
            while (true) {
                val n = fis.read(buf)
                if (n <= 0) break
                md.update(buf, 0, n)
            }
        }
        return md.digest().joinToString("") { "%02x".format(it) }
    }
}
