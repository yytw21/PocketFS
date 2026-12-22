package com.pocketfs.agent

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.Intent
import android.os.Build
import android.os.Environment
import android.os.IBinder
import org.json.JSONObject
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.File
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.ServerSocket
import java.net.Socket
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

enum class OfferDecision {
    ACCEPT,
    REJECT,
    BLOCK
}

data class IncomingOffer(
    val offerId: Long,
    val senderId: String,
    val senderName: String,
    val senderIp: String,
    val fileName: String,
    val fileSize: Long,
    val mimeType: String,
    val sha256: String,
    val previewType: String,
    val previewBytes: ByteArray,
    val decisionFuture: CompletableFuture<OfferDecision>
)

object PendingOfferRegistry {
    private val nextId = AtomicLong(1)
    private val offers = ConcurrentHashMap<Long, IncomingOffer>()

    fun register(offer: IncomingOffer) {
        offers[offer.offerId] = offer
    }

    fun nextOfferId(): Long = nextId.getAndIncrement()

    fun get(offerId: Long): IncomingOffer? = offers[offerId]

    fun complete(offerId: Long, decision: OfferDecision) {
        offers.remove(offerId)?.decisionFuture?.complete(decision)
    }
}

class PeerReceiveService : Service() {
    private val running = AtomicBoolean(false)
    private val pool = Executors.newCachedThreadPool()
    private val ipsWithOpenOffer = ConcurrentHashMap.newKeySet<String>()
    private var tcpSocket: ServerSocket? = null
    private var udpSocket: DatagramSocket? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        ensureNotificationChannel()
        val notification = Notification.Builder(this, CHANNEL_ID)
            .setContentTitle("PocketFS 安全接收服务")
            .setContentText("等待接收文件 (支持预览、指纹确认与黑名单拦截)")
            .setSmallIcon(android.R.drawable.stat_sys_download_done)
            .build()
        startForeground(Popups.NOTIF_RECEIVE_SERVICE, notification)

        if (running.compareAndSet(false, true)) {
            pool.execute { runUdpDiscoveryResponder() }
            pool.execute { runTcpOfferListener() }
        }
        return START_NOT_STICKY
    }

    override fun onDestroy() {
        running.set(false)
        try { tcpSocket?.close() } catch (_: Exception) {}
        try { udpSocket?.close() } catch (_: Exception) {}
        pool.shutdownNow()
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    private fun runUdpDiscoveryResponder() {
        try {
            val sock = DatagramSocket(PeerTransfer.DISCOVERY_PORT)
            udpSocket = sock
            val buf = ByteArray(512)
            val myId = BlacklistStore.localPeerId(this)
            val myName = "${Build.MANUFACTURER} ${Build.MODEL}"
            while (running.get()) {
                val pkt = DatagramPacket(buf, buf.size)
                sock.receive(pkt)
                val msg = String(pkt.data, 0, pkt.length, StandardCharsets.UTF_8).trim()
                if (msg == "POCKETFS_DISCOVER_V1") {
                    val reply = JSONObject()
                        .put("id", myId)
                        .put("name", myName)
                        .put("port", PeerTransfer.TRANSFER_PORT)
                        .put("fsPort", 19600)
                        .toString()
                        .toByteArray(StandardCharsets.UTF_8)
                    sock.send(DatagramPacket(reply, reply.size, pkt.address, pkt.port))
                }
            }
        } catch (_: Exception) {
        }
    }

    private fun runTcpOfferListener() {
        try {
            val ss = ServerSocket(PeerTransfer.TRANSFER_PORT, 16)
            tcpSocket = ss
            while (running.get()) {
                val client = ss.accept()
                pool.execute { handleIncomingOffer(client) }
            }
        } catch (_: Exception) {
        }
    }

    private fun handleIncomingOffer(socket: Socket) {
        try {
            socket.use { s ->
                s.soTimeout = 130_000
                val inp = DataInputStream(BufferedInputStream(s.getInputStream(), 65536))
                val out = DataOutputStream(BufferedOutputStream(s.getOutputStream()))

                val metaLen = inp.readInt()
                if (metaLen <= 0 || metaLen > 64 * 1024) return
                val metaBytes = ByteArray(metaLen)
                inp.readFully(metaBytes)
                val meta = JSONObject(String(metaBytes, StandardCharsets.UTF_8))

                val previewLen = inp.readInt()
                if (previewLen < 0 || previewLen > 256 * 1024) return
                val previewBytes = ByteArray(previewLen)
                if (previewLen > 0) inp.readFully(previewBytes)

                val senderIp = s.inetAddress.hostAddress ?: ""
                val senderId = meta.optString("senderId", "unknown")
                val senderName = meta.optString("senderName", "Unknown Device")
                val fileName = File(meta.optString("fileName", "received.bin")).name
                val fileSize = meta.optLong("fileSize", 0L)
                val mimeType = meta.optString("mimeType", "*/*")
                val sha256 = meta.optString("sha256", "")
                val previewType = meta.optString("previewType", "none")

                // 1. Check Blacklist immediately — zero popup, zero bytes written!
                if (BlacklistStore.isBlocked(this, senderId, senderIp)) {
                    writeDecision(out, "BLOCKED")
                    return
                }

                // 2. Reject malformed or abusive offers before bothering the user.
                val dlDirCheck = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS)
                val freeBytes = dlDirCheck.usableSpace - 64L * 1024 * 1024
                if (!SHA256_HEX.matches(sha256) || fileSize < 0 || fileSize > freeBytes) {
                    writeDecision(out, "REJECT")
                    return
                }
                // One open offer per sender IP: stops a LAN host from flooding popups.
                if (!ipsWithOpenOffer.add(senderIp)) {
                    writeDecision(out, "REJECT")
                    return
                }

                // 2. Launch security confirmation UI with preview & biometric verification
                val offerId = PendingOfferRegistry.nextOfferId()
                val future = CompletableFuture<OfferDecision>()
                val offer = IncomingOffer(
                    offerId = offerId,
                    senderId = senderId,
                    senderName = senderName,
                    senderIp = senderIp,
                    fileName = fileName,
                    fileSize = fileSize,
                    mimeType = mimeType,
                    sha256 = sha256,
                    previewType = previewType,
                    previewBytes = previewBytes,
                    decisionFuture = future
                )
                PendingOfferRegistry.register(offer)

                val confirmIntent = Intent(this, ReceiveConfirmActivity::class.java).apply {
                    addFlags(Intent.FLAG_ACTIVITY_MULTIPLE_TASK)
                    putExtra(ReceiveConfirmActivity.EXTRA_OFFER_ID, offerId)
                }
                val notifId = Popups.NOTIF_OFFER_BASE + (offerId % 100).toInt()
                Popups.show(this, confirmIntent, notifId, "$senderName 想发送文件", "$fileName · 点击预览并确认")

                val decision = try {
                    future.get(120, TimeUnit.SECONDS)
                } catch (_: Exception) {
                    PendingOfferRegistry.complete(offerId, OfferDecision.REJECT)
                    OfferDecision.REJECT
                } finally {
                    ipsWithOpenOffer.remove(senderIp)
                    Popups.cancel(this, notifId)
                }

                when (decision) {
                    OfferDecision.REJECT -> {
                        writeDecision(out, "REJECT")
                        return
                    }
                    OfferDecision.BLOCK -> {
                        BlacklistStore.blockPeer(this, senderId, senderName, senderIp)
                        writeDecision(out, "BLOCKED")
                        return
                    }
                    OfferDecision.ACCEPT -> {
                        writeDecision(out, "ACCEPT")
                    }
                }

                // 3. Receive exact fileSize bytes into /sdcard/Download/PocketFS/
                val dlDir = File(
                    Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS),
                    "PocketFS"
                )
                dlDir.mkdirs()
                val outFile = uniqueTargetFile(dlDir, fileName)
                val md = MessageDigest.getInstance("SHA-256")
                val buf = ByteArray(65536)
                var remaining = fileSize
                FileOutputStream(outFile).use { fos ->
                    while (remaining > 0) {
                        val toRead = minOf(buf.size.toLong(), remaining).toInt()
                        val n = inp.read(buf, 0, toRead)
                        if (n <= 0) break
                        fos.write(buf, 0, n)
                        md.update(buf, 0, n)
                        remaining -= n
                    }
                }
                val actualHash = md.digest().joinToString("") { "%02x".format(it) }
                if (remaining == 0L && sha256.equals(actualHash, ignoreCase = true)) {
                    writeDecision(out, "OK")
                } else {
                    outFile.delete()
                    writeDecision(out, "HASH_MISMATCH")
                }
            }
        } catch (e: Exception) {
            android.util.Log.w("PocketFS", "incoming offer aborted", e)
        }
    }

    private fun writeDecision(out: DataOutputStream, msg: String) {
        val bytes = msg.toByteArray(StandardCharsets.UTF_8)
        out.writeInt(bytes.size)
        out.write(bytes)
        out.flush()
    }

    private fun uniqueTargetFile(dir: File, name: String): File {
        var candidate = File(dir, name)
        if (!candidate.exists()) return candidate
        val base = candidate.nameWithoutExtension
        val ext = candidate.extension
        var idx = 1
        while (candidate.exists()) {
            val suffix = if (ext.isEmpty()) "($idx)" else "($idx).$ext"
            candidate = File(dir, "$base$suffix")
            idx++
        }
        return candidate
    }

    private fun ensureNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(NotificationManager::class.java)
            val ch = NotificationChannel(
                CHANNEL_ID,
                "PocketFS Secure Receive",
                NotificationManager.IMPORTANCE_LOW
            )
            nm.createNotificationChannel(ch)
        }
    }

    companion object {
        private const val CHANNEL_ID = "pocketfs_receive"
        private val SHA256_HEX = Regex("^[0-9a-fA-F]{64}$")
    }
}
