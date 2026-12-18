package com.pocketfs.agent

import android.content.Context
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.util.Log
import org.json.JSONObject
import java.io.File
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.charset.StandardCharsets
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CopyOnWriteArraySet
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

private const val TAG = "PocketFS"

/** An authenticated PC session created by a completed dual-code handshake (or the ADB token). */
class PcSession(
    val sessionId: String,
    val key: ByteArray,
    val peerName: String,
    val peerInfo: String,
    val peerIp: String,
    val createdAtMs: Long = System.currentTimeMillis()
) {
    @Volatile
    var lastUsedMs: Long = createdAtMs
    val sockets: MutableSet<Socket> = CopyOnWriteArraySet()

    /** When the last connection of this session closed (or creation time). */
    @Volatile
    var offlineSinceMs: Long = createdAtMs

    val online: Boolean get() = sockets.isNotEmpty()

    /** Phone-to-PC sends waiting for this PC to fetch and acknowledge them. */
    val outbox = OutboxQueue()
}

/**
 * Live sessions only; nothing is persisted. When the service restarts every PC has to
 * go through the dual one-time-code handshake again, which is the intended behaviour.
 */
class SessionRegistry {
    private val sessions = ConcurrentHashMap<String, PcSession>()
    val listeners: MutableList<() -> Unit> = CopyOnWriteArrayList()

    companion object {
        const val MAX_SESSIONS = 8
        const val IDLE_EXPIRY_MS = 12L * 60 * 60 * 1000

        /**
         * A session with no connection at all is only useful for the PC's automatic
         * reconnect after a network blip, which happens within seconds. The PC keeps the
         * key in memory only, so after it exits the session can never be used again.
         */
        const val OFFLINE_EXPIRY_MS = 10L * 60 * 1000
    }

    fun attach(s: PcSession, socket: Socket) {
        s.sockets.add(socket)
        notifyChanged()
    }

    fun detach(s: PcSession, socket: Socket): Boolean {
        if (!s.sockets.remove(socket)) return false
        if (s.sockets.isEmpty()) s.offlineSinceMs = System.currentTimeMillis()
        notifyChanged()
        return true
    }

    private fun expired(s: PcSession, now: Long): Boolean =
        s.sessionId != "adb" && (
            now - s.lastUsedMs > IDLE_EXPIRY_MS ||
                (!s.online && now - s.offlineSinceMs > OFFLINE_EXPIRY_MS)
            )

    fun create(key: ByteArray, peerName: String, peerInfo: String, peerIp: String): PcSession {
        expire()
        // The same PC verified again (e.g. after restarting): its old sessions are dead
        // weight, since the PC kept their keys in memory only. Keep any still in use.
        for (old in sessions.values) {
            if (old.sessionId != "adb" && !old.online && old.peerName == peerName && old.peerIp == peerIp) {
                revoke(old.sessionId)
            }
        }
        if (sessions.size >= MAX_SESSIONS) {
            sessions.values.minByOrNull { it.lastUsedMs }?.let { revoke(it.sessionId) }
        }
        val sid = SecureSession.toHex(SecureSession.randomBytes(16))
        val s = PcSession(sid, key, peerName, peerInfo, peerIp)
        sessions[sid] = s
        notifyChanged()
        return s
    }

    /** ADB mode: the PC generated the key and passed it over the trusted adb channel. */
    fun registerFixed(sessionId: String, key: ByteArray, peerName: String) {
        sessions[sessionId] = PcSession(sessionId, key, peerName, "ADB", "127.0.0.1")
    }

    fun get(sid: String): PcSession? {
        val s = sessions[sid] ?: return null
        if (expired(s, System.currentTimeMillis())) {
            revoke(sid)
            return null
        }
        return s
    }

    fun list(): List<PcSession> {
        expire()
        return sessions.values.filter { it.sessionId != "adb" }.sortedBy { it.createdAtMs }
    }

    fun revoke(sid: String) {
        val s = sessions.remove(sid) ?: return
        s.outbox.failAll("电脑已断开连接")
        for (sock in s.sockets) {
            try {
                sock.close()
            } catch (_: Exception) {
            }
        }
        notifyChanged()
    }

    fun revokeAll() {
        for (sid in sessions.keys.toList()) revoke(sid)
    }

    private fun expire() {
        val now = System.currentTimeMillis()
        for (s in sessions.values) {
            if (expired(s, now)) revoke(s.sessionId)
        }
    }

    private fun notifyChanged() {
        for (l in listeners) {
            try {
                l()
            } catch (e: Exception) {
                Log.w(TAG, "session listener failed", e)
            }
        }
    }
}

/**
 * A connection request waiting for the phone user. The phone shows [localCode] (typed on
 * the PC) and the user must type [expectedPeerCode], the code shown on the PC.
 */
class PendingHandshake(
    val id: Long,
    val peerName: String,
    val peerInfo: String,
    val peerIp: String,
    val localCode: String,
    private val expectedPeerCode: String
) {
    /** true = phone user typed the right code and confirmed; false = rejected/cancelled. */
    val decision = CompletableFuture<Boolean>()

    val createdAtMs: Long = System.currentTimeMillis()

    @Volatile
    var pcConfirmed = false
        private set

    @Volatile
    var attemptsLeft = 3
        private set

    val listeners: MutableList<() -> Unit> = CopyOnWriteArrayList()

    enum class CodeResult { CORRECT, WRONG, EXHAUSTED }

    @Synchronized
    fun checkCode(entered: String): CodeResult {
        if (attemptsLeft <= 0) return CodeResult.EXHAUSTED
        val digits = entered.filter { it.isDigit() }
        if (SecureSession.ctEquals(
                digits.toByteArray(StandardCharsets.UTF_8),
                expectedPeerCode.toByteArray(StandardCharsets.UTF_8)
            )
        ) {
            return CodeResult.CORRECT
        }
        attemptsLeft--
        if (attemptsLeft <= 0) {
            decide(false)
            return CodeResult.EXHAUSTED
        }
        return CodeResult.WRONG
    }

    fun decide(accept: Boolean) {
        if (decision.complete(accept)) fireChanged()
    }

    /** The connection ended (success, failure or PC disconnect); the popup should go away. */
    @Volatile
    var closed = false
        private set

    fun close() {
        decide(false)
        closed = true
        fireChanged()
    }

    fun markPcConfirmed() {
        pcConfirmed = true
        fireChanged()
    }

    private fun fireChanged() {
        val main = Handler(Looper.getMainLooper())
        for (l in listeners) main.post(l)
    }
}

/** At most one handshake waits for the user at a time, which stops popup spam. */
object HandshakeRegistry {
    private val nextId = AtomicLong(1)
    private val pending = ConcurrentHashMap<Long, PendingHandshake>()

    /** Called on the server thread when a new request needs UI; set by the service. */
    @Volatile
    var onNewRequest: ((PendingHandshake) -> Unit)? = null

    @Synchronized
    fun tryCreate(
        peerName: String,
        peerInfo: String,
        peerIp: String,
        localCode: String,
        expectedPeerCode: String
    ): PendingHandshake? {
        if (pending.values.any { !it.decision.isDone }) return null
        pending.clear()
        val h = PendingHandshake(nextId.getAndIncrement(), peerName, peerInfo, peerIp, localCode, expectedPeerCode)
        pending[h.id] = h
        return h
    }

    fun get(id: Long): PendingHandshake? = pending[id]

    fun active(): PendingHandshake? =
        pending.values.firstOrNull { !it.decision.isDone && !it.closed }

    fun finish(h: PendingHandshake) {
        h.close()
        pending.remove(h.id)
    }
}

/** Device identity + discovery. Authentication lives in [SessionRegistry]. */
class EdgeLinkManager(private val context: Context) {
    private val storeFile = File(context.filesDir, "edgelink_peers.json")
    val deviceId: String
    val deviceName: String = Build.MODEL ?: "Android"
    val sessions = SessionRegistry()

    private val discoveryRunning = AtomicBoolean(false)
    private var udpSocket: DatagramSocket? = null
    private var nsdManager: NsdManager? = null
    private var nsdRegListener: NsdManager.RegistrationListener? = null

    init {
        var id: String? = null
        try {
            if (storeFile.exists()) {
                id = JSONObject(storeFile.readText(StandardCharsets.UTF_8)).optString("device_id").ifEmpty { null }
            }
        } catch (e: Exception) {
            Log.w(TAG, "edgelink store unreadable, regenerating", e)
        }
        deviceId = id ?: SecureSession.toHex(SecureSession.randomBytes(8))
        // The old file also held a private key and long-term shared keys; drop them.
        try {
            storeFile.writeText(JSONObject().put("device_id", deviceId).toString(), StandardCharsets.UTF_8)
        } catch (e: Exception) {
            Log.w(TAG, "cannot persist device id", e)
        }
    }

    fun startDiscovery(pocketFsPort: Int = 19600) {
        if (!discoveryRunning.compareAndSet(false, true)) return

        Thread {
            try {
                val sock = DatagramSocket(null).apply {
                    reuseAddress = true
                    bind(InetSocketAddress(27204))
                }
                udpSocket = sock
                val buf = ByteArray(1024)
                val respJson = JSONObject().apply {
                    put("proto", "edgelink/2")
                    put("device_id", deviceId)
                    put("name", deviceName)
                    put("pocketfs_port", pocketFsPort)
                    put("edgeflow_ctrl_port", 27210)
                    put("edgeflow_udp_port", 27212)
                }.toString().toByteArray(StandardCharsets.UTF_8)

                while (discoveryRunning.get()) {
                    val pkt = DatagramPacket(buf, buf.size)
                    sock.receive(pkt)
                    val msg = String(pkt.data, 0, pkt.length, StandardCharsets.UTF_8).trim()
                    if (msg == "EDGELINK_DISCOVER_V2" || msg == "POCKETFS_DISCOVER_V1") {
                        sock.send(DatagramPacket(respJson, respJson.size, pkt.socketAddress))
                    }
                }
            } catch (e: Exception) {
                if (discoveryRunning.get()) Log.w(TAG, "UDP discovery stopped", e)
            }
        }.start()

        try {
            val mgr = context.getSystemService(Context.NSD_SERVICE) as? NsdManager
            nsdManager = mgr
            val info = NsdServiceInfo().apply {
                serviceName = "EdgeLink-$deviceName-$deviceId".take(48)
                serviceType = "_edgelink._tcp."
                port = pocketFsPort
                setAttribute("id", deviceId)
                setAttribute("name", deviceName)
                setAttribute("pocketfs", pocketFsPort.toString())
            }
            val listener = object : NsdManager.RegistrationListener {
                override fun onServiceRegistered(serviceInfo: NsdServiceInfo) {}
                override fun onRegistrationFailed(serviceInfo: NsdServiceInfo, errorCode: Int) {
                    Log.w(TAG, "NSD registration failed: $errorCode")
                }
                override fun onServiceUnregistered(serviceInfo: NsdServiceInfo) {}
                override fun onUnregistrationFailed(serviceInfo: NsdServiceInfo, errorCode: Int) {}
            }
            nsdRegListener = listener
            mgr?.registerService(info, NsdManager.PROTOCOL_DNS_SD, listener)
        } catch (e: Exception) {
            Log.w(TAG, "NSD unavailable", e)
        }
    }

    fun stopDiscovery() {
        discoveryRunning.set(false)
        try {
            udpSocket?.close()
        } catch (_: Exception) {
        }
        udpSocket = null
        try {
            nsdRegListener?.let { nsdManager?.unregisterService(it) }
        } catch (_: Exception) {
        }
        nsdRegListener = null
    }
}
