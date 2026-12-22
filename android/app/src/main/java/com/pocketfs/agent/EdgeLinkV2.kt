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
 * Trusted PC sessions. Persisted to [storeFile] when provided so previously verified PCs
 * reconnect silently via challenge-response resume across app / idle service restarts,
 * until the user explicitly revokes them.
 */
class SessionRegistry(private val storeFile: File? = null) {
    private val sessions = ConcurrentHashMap<String, PcSession>()
    val listeners: MutableList<() -> Unit> = CopyOnWriteArrayList()

    companion object {
        const val MAX_SESSIONS = 8
    }

    init {
        loadPersisted()
    }

    private fun loadPersisted() {
        val f = storeFile ?: return
        if (!f.exists()) return
        try {
            val arr = org.json.JSONArray(f.readText(StandardCharsets.UTF_8))
            for (i in 0 until arr.length()) {
                val o = arr.getJSONObject(i)
                val sid = o.optString("session_id")
                val keyHex = o.optString("key_hex")
                if (sid.isEmpty() || keyHex.length != 64) continue
                val key = fromHex(keyHex) ?: continue
                val s = PcSession(
                    sessionId = sid,
                    key = key,
                    peerName = o.optString("peer_name", "PC"),
                    peerInfo = o.optString("peer_info", ""),
                    peerIp = o.optString("peer_ip", ""),
                    createdAtMs = o.optLong("created_at_ms", System.currentTimeMillis())
                )
                sessions[sid] = s
            }
        } catch (e: Exception) {
            Log.w(TAG, "cannot load trusted sessions", e)
        }
    }

    @Synchronized
    private fun savePersisted() {
        val f = storeFile ?: return
        try {
            val arr = org.json.JSONArray()
            for (s in sessions.values) {
                if (s.sessionId == "adb") continue
                arr.put(
                    JSONObject()
                        .put("session_id", s.sessionId)
                        .put("key_hex", SecureSession.toHex(s.key))
                        .put("peer_name", s.peerName)
                        .put("peer_info", s.peerInfo)
                        .put("peer_ip", s.peerIp)
                        .put("created_at_ms", s.createdAtMs)
                )
            }
            f.writeText(arr.toString(), StandardCharsets.UTF_8)
        } catch (e: Exception) {
            Log.w(TAG, "cannot save trusted sessions", e)
        }
    }

    private fun fromHex(hex: String): ByteArray? {
        if (hex.length % 2 != 0) return null
        val out = ByteArray(hex.length / 2)
        return try {
            for (i in out.indices) {
                out[i] = hex.substring(i * 2, i * 2 + 2).toInt(16).toByte()
            }
            out
        } catch (_: Exception) {
            null
        }
    }

    fun attach(s: PcSession, socket: Socket) {
        s.sockets.add(socket)
        s.lastUsedMs = System.currentTimeMillis()
        notifyChanged()
    }

    fun detach(s: PcSession, socket: Socket): Boolean {
        if (!s.sockets.remove(socket)) return false
        if (s.sockets.isEmpty()) s.offlineSinceMs = System.currentTimeMillis()
        notifyChanged()
        return true
    }

    fun create(key: ByteArray, peerName: String, peerInfo: String, peerIp: String): PcSession {
        // Replace any older offline session for the same PC name so the list stays tidy.
        for (old in sessions.values.toList()) {
            if (old.sessionId != "adb" && !old.online && old.peerName == peerName) {
                revoke(old.sessionId)
            }
        }
        if (sessions.size >= MAX_SESSIONS) {
            sessions.values.filter { it.sessionId != "adb" }.minByOrNull { it.lastUsedMs }?.let { revoke(it.sessionId) }
        }
        val sid = SecureSession.toHex(SecureSession.randomBytes(16))
        val s = PcSession(sid, key, peerName, peerInfo, peerIp)
        sessions[sid] = s
        savePersisted()
        notifyChanged()
        return s
    }

    /** ADB mode: the PC generated the key and passed it over the trusted adb channel. */
    fun registerFixed(sessionId: String, key: ByteArray, peerName: String) {
        sessions[sessionId] = PcSession(sessionId, key, peerName, "ADB", "127.0.0.1")
    }

    fun get(sid: String): PcSession? = sessions[sid]

    fun list(): List<PcSession> =
        sessions.values.filter { it.sessionId != "adb" }.sortedBy { it.createdAtMs }

    fun revoke(sid: String) {
        val s = sessions.remove(sid) ?: return
        s.outbox.failAll("电脑已断开连接")
        for (sock in s.sockets) {
            try {
                sock.close()
            } catch (_: Exception) {
            }
        }
        savePersisted()
        notifyChanged()
    }

    /** Close live sockets on service stop without forgetting trusted PCs. */
    fun closeAllSockets() {
        for (s in sessions.values) {
            s.outbox.failAll("服务已休眠")
            for (sock in s.sockets.toList()) {
                try {
                    sock.close()
                } catch (_: Exception) {
                }
            }
            s.sockets.clear()
        }
        notifyChanged()
    }

    fun revokeAll() {
        for (sid in sessions.keys.toList()) revoke(sid)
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
    val sessions = SessionRegistry(File(context.filesDir, "trusted_sessions.json"))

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
