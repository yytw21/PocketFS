package com.pocketfs.agent

import android.content.Context
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.os.Build
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.math.BigInteger
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetSocketAddress
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * Pure-Kotlin RFC 7748 X25519 + EdgeLink v2 Trust Store + UDP :27204 & NSD Discovery.
 */
object EdgeLinkCrypto {
    private val P = BigInteger.ONE.shiftLeft(255).subtract(BigInteger.valueOf(19))
    private val A24 = BigInteger.valueOf(121665)

    fun generateKeyPair(): Pair<ByteArray, ByteArray> {
        val priv = ByteArray(32)
        SecureRandom().nextBytes(priv)
        priv[0] = (priv[0].toInt() and 248).toByte()
        priv[31] = (priv[31].toInt() and 127).toByte()
        priv[31] = (priv[31].toInt() or 64).toByte()
        val base = ByteArray(32).apply { this[0] = 9 }
        val pub = x25519(priv, base)
        return priv to pub
    }

    fun x25519(scalarBytes: ByteArray, uBytes: ByteArray): ByteArray {
        val k = scalarBytes.copyOf(32)
        k[0] = (k[0].toInt() and 248).toByte()
        k[31] = (k[31].toInt() and 127).toByte()
        k[31] = (k[31].toInt() or 64).toByte()

        val u = uBytes.copyOf(32)
        u[31] = (u[31].toInt() and 0x7F).toByte()

        val x1 = decodeLittleEndian(u).mod(P)
        var x2 = BigInteger.ONE
        var z2 = BigInteger.ZERO
        var x3 = x1
        var z3 = BigInteger.ONE
        var swap = 0

        for (t in 254 downTo 0) {
            val kt = (k[t / 8].toInt() ushr (t % 8)) and 1
            swap = swap xor kt
            if (swap != 0) {
                var tmp = x2; x2 = x3; x3 = tmp
                tmp = z2; z2 = z3; z3 = tmp
            }
            swap = kt

            val a = x2.add(z2).mod(P)
            val aa = a.multiply(a).mod(P)
            val b = x2.subtract(z2).mod(P)
            val bb = b.multiply(b).mod(P)
            val e = aa.subtract(bb).mod(P)
            val c = x3.add(z3).mod(P)
            val d = x3.subtract(z3).mod(P)
            val da = d.multiply(a).mod(P)
            val cb = c.multiply(b).mod(P)
            val sumDaCb = da.add(cb).mod(P)
            val diffDaCb = da.subtract(cb).mod(P)
            x3 = sumDaCb.multiply(sumDaCb).mod(P)
            z3 = x1.multiply(diffDaCb.multiply(diffDaCb).mod(P)).mod(P)
            x2 = aa.multiply(bb).mod(P)
            z2 = e.multiply(aa.add(A24.multiply(e)).mod(P)).mod(P)
        }

        if (swap != 0) {
            val tmpX = x2; x2 = x3; x3 = tmpX
            val tmpZ = z2; z2 = z3; z3 = tmpZ
        }

        val z2Inv = z2.modPow(P.subtract(BigInteger.TWO), P)
        val res = x2.multiply(z2Inv).mod(P)
        return encodeLittleEndian(res)
    }

    private fun decodeLittleEndian(b: ByteArray): BigInteger {
        val rev = b.reversedArray()
        return BigInteger(1, rev)
    }

    private fun encodeLittleEndian(v: BigInteger): ByteArray {
        val be = v.toByteArray()
        val out = ByteArray(32)
        var j = 0
        for (i in be.size - 1 downTo 0) {
            if (j >= 32) break
            out[j++] = be[i]
        }
        return out
    }

    fun deriveSharedKey(localPriv: ByteArray, peerPub: ByteArray): ByteArray {
        val shared = x25519(localPriv, peerPub)
        val md = MessageDigest.getInstance("SHA-256")
        md.update(shared)
        md.update("edgelink-v2-session".toByteArray(StandardCharsets.UTF_8))
        return md.digest()
    }

    fun computeSasCode(sharedKey: ByteArray, pubA: ByteArray, pubB: ByteArray): String {
        val cmp = compareUnsigned(pubA, pubB)
        val first = if (cmp <= 0) pubA else pubB
        val second = if (cmp <= 0) pubB else pubA
        val md = MessageDigest.getInstance("SHA-256")
        md.update(sharedKey)
        md.update(first)
        md.update(second)
        val digest = md.digest()
        val valInt = ((digest[0].toInt() and 0xFF) shl 24) or
            ((digest[1].toInt() and 0xFF) shl 16) or
            ((digest[2].toInt() and 0xFF) shl 8) or
            (digest[3].toInt() and 0xFF)
        val unsignedVal = valInt.toLong() and 0xFFFF_FFFFL
        val code = (unsignedVal % 1_000_000L).toInt()
        return String.format("%03d-%03d", code / 1000, code % 1000)
    }

    private fun compareUnsigned(a: ByteArray, b: ByteArray): Int {
        val len = minOf(a.size, b.size)
        for (i in 0 until len) {
            val av = a[i].toInt() and 0xFF
            val bv = b[i].toInt() and 0xFF
            if (av != bv) return av - bv
        }
        return a.size - b.size
    }

    fun computeAuthTag(sharedKey: ByteArray, nonce: ByteArray, pcId: String): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(sharedKey, "HmacSHA256"))
        mac.update(nonce)
        mac.update(pcId.toByteArray(StandardCharsets.UTF_8))
        mac.update("edgelink-v2-auth".toByteArray(StandardCharsets.UTF_8))
        return mac.doFinal()
    }

    fun constantTimeEquals(a: ByteArray, b: ByteArray): Boolean {
        if (a.size != b.size) return false
        var diff = 0
        for (i in a.indices) {
            diff = diff or (a[i].toInt() xor b[i].toInt())
        }
        return diff == 0
    }

    fun toHex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it) }

    fun fromHex(hex: String): ByteArray {
        val clean = hex.trim()
        val out = ByteArray(clean.length / 2)
        for (i in out.indices) {
            out[i] = clean.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
        return out
    }
}

data class TrustedPc(
    val pcId: String,
    val pcName: String,
    val sharedKey: ByteArray
)

data class PendingPairRequest(
    val pcId: String,
    val pcName: String,
    val pcPubkey: ByteArray,
    val sharedKey: ByteArray,
    val sasCode: String,
    @Volatile var status: Int = 0 // 0=pending, 1=approved, 2=rejected
)

class EdgeLinkManager(private val context: Context) {
    private val storeFile = File(context.filesDir, "edgelink_peers.json")
    val deviceId: String
    val deviceName: String = Build.MODEL ?: "Android"
    val privKey: ByteArray
    val pubKey: ByteArray
    val pubKeyHex: String

    private val trustedPcs = ConcurrentHashMap<String, TrustedPc>()
    private val pendingPairs = ConcurrentHashMap<String, PendingPairRequest>()

    @Volatile
    var onPairRequestListener: ((PendingPairRequest) -> Unit)? = null

    private val discoveryRunning = AtomicBoolean(false)
    private var udpSocket: DatagramSocket? = null
    private var nsdManager: NsdManager? = null
    private var nsdRegListener: NsdManager.RegistrationListener? = null

    init {
        if (storeFile.exists()) {
            val json = JSONObject(storeFile.readText(StandardCharsets.UTF_8))
            deviceId = json.getString("device_id")
            privKey = EdgeLinkCrypto.fromHex(json.getString("privkey_hex"))
            pubKey = EdgeLinkCrypto.fromHex(json.getString("pubkey_hex"))
            val peers = json.optJSONArray("trusted_pcs") ?: JSONArray()
            for (i in 0 until peers.length()) {
                val obj = peers.getJSONObject(i)
                val pcId = obj.getString("pc_id")
                val pcName = obj.optString("pc_name", pcId)
                val sk = EdgeLinkCrypto.fromHex(obj.getString("shared_key_hex"))
                trustedPcs[pcId] = TrustedPc(pcId, pcName, sk)
            }
        } else {
            val (pr, pu) = EdgeLinkCrypto.generateKeyPair()
            privKey = pr
            pubKey = pu
            val md = MessageDigest.getInstance("SHA-256")
            md.update(pubKey)
            deviceId = EdgeLinkCrypto.toHex(md.digest().copyOf(8))
            saveStore()
        }
        pubKeyHex = EdgeLinkCrypto.toHex(pubKey)
    }

    @Synchronized
    private fun saveStore() {
        val root = JSONObject()
        root.put("device_id", deviceId)
        root.put("privkey_hex", EdgeLinkCrypto.toHex(privKey))
        root.put("pubkey_hex", EdgeLinkCrypto.toHex(pubKey))
        val arr = JSONArray()
        for (pc in trustedPcs.values) {
            val obj = JSONObject()
            obj.put("pc_id", pc.pcId)
            obj.put("pc_name", pc.pcName)
            obj.put("shared_key_hex", EdgeLinkCrypto.toHex(pc.sharedKey))
            arr.put(obj)
        }
        root.put("trusted_pcs", arr)
        storeFile.writeText(root.toString(2), StandardCharsets.UTF_8)
    }

    fun isTrusted(pcId: String): Boolean = trustedPcs.containsKey(pcId)

    fun listTrusted(): List<TrustedPc> = trustedPcs.values.toList()

    fun listPending(): List<PendingPairRequest> =
        pendingPairs.values.filter { it.status == 0 }.toList()

    fun verifyAuth(pcId: String, nonce: ByteArray, tag: ByteArray): Boolean {
        val pc = trustedPcs[pcId] ?: return false
        val expected = EdgeLinkCrypto.computeAuthTag(pc.sharedKey, nonce, pcId)
        return EdgeLinkCrypto.constantTimeEquals(expected, tag)
    }

    fun handlePairInit(pcId: String, pcName: String, pcPubkey: ByteArray): Int {
        if (trustedPcs.containsKey(pcId)) {
            return 1 // Already trusted
        }
        val sharedKey = EdgeLinkCrypto.deriveSharedKey(privKey, pcPubkey)
        val sas = EdgeLinkCrypto.computeSasCode(sharedKey, pubKey, pcPubkey)
        val req = PendingPairRequest(pcId, pcName, pcPubkey, sharedKey, sas, status = 0)
        pendingPairs[pcId] = req
        onPairRequestListener?.invoke(req)
        return 0
    }

    fun getPairStatus(pcId: String): Int {
        if (trustedPcs.containsKey(pcId)) return 1
        return pendingPairs[pcId]?.status ?: 0
    }

    fun approvePair(pcId: String) {
        val req = pendingPairs[pcId] ?: return
        req.status = 1
        trustedPcs[pcId] = TrustedPc(req.pcId, req.pcName, req.sharedKey)
        saveStore()
    }

    fun rejectPair(pcId: String) {
        pendingPairs[pcId]?.status = 2
    }

    fun revokePc(pcId: String) {
        trustedPcs.remove(pcId)
        pendingPairs.remove(pcId)
        saveStore()
    }

    fun startDiscovery(pocketFsPort: Int = 19600) {
        if (!discoveryRunning.compareAndSet(false, true)) return

        // Channel A & D: UDP :27204 Discovery Responder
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
                    put("pubkey", pubKeyHex)
                    put("pocketfs_port", pocketFsPort)
                    put("edgeflow_ctrl_port", 27210)
                    put("edgeflow_udp_port", 27212)
                }.toString().toByteArray(StandardCharsets.UTF_8)

                while (discoveryRunning.get()) {
                    val pkt = DatagramPacket(buf, buf.size)
                    sock.receive(pkt)
                    val msg = String(pkt.data, 0, pkt.length, StandardCharsets.UTF_8).trim()
                    if (msg == "EDGELINK_DISCOVER_V2" || msg == "POCKETFS_DISCOVER_V1") {
                        val reply = DatagramPacket(respJson, respJson.size, pkt.socketAddress)
                        sock.send(reply)
                    }
                }
            } catch (_: Exception) {
            }
        }.start()

        // Channel B: Android NSD (_edgelink._tcp.)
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
                override fun onRegistrationFailed(serviceInfo: NsdServiceInfo, errorCode: Int) {}
                override fun onServiceUnregistered(serviceInfo: NsdServiceInfo) {}
                override fun onUnregistrationFailed(serviceInfo: NsdServiceInfo, errorCode: Int) {}
            }
            nsdRegListener = listener
            mgr?.registerService(info, NsdManager.PROTOCOL_DNS_SD, listener)
        } catch (_: Exception) {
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
