package com.pocketfs.agent

import android.content.ContentValues
import android.content.Context
import android.media.MediaScannerConnection
import android.os.Build
import android.util.Log
import android.provider.MediaStore
import org.json.JSONObject
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.DataInputStream
import java.io.EOFException
import java.io.File
import java.io.IOException
import java.io.RandomAccessFile
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.Semaphore
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

class PocketFsServer(
    private val bindHost: String,
    private val port: Int,
    private val rootDir: File,
    private val deviceLabel: String = "Android",
    private val context: Context? = null,
    private val sessions: SessionRegistry,
    /** false for the headless ADB agent: it has no UI to show the verification popup. */
    private val allowHandshake: Boolean = context != null
) {
    private val running = AtomicBoolean(false)
    private var serverSocket: ServerSocket? = null
    private val pool = Executors.newCachedThreadPool()
    private val reaper: ScheduledExecutorService = Executors.newSingleThreadScheduledExecutor()
    private val indexer = StorageIndexer(rootDir)
    private val connectionSlots = Semaphore(MAX_CONNECTIONS)
    private val activeAuthed = AtomicInteger(0)
    private val rejectCooldown = ConcurrentHashMap<String, Long>()

    private data class WriteHandleEntry(
        val file: File,
        val raf: RandomAccessFile,
        @Volatile var dirty: Boolean = false,
        @Volatile var lastAccessMs: Long = System.currentTimeMillis()
    )

    private val writeHandles = ConcurrentHashMap<String, WriteHandleEntry>()

    @Volatile
    var onMediaCommittedListener: ((String) -> Unit)? = null

    /** Number of authenticated connections changed; the service uses it to hold wake locks only while in use. */
    @Volatile
    var onActiveConnectionsChanged: ((Int) -> Unit)? = null

    companion object {
        private const val TAG = "PocketFS"
        private const val MAX_CONNECTIONS = 48
        private const val PREAUTH_TIMEOUT_MS = 30_000
        private const val IDLE_TIMEOUT_MS = 10 * 60_000
        private const val HANDSHAKE_USER_TIMEOUT_S = 180L
        private const val REJECT_COOLDOWN_MS = 30_000L
    }

    fun start() {
        if (!running.compareAndSet(false, true)) return
        val addr = InetAddress.getByName(bindHost)
        val ss = ServerSocket(port, 64, addr)
        serverSocket = ss

        reaper.scheduleAtFixedRate({
            if (!running.get()) return@scheduleAtFixedRate
            val now = System.currentTimeMillis()
            val iter = writeHandles.entries.iterator()
            while (iter.hasNext()) {
                val (key, entry) = iter.next()
                if (now - entry.lastAccessMs > 3000L) {
                    if (writeHandles.remove(key, entry)) {
                        synchronized(entry) {
                            try {
                                entry.raf.close()
                            } catch (_: IOException) {
                            }
                        }
                    }
                }
            }
        }, 1, 1, TimeUnit.SECONDS)

        pool.execute {
            while (running.get()) {
                try {
                    val client = ss.accept()
                    if (!connectionSlots.tryAcquire()) {
                        try {
                            client.close()
                        } catch (_: IOException) {
                        }
                        continue
                    }
                    try {
                        client.tcpNoDelay = true
                        client.receiveBufferSize = 512 * 1024
                        client.sendBufferSize = 512 * 1024
                        pool.execute {
                            try {
                                handleClient(client)
                            } finally {
                                connectionSlots.release()
                            }
                        }
                    } catch (e: Exception) {
                        // The connection died before its handler started: give the slot back.
                        connectionSlots.release()
                        try {
                            client.close()
                        } catch (_: IOException) {
                        }
                        Log.w(TAG, "could not start connection handler", e)
                    }
                } catch (e: Exception) {
                    // Never let the accept thread die: the port would stay open but nothing
                    // would ever be accepted again.
                    if (!running.get()) break
                    if (e !is IOException) Log.e(TAG, "accept loop error", e)
                }
            }
        }
    }

    fun stop() {
        running.set(false)
        try {
            serverSocket?.close()
        } catch (_: IOException) {
        }
        for (entry in writeHandles.values) {
            synchronized(entry) {
                try {
                    if (entry.dirty) entry.raf.fd.sync()
                    entry.raf.close()
                } catch (_: IOException) {
                }
            }
        }
        writeHandles.clear()
        reaper.shutdownNow()
        pool.shutdownNow()
    }

    /** Per-connection handshake state (PC = initiator, phone = responder). */
    private class HsState(
        val pcName: String,
        val pcInfo: String,
        val commit: ByteArray,
        val phoneName: String,
        val phoneInfo: String,
        val kp: SecureSession.KeyPair,
        val nPhone: ByteArray
    ) {
        var key: ByteArray? = null
        var pending: PendingHandshake? = null
    }

    private class ConnState {
        var tx: CipherState? = null
        var rx: CipherState? = null
        var session: PcSession? = null
        var hs: HsState? = null
        var resumeSid: String? = null
        var resumeCn: ByteArray? = null
        var resumeSn: ByteArray? = null
        val authenticated get() = session != null && rx != null
    }

    private fun readFrame(input: DataInputStream, st: ConnState): Triple<Byte, Int, ByteArray>? {
        val rx = st.rx
        val frame: ByteArray
        if (rx != null) {
            val len = try {
                Integer.reverseBytes(input.readInt())
            } catch (_: EOFException) {
                return null
            }
            if (len < 13 + 16 || len > Protocol.MAX_RECORD_LEN) return null
            val ct = ByteArray(len)
            input.readFully(ct)
            frame = rx.open(ct) ?: return null // tampered / replayed record: drop the connection
        } else {
            val header = ByteArray(13)
            try {
                input.readFully(header)
            } catch (_: EOFException) {
                return null
            }
            val bb = ByteBuffer.wrap(header).order(ByteOrder.LITTLE_ENDIAN)
            bb.position(9)
            val len = bb.int
            if (len < 0 || len > Protocol.MAX_PREAUTH_PAYLOAD_LEN) return null
            val payload = ByteArray(len)
            if (len > 0) input.readFully(payload)
            frame = header + payload
        }
        if (frame.size < 13) return null
        for (i in 0 until 4) if (frame[i] != Protocol.MAGIC[i]) return null
        val bb = ByteBuffer.wrap(frame).order(ByteOrder.LITTLE_ENDIAN)
        bb.position(4)
        val op = bb.get()
        val reqId = bb.int
        val payloadLen = bb.int
        if (payloadLen < 0 || payloadLen != frame.size - 13) return null
        return Triple(op, reqId, frame.copyOfRange(13, frame.size))
    }

    private fun writeFrame(output: BufferedOutputStream, st: ConnState, status: Byte, reqId: Int, resp: ByteArray) {
        val plain = ByteBuffer.allocate(13 + resp.size).order(ByteOrder.LITTLE_ENDIAN)
        plain.put(Protocol.MAGIC)
        plain.put(status)
        plain.putInt(reqId)
        plain.putInt(resp.size)
        plain.put(resp)
        val tx = st.tx
        if (tx != null) {
            val ct = tx.seal(plain.array())
            output.write(ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(ct.size).array())
            output.write(ct)
        } else {
            output.write(plain.array())
        }
        output.flush()
    }

    private fun handleClient(socket: Socket) {
        var cachedPath: String? = null
        var cachedRaf: RandomAccessFile? = null
        val st = ConnState()
        val peerIp = socket.inetAddress.hostAddress ?: "unknown"

        fun closeCachedRaf() {
            try {
                cachedRaf?.close()
            } catch (_: IOException) {
            }
            cachedRaf = null
            cachedPath = null
        }

        try {
            socket.soTimeout = PREAUTH_TIMEOUT_MS
            socket.use { s ->
                val input = DataInputStream(BufferedInputStream(s.getInputStream(), 65536))
                val output = BufferedOutputStream(s.getOutputStream(), 65536)

                while (running.get()) {
                    val (op, reqId, payload) = readFrame(input, st) ?: break
                    var switchToSecure: Pair<ByteArray, ByteArray>? = null

                    val (status, resp) = try {
                        if (!st.authenticated) {
                            when (op) {
                                Protocol.OP_PING -> Protocol.STATUS_OK to "PONG".toByteArray(StandardCharsets.UTF_8)
                                Protocol.OP_HS_HELLO -> handleHsHello(st, payload, peerIp)
                                Protocol.OP_HS_REVEAL -> handleHsReveal(st, payload, peerIp)
                                Protocol.OP_HS_CONFIRM -> handleHsConfirm(st, payload, peerIp)
                                Protocol.OP_HS_STATUS -> handleHsStatus(st, peerIp)
                                Protocol.OP_RESUME_INIT -> handleResumeInit(st, payload)
                                Protocol.OP_RESUME_PROOF -> {
                                    val r = handleResumeProof(st, payload)
                                    if (r.first == Protocol.STATUS_OK) {
                                        val sess = st.session!!
                                        switchToSecure = SecureSession.connectionKeys(sess.key, st.resumeCn!!, st.resumeSn!!)
                                    }
                                    r
                                }
                                else -> Protocol.STATUS_EACCES to ByteArray(0)
                            }
                        } else {
                            st.session?.lastUsedMs = System.currentTimeMillis()
                            val sess = st.session!!
                            if (op == Protocol.OP_PING) {
                                Protocol.STATUS_OK to "PONG:$deviceLabel".toByteArray(StandardCharsets.UTF_8)
                            } else if (op == Protocol.OP_EVENT_WAIT) {
                                handleEventWait(sess, payload)
                            } else if (op == Protocol.OP_EVENT_ACK) {
                                handleEventAck(sess, payload)
                            } else if (op == Protocol.OP_INBOX_INFO) {
                                val dir = InboxSettings.dir(context)
                                Protocol.STATUS_OK to JSONObject().put("dir", dir).toString()
                                    .toByteArray(StandardCharsets.UTF_8)
                            } else if (op == Protocol.OP_INBOX_DONE) {
                                handleInboxDone(sess, payload)
                            } else {
                                dispatch(op, payload, { path ->
                                    if (cachedPath == path && cachedRaf != null) {
                                        cachedRaf!!
                                    } else {
                                        closeCachedRaf()
                                        val f = resolveExistingOrPending(path)
                                            ?: throw SecurityException("Invalid path")
                                        val raf = RandomAccessFile(f, "r")
                                        cachedPath = path
                                        cachedRaf = raf
                                        raf
                                    }
                                }, {
                                    closeCachedRaf()
                                })
                            }
                        }
                    } catch (_: SecurityException) {
                        Protocol.STATUS_EACCES to ByteArray(0)
                    } catch (_: IOException) {
                        closeCachedRaf()
                        Protocol.STATUS_EIO to ByteArray(0)
                    } catch (e: RuntimeException) {
                        // Malformed payloads (BufferUnderflowException etc.) must never escape the
                        // thread: an uncaught exception kills the whole app process on Android.
                        Log.w(TAG, "bad request op=$op from $peerIp: ${e.javaClass.simpleName}")
                        Protocol.STATUS_EINVAL to ByteArray(0)
                    }

                    writeFrame(output, st, status, reqId, resp)

                    // While a person types the code on each side, the PC polls HS_STATUS once a
                    // second; allow the whole popup lifetime instead of the short pre-auth limit.
                    if (op == Protocol.OP_HS_REVEAL && status == Protocol.STATUS_OK) {
                        s.soTimeout = (HANDSHAKE_USER_TIMEOUT_S * 1000 + 15_000).toInt()
                    }
                    switchToSecure?.let { (c2s, s2c) ->
                        st.rx = CipherState(c2s)
                        st.tx = CipherState(s2c)
                        sessions.attach(st.session!!, s)
                        s.soTimeout = IDLE_TIMEOUT_MS
                        onActiveConnectionsChanged?.invoke(activeAuthed.incrementAndGet())
                    }
                    if (!st.authenticated && status != Protocol.STATUS_OK &&
                        (op == Protocol.OP_RESUME_PROOF || op == Protocol.OP_HS_CONFIRM ||
                            op == Protocol.OP_HS_STATUS)
                    ) {
                        break
                    }
                }
            }
        } catch (_: IOException) {
        } catch (e: RuntimeException) {
            Log.w(TAG, "connection from $peerIp aborted", e)
        } finally {
            closeCachedRaf()
            st.hs?.pending?.let { HandshakeRegistry.finish(it) }
            st.session?.let { sess ->
                if (sessions.detach(sess, socket)) {
                    onActiveConnectionsChanged?.invoke(activeAuthed.decrementAndGet())
                }
            }
        }
    }

    private fun handleHsHello(st: ConnState, payload: ByteArray, peerIp: String): Pair<Byte, ByteArray> {
        if (!allowHandshake || st.hs != null) return Protocol.STATUS_EACCES to ByteArray(0)
        val until = rejectCooldown[peerIp]
        if (until != null && until > System.currentTimeMillis()) return Protocol.STATUS_EACCES to ByteArray(0)
        val bb = ByteBuffer.wrap(payload).order(ByteOrder.LITTLE_ENDIAN)
        val pcName = sanitizeLabel(readString(bb), 48)
        val pcInfo = sanitizeLabel(readString(bb), 96)
        if (bb.remaining() < 32) return Protocol.STATUS_EINVAL to ByteArray(0)
        val commit = ByteArray(32).also { bb.get(it) }

        val kp = SecureSession.generateKeyPair()
        val nPhone = SecureSession.randomBytes(16)
        val phoneName = sanitizeLabel(deviceLabel, 48)
        val phoneInfo = sanitizeLabel("${Build.MANUFACTURER} · Android ${Build.VERSION.RELEASE}", 96)
        st.hs = HsState(pcName, pcInfo, commit, phoneName, phoneInfo, kp, nPhone)

        val nameB = phoneName.toByteArray(StandardCharsets.UTF_8)
        val infoB = phoneInfo.toByteArray(StandardCharsets.UTF_8)
        val out = ByteBuffer.allocate(2 + nameB.size + 2 + infoB.size + 32 + 16).order(ByteOrder.LITTLE_ENDIAN)
        out.putShort(nameB.size.toShort()).put(nameB)
        out.putShort(infoB.size.toShort()).put(infoB)
        out.put(kp.pub).put(nPhone)
        return Protocol.STATUS_OK to out.array()
    }

    private fun handleHsReveal(st: ConnState, payload: ByteArray, peerIp: String): Pair<Byte, ByteArray> {
        val hs = st.hs ?: return Protocol.STATUS_EACCES to ByteArray(0)
        if (hs.key != null || payload.size != 48) return Protocol.STATUS_EINVAL to ByteArray(0)
        val pkPc = payload.copyOfRange(0, 32)
        val nPc = payload.copyOfRange(32, 48)
        if (!SecureSession.ctEquals(SecureSession.commitment(pkPc, nPc), hs.commit)) {
            return Protocol.STATUS_EACCES to ByteArray(0)
        }
        val shared = SecureSession.x25519(hs.kp, pkPc) ?: return Protocol.STATUS_EACCES to ByteArray(0)
        val th = SecureSession.transcriptHash(
            hs.pcName, hs.pcInfo, hs.commit, hs.phoneName, hs.phoneInfo, hs.kp.pub, hs.nPhone, pkPc, nPc
        )
        val key = SecureSession.sessionKey(shared, th)
        val pending = HandshakeRegistry.tryCreate(
            peerName = hs.pcName,
            peerInfo = hs.pcInfo,
            peerIp = peerIp,
            localCode = SecureSession.oneTimeCode(key, SecureSession.ROLE_PHONE),
            expectedPeerCode = SecureSession.oneTimeCode(key, SecureSession.ROLE_PC)
        ) ?: return Protocol.STATUS_EACCES to ByteArray(0) // another request is already on screen
        hs.key = key
        hs.pending = pending
        HandshakeRegistry.onNewRequest?.invoke(pending)
        return Protocol.STATUS_OK to ByteArray(0)
    }

    /** Lets the PC learn at once that the phone user rejected, gave up or confirmed. */
    private fun handleHsStatus(st: ConnState, peerIp: String): Pair<Byte, ByteArray> {
        val hs = st.hs ?: return Protocol.STATUS_EACCES to ByteArray(0)
        val pending = hs.pending ?: return Protocol.STATUS_EACCES to ByteArray(0)
        if (System.currentTimeMillis() - pending.createdAtMs > HANDSHAKE_USER_TIMEOUT_S * 1000) {
            pending.decide(false) // nobody finished in time: close the popup
        }
        val decided = pending.decision.getNow(null)
        if (decided == false || pending.closed) {
            HandshakeRegistry.finish(pending)
            hs.pending = null
            rejectCooldown[peerIp] = System.currentTimeMillis() + REJECT_COOLDOWN_MS
            return Protocol.STATUS_EACCES to ByteArray(0)
        }
        return Protocol.STATUS_OK to byteArrayOf(if (decided == true) 1 else 0)
    }

    private fun handleHsConfirm(st: ConnState, payload: ByteArray, peerIp: String): Pair<Byte, ByteArray> {
        val hs = st.hs ?: return Protocol.STATUS_EACCES to ByteArray(0)
        val key = hs.key ?: return Protocol.STATUS_EACCES to ByteArray(0)
        val pending = hs.pending ?: return Protocol.STATUS_EACCES to ByteArray(0)
        if (payload.size != 32 ||
            !SecureSession.ctEquals(payload, SecureSession.confirmMac(key, SecureSession.ROLE_PC))
        ) {
            HandshakeRegistry.finish(pending)
            return Protocol.STATUS_EACCES to ByteArray(0)
        }
        pending.markPcConfirmed()
        val accepted = try {
            pending.decision.get(HANDSHAKE_USER_TIMEOUT_S, TimeUnit.SECONDS)
        } catch (_: Exception) {
            false
        }
        HandshakeRegistry.finish(pending)
        hs.pending = null
        if (!accepted) {
            rejectCooldown[peerIp] = System.currentTimeMillis() + REJECT_COOLDOWN_MS
            return Protocol.STATUS_EACCES to ByteArray(0)
        }
        val session = sessions.create(key, hs.pcName, hs.pcInfo, peerIp)
        val sid = session.sessionId.toByteArray(StandardCharsets.UTF_8)
        val out = ByteBuffer.allocate(2 + sid.size + 32).order(ByteOrder.LITTLE_ENDIAN)
        out.putShort(sid.size.toShort()).put(sid)
        out.put(SecureSession.confirmMac(key, SecureSession.ROLE_PHONE))
        return Protocol.STATUS_OK to out.array()
    }

    private fun handleResumeInit(st: ConnState, payload: ByteArray): Pair<Byte, ByteArray> {
        if (st.resumeSn != null) return Protocol.STATUS_EINVAL to ByteArray(0)
        val bb = ByteBuffer.wrap(payload).order(ByteOrder.LITTLE_ENDIAN)
        val sid = readString(bb)
        if (bb.remaining() != 16) return Protocol.STATUS_EINVAL to ByteArray(0)
        val cn = ByteArray(16).also { bb.get(it) }
        if (sessions.get(sid) == null) return Protocol.STATUS_EACCES to ByteArray(0)
        val sn = SecureSession.randomBytes(16)
        st.resumeSid = sid
        st.resumeCn = cn
        st.resumeSn = sn
        return Protocol.STATUS_OK to sn
    }

    private fun handleResumeProof(st: ConnState, payload: ByteArray): Pair<Byte, ByteArray> {
        val sid = st.resumeSid ?: return Protocol.STATUS_EACCES to ByteArray(0)
        val cn = st.resumeCn!!
        val sn = st.resumeSn!!
        val session = sessions.get(sid) ?: return Protocol.STATUS_EACCES to ByteArray(0)
        if (payload.size != 32 ||
            !SecureSession.ctEquals(payload, SecureSession.resumeMac(session.key, "client", sid, cn, sn))
        ) {
            return Protocol.STATUS_EACCES to ByteArray(0)
        }
        st.session = session
        return Protocol.STATUS_OK to SecureSession.resumeMac(session.key, "server", sid, cn, sn)
    }

    private fun handleEventWait(sess: PcSession, payload: ByteArray): Pair<Byte, ByteArray> {
        val waitMs = if (payload.size >= 4) {
            ByteBuffer.wrap(payload).order(ByteOrder.LITTLE_ENDIAN).int.toLong()
        } else {
            0L
        }
        val job = sess.outbox.next(waitMs) ?: return Protocol.STATUS_OK to ByteArray(0)
        return Protocol.STATUS_OK to job.json.toByteArray(StandardCharsets.UTF_8)
    }

    private fun handleEventAck(sess: PcSession, payload: ByteArray): Pair<Byte, ByteArray> {
        val o = JSONObject(String(payload, StandardCharsets.UTF_8))
        sess.outbox.ack(
            o.getString("id"),
            AckResult(o.optBoolean("ok"), o.optString("dir"), o.optString("error"))
        )
        return Protocol.STATUS_OK to ByteArray(0)
    }

    /** The PC wrote files into the inbox: index media and tell the user. */
    private fun handleInboxDone(sess: PcSession, payload: ByteArray): Pair<Byte, ByteArray> {
        val o = JSONObject(String(payload, StandardCharsets.UTF_8))
        val arr = o.optJSONArray("files") ?: return Protocol.STATUS_EINVAL to ByteArray(0)
        val files = ArrayList<File>()
        for (i in 0 until arr.length()) {
            val f = resolvePath(arr.getString(i)) ?: continue
            if (f.isFile) files.add(f)
        }
        val ctx = context
        if (ctx != null && files.isNotEmpty()) {
            MediaScannerConnection.scanFile(ctx, files.map { it.absolutePath }.toTypedArray(), null, null)
            TransferNotify.received(ctx, sanitizeLabel(o.optString("from", sess.peerName), 48), files)
        }
        return Protocol.STATUS_OK to ByteArray(0)
    }

    private fun sanitizeLabel(s: String, max: Int): String =
        s.filter { !it.isISOControl() }.trim().take(max).ifEmpty { "Unknown" }

    private fun dispatch(
        op: Byte,
        payload: ByteArray,
        getReadRaf: (String) -> RandomAccessFile,
        invalidateReadRaf: () -> Unit
    ): Pair<Byte, ByteArray> {
        val bb = ByteBuffer.wrap(payload).order(ByteOrder.LITTLE_ENDIAN)
        return when (op) {
            Protocol.OP_STAT -> {
                val path = readString(bb)
                val f = resolveExistingOrPending(path) ?: return Protocol.STATUS_EACCES to ByteArray(0)
                if (!f.exists()) {
                    return Protocol.STATUS_ENOENT to ByteArray(0)
                }
                Protocol.STATUS_OK to encodeStat(f)
            }

            Protocol.OP_LIST -> {
                val path = readString(bb)
                val f = resolvePath(path) ?: return Protocol.STATUS_EACCES to ByteArray(0)
                if (!f.exists()) return Protocol.STATUS_ENOENT to ByteArray(0)
                if (!f.isDirectory) return Protocol.STATUS_ENOTDIR to ByteArray(0)
                val children = f.listFiles() ?: return Protocol.STATUS_EACCES to ByteArray(0)

                val existingNames = children.map { it.name }.toHashSet()
                val visible = ArrayList<Pair<String, File>>(children.size)
                for (child in children) {
                    val cname = child.name
                    if (cname.startsWith(".pending_") && !child.isDirectory) {
                        val virtualName = cname.removePrefix(".pending_")
                        if (!existingNames.contains(virtualName)) {
                            visible.add(virtualName to child)
                        }
                    } else {
                        visible.add(cname to child)
                    }
                }

                val out = ByteBuffer.allocate(4 + visible.size * 128).order(ByteOrder.LITTLE_ENDIAN)
                var buf = out
                buf.putInt(visible.size)
                for ((vname, child) in visible) {
                    val nameBytes = vname.toByteArray(StandardCharsets.UTF_8)
                    val needed = 2 + nameBytes.size + 1 + 1 + 8 + 8
                    if (buf.remaining() < needed) {
                        val grown = ByteBuffer.allocate(buf.capacity() * 2 + needed).order(ByteOrder.LITTLE_ENDIAN)
                        buf.flip()
                        grown.put(buf)
                        buf = grown
                    }
                    buf.putShort(nameBytes.size.toShort())
                    buf.put(nameBytes)
                    buf.put(if (child.isDirectory) 1.toByte() else 0.toByte())
                    buf.put(if (!child.canWrite()) 1.toByte() else 0.toByte())
                    buf.putLong(if (child.isDirectory) 0L else child.length())
                    buf.putLong(child.lastModified())
                }
                val result = ByteArray(buf.position())
                buf.flip()
                buf.get(result)
                Protocol.STATUS_OK to result
            }

            Protocol.OP_READ -> {
                val path = readString(bb)
                val offset = bb.long
                val len = bb.int.coerceIn(0, 8 * 1024 * 1024)
                val f = resolveExistingOrPending(path) ?: return Protocol.STATUS_EACCES to ByteArray(0)
                if (!f.exists()) return Protocol.STATUS_ENOENT to ByteArray(0)
                if (f.isDirectory) return Protocol.STATUS_EISDIR to ByteArray(0)
                if (offset < 0) return Protocol.STATUS_EINVAL to ByteArray(0)
                val fileLen = f.length()
                if (offset >= fileLen || len == 0) {
                    return Protocol.STATUS_OK to ByteArray(0)
                }
                val toRead = minOf(len.toLong(), fileLen - offset).toInt()
                val data = ByteArray(toRead)
                val raf = getReadRaf(path)
                raf.seek(offset)
                var totalRead = 0
                while (totalRead < toRead) {
                    val n = raf.read(data, totalRead, toRead - totalRead)
                    if (n < 0) break
                    totalRead += n
                }
                val finalData = if (totalRead == toRead) data else data.copyOf(totalRead)
                Protocol.STATUS_OK to finalData
            }

            Protocol.OP_WRITE -> {
                invalidateReadRaf()
                val path = readString(bb)
                val offset = bb.long
                val dataLen = bb.int
                if (offset < 0 || dataLen < 0 || dataLen > bb.remaining()) {
                    return Protocol.STATUS_EINVAL to ByteArray(0)
                }
                val targetFile = resolveForWrite(path) ?: return Protocol.STATUS_EACCES to ByteArray(0)
                if (targetFile.isDirectory) return Protocol.STATUS_EISDIR to ByteArray(0)
                if (!targetFile.exists()) {
                    targetFile.parentFile?.mkdirs()
                    if (!targetFile.createNewFile()) return Protocol.STATUS_EACCES to ByteArray(0)
                }
                val data = ByteArray(dataLen)
                bb.get(data)

                val key = normalizeKey(path)
                val entry = getOrOpenWriteHandle(key, targetFile)
                synchronized(entry) {
                    entry.raf.seek(offset)
                    entry.raf.write(data)
                    entry.dirty = true
                    entry.lastAccessMs = System.currentTimeMillis()
                }
                val resp = ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(dataLen).array()
                Protocol.STATUS_OK to resp
            }

            Protocol.OP_CREATE -> {
                invalidateReadRaf()
                val path = readString(bb)
                val isDir = bb.get().toInt() != 0
                val truncate = bb.get().toInt() != 0
                if (isDir) {
                    val f = resolvePath(path) ?: return Protocol.STATUS_EACCES to ByteArray(0)
                    if (f.exists()) return Protocol.STATUS_EEXIST to ByteArray(0)
                    if (!f.mkdirs() && !f.isDirectory) {
                        return Protocol.STATUS_EACCES to ByteArray(0)
                    }
                    Protocol.STATUS_OK to encodeStat(f)
                } else {
                    closeWriteHandle(normalizeKey(path))
                    val target = resolveForWrite(path) ?: return Protocol.STATUS_EACCES to ByteArray(0)
                    if (target.exists()) {
                        if (target.isDirectory) return Protocol.STATUS_EISDIR to ByteArray(0)
                        if (truncate) {
                            RandomAccessFile(target, "rw").use { it.setLength(0) }
                        }
                    } else {
                        target.parentFile?.mkdirs()
                        if (!target.createNewFile()) return Protocol.STATUS_EACCES to ByteArray(0)
                    }
                    Protocol.STATUS_OK to encodeStat(target)
                }
            }

            Protocol.OP_TRUNCATE -> {
                invalidateReadRaf()
                val path = readString(bb)
                val size = bb.long
                if (size < 0) return Protocol.STATUS_EINVAL to ByteArray(0)
                val f = resolveExistingOrPending(path) ?: return Protocol.STATUS_EACCES to ByteArray(0)
                if (!f.exists()) return Protocol.STATUS_ENOENT to ByteArray(0)
                if (f.isDirectory) return Protocol.STATUS_EISDIR to ByteArray(0)
                val key = normalizeKey(path)
                val entry = writeHandles[key]
                if (entry != null) {
                    synchronized(entry) {
                        entry.raf.setLength(size)
                        entry.dirty = true
                        entry.lastAccessMs = System.currentTimeMillis()
                    }
                } else {
                    RandomAccessFile(f, "rw").use { it.setLength(size) }
                }
                Protocol.STATUS_OK to encodeStat(f)
            }

            Protocol.OP_SET_MTIME -> {
                val path = readString(bb)
                val mtime = bb.long
                if (mtime <= 0) return Protocol.STATUS_EINVAL to ByteArray(0)
                val f = resolveExistingOrPending(path) ?: return Protocol.STATUS_EACCES to ByteArray(0)
                if (!f.exists()) return Protocol.STATUS_ENOENT to ByteArray(0)
                writeHandles[normalizeKey(path)]?.let { entry ->
                    synchronized(entry) { entry.lastAccessMs = System.currentTimeMillis() }
                }
                f.setLastModified(mtime)
                Protocol.STATUS_OK to encodeStat(f)
            }

            Protocol.OP_FLUSH -> {
                val path = readString(bb)
                val key = normalizeKey(path)
                writeHandles[key]?.let { entry ->
                    synchronized(entry) {
                        if (entry.dirty) {
                            entry.raf.fd.sync()
                            entry.dirty = false
                        }
                        entry.lastAccessMs = System.currentTimeMillis()
                    }
                }
                Protocol.STATUS_OK to ByteArray(0)
            }

            Protocol.OP_COMMIT_CLOSE -> {
                invalidateReadRaf()
                val path = readString(bb)
                val key = normalizeKey(path)
                closeWriteHandle(key)

                val realFile = resolvePath(path) ?: return Protocol.STATUS_EACCES to ByteArray(0)
                val pendingFile = pendingSibling(realFile)
                // rename(2) atomically replaces an existing target, so the old file is never
                // deleted before the new one is in place.
                val finalFile = if (pendingFile.exists() && !pendingFile.isDirectory) {
                    if (realFile.isDirectory) return Protocol.STATUS_EISDIR to ByteArray(0)
                    if (pendingFile.renameTo(realFile)) realFile else pendingFile
                } else {
                    realFile
                }

                if (!finalFile.exists()) {
                    return Protocol.STATUS_ENOENT to ByteArray(0)
                }

                // The file keeps its own mtime (Windows sets the original time via SET_MTIME);
                // only the gallery index entry is bumped so new media shows up on top.
                val nowMs = System.currentTimeMillis()
                if (isMediaGalleryPath(key)) {
                    scanAndPinMediaStore(finalFile, nowMs)
                    onMediaCommittedListener?.invoke(finalFile.name)
                }
                Protocol.STATUS_OK to encodeStat(finalFile)
            }

            Protocol.OP_DELETE -> {
                invalidateReadRaf()
                val path = readString(bb)
                closeWriteHandle(normalizeKey(path), sync = false)
                val f = resolveExistingOrPending(path) ?: return Protocol.STATUS_EACCES to ByteArray(0)
                if (!f.exists()) return Protocol.STATUS_ENOENT to ByteArray(0)
                if (f.isDirectory) {
                    val entries = f.list()
                    if (entries != null && entries.isNotEmpty()) {
                        return Protocol.STATUS_ENOTEMPTY to ByteArray(0)
                    }
                }
                if (!f.delete()) return Protocol.STATUS_EACCES to ByteArray(0)
                Protocol.STATUS_OK to ByteArray(0)
            }

            Protocol.OP_RENAME -> {
                invalidateReadRaf()
                val oldPath = readString(bb)
                val newPath = readString(bb)
                val replaceIfExists = bb.get().toInt() != 0
                closeWriteHandle(normalizeKey(oldPath))
                closeWriteHandle(normalizeKey(newPath))
                val src = resolveExistingOrPending(oldPath) ?: return Protocol.STATUS_EACCES to ByteArray(0)
                val dst = resolvePath(newPath) ?: return Protocol.STATUS_EACCES to ByteArray(0)
                if (!src.exists()) return Protocol.STATUS_ENOENT to ByteArray(0)
                if (dst.exists()) {
                    if (!replaceIfExists) return Protocol.STATUS_EEXIST to ByteArray(0)
                    if (dst.isDirectory) return Protocol.STATUS_EISDIR to ByteArray(0)
                    if (!dst.delete()) return Protocol.STATUS_EACCES to ByteArray(0)
                }
                dst.parentFile?.mkdirs()
                if (!src.renameTo(dst)) {
                    // Android's FUSE layer refuses to rename a directory as a whole when the
                    // MediaStore has no rows for some of its files (e.g. ones we committed via
                    // a hidden .pending_ name). Moving the entries one by one is allowed.
                    if (!src.isDirectory || !moveDirectoryByEntries(src, dst)) {
                        return Protocol.STATUS_EIO to ByteArray(0)
                    }
                }
                Protocol.STATUS_OK to ByteArray(0)
            }

            Protocol.OP_STATFS -> {
                val total = rootDir.totalSpace
                val free = rootDir.freeSpace
                val avail = rootDir.usableSpace
                val resp = ByteBuffer.allocate(24).order(ByteOrder.LITTLE_ENDIAN)
                    .putLong(total)
                    .putLong(free)
                    .putLong(avail)
                    .array()
                Protocol.STATUS_OK to resp
            }

            Protocol.OP_QUERY -> {
                val kind = bb.get().toInt() and 0xFF
                val arg = readString(bb)
                val items = indexer.query(kind, arg)
                var buf = ByteBuffer.allocate(4 + items.size * 160).order(ByteOrder.LITTLE_ENDIAN)
                buf.putInt(items.size)
                for (item in items) {
                    val relBytes = item.relPath.toByteArray(StandardCharsets.UTF_8)
                    val nameBytes = item.name.toByteArray(StandardCharsets.UTF_8)
                    val needed = 2 + relBytes.size + 2 + nameBytes.size + 1 + 1 + 8 + 8
                    if (buf.remaining() < needed) {
                        val grown = ByteBuffer.allocate(buf.capacity() * 2 + needed).order(ByteOrder.LITTLE_ENDIAN)
                        buf.flip()
                        grown.put(buf)
                        buf = grown
                    }
                    buf.putShort(relBytes.size.toShort())
                    buf.put(relBytes)
                    buf.putShort(nameBytes.size.toShort())
                    buf.put(nameBytes)
                    buf.put(if (item.isDir) 1.toByte() else 0.toByte())
                    buf.put(if (item.readonly) 1.toByte() else 0.toByte())
                    buf.putLong(item.size)
                    buf.putLong(item.mtimeMs)
                }
                val result = ByteArray(buf.position())
                buf.flip()
                buf.get(result)
                Protocol.STATUS_OK to result
            }

            Protocol.OP_THUMB -> {
                val path = readString(bb)
                val maxDim = bb.int.coerceIn(64, 512)
                val f = resolveExistingOrPending(path) ?: return Protocol.STATUS_EACCES to ByteArray(0)
                if (!f.exists() || f.isDirectory) return Protocol.STATUS_ENOENT to ByteArray(0)
                val opts = android.graphics.BitmapFactory.Options().apply { inJustDecodeBounds = true }
                android.graphics.BitmapFactory.decodeFile(f.absolutePath, opts)
                if (opts.outWidth <= 0 || opts.outHeight <= 0) {
                    return Protocol.STATUS_EINVAL to ByteArray(0)
                }
                var sample = 1
                while (opts.outWidth / sample > maxDim * 2 || opts.outHeight / sample > maxDim * 2) {
                    sample *= 2
                }
                val bmp = android.graphics.BitmapFactory.decodeFile(
                    f.absolutePath,
                    android.graphics.BitmapFactory.Options().apply { inSampleSize = sample }
                ) ?: return Protocol.STATUS_EIO to ByteArray(0)
                val baos = java.io.ByteArrayOutputStream()
                bmp.compress(android.graphics.Bitmap.CompressFormat.JPEG, 72, baos)
                bmp.recycle()
                Protocol.STATUS_OK to baos.toByteArray()
            }

            else -> Protocol.STATUS_EINVAL to ByteArray(0)
        }
    }

    private fun getOrOpenWriteHandle(key: String, file: File): WriteHandleEntry {
        writeHandles[key]?.let { existing ->
            if (existing.file.absolutePath == file.absolutePath) {
                return existing
            }
            closeWriteHandle(key)
        }
        val created = WriteHandleEntry(file, RandomAccessFile(file, "rw"))
        val prev = writeHandles.putIfAbsent(key, created)
        return if (prev != null) {
            try {
                created.raf.close()
            } catch (_: IOException) {
            }
            prev
        } else {
            created
        }
    }

    private fun closeWriteHandle(key: String, sync: Boolean = true) {
        val entry = writeHandles.remove(key) ?: return
        synchronized(entry) {
            try {
                if (sync && entry.dirty) {
                    entry.raf.fd.sync()
                    entry.dirty = false
                }
                entry.raf.close()
            } catch (_: IOException) {
            }
        }
    }

    private fun normalizeKey(relPath: String): String =
        relPath.replace('\\', '/').trim('/')

    private fun isMediaGalleryPath(normPath: String): Boolean {
        val lower = normPath.lowercase()
        val inGallery = lower.startsWith("dcim/") || lower.startsWith("pictures/") || lower.startsWith("movies/")
        if (!inGallery) return false
        val name = lower.substringAfterLast('/')
        if (name.startsWith(".pending_")) return false
        return name.endsWith(".mp4") || name.endsWith(".mov") || name.endsWith(".mkv") ||
            name.endsWith(".jpg") || name.endsWith(".jpeg") || name.endsWith(".png") ||
            name.endsWith(".webp") || name.endsWith(".heic")
    }

    private fun pendingSibling(f: File): File =
        File(f.parentFile, ".pending_${f.name}")

    private fun resolveExistingOrPending(relPath: String): File? {
        val normal = resolvePath(relPath) ?: return null
        if (normal.exists()) return normal
        val pending = pendingSibling(normal)
        return if (pending.exists()) pending else normal
    }

    private fun resolveForWrite(relPath: String): File? {
        val normal = resolvePath(relPath) ?: return null
        if (normal.exists()) return normal
        val norm = normalizeKey(relPath)
        return if (isMediaGalleryPath(norm)) {
            pendingSibling(normal)
        } else {
            normal
        }
    }

    /**
     * Moves [src] to [dst] entry by entry. On failure every entry already moved is moved
     * back, so the caller sees either the whole directory moved or nothing changed.
     */
    private fun moveDirectoryByEntries(src: File, dst: File): Boolean {
        val moved = ArrayList<Pair<File, File>>()
        val createdDirs = ArrayList<File>()
        val removedDirs = ArrayList<File>()

        fun moveTree(from: File, to: File): Boolean {
            if (!to.isDirectory) {
                if (!to.mkdir()) return false
                createdDirs.add(to)
            }
            for (child in from.listFiles() ?: return false) {
                val target = File(to, child.name)
                if (target.exists()) return false
                if (child.renameTo(target)) {
                    moved.add(child to target)
                } else if (child.isDirectory) {
                    if (!moveTree(child, target)) return false
                } else {
                    return false
                }
            }
            if (!from.delete()) return false
            removedDirs.add(from)
            return true
        }

        if (moveTree(src, dst)) return true
        Log.w(TAG, "directory move ${src.path} -> ${dst.path} failed, rolling back")
        for (d in removedDirs.asReversed()) d.mkdirs()
        for ((from, to) in moved.asReversed()) {
            from.parentFile?.mkdirs()
            if (!to.renameTo(from)) Log.e(TAG, "rollback failed for ${to.path}")
        }
        for (d in createdDirs.asReversed()) d.delete()
        return false
    }

    private fun scanAndPinMediaStore(file: File, nowMs: Long) {
        val ctx = context ?: return
        try {
            MediaScannerConnection.scanFile(
                ctx,
                arrayOf(file.absolutePath),
                null
            ) { _, uri ->
                if (uri != null) {
                    try {
                        val nowSec = nowMs / 1000L
                        val values = ContentValues().apply {
                            put(MediaStore.MediaColumns.DATE_ADDED, nowSec)
                            put(MediaStore.MediaColumns.DATE_MODIFIED, nowSec)
                            put("datetaken", nowMs)
                        }
                        ctx.contentResolver.update(uri, values, null, null)
                    } catch (_: Exception) {
                    }
                }
            }
        } catch (_: Exception) {
        }
    }

    private fun readString(bb: ByteBuffer): String {
        val len = bb.short.toInt() and 0xFFFF
        val bytes = ByteArray(len)
        bb.get(bytes)
        return String(bytes, StandardCharsets.UTF_8)
    }

    private fun encodeStat(f: File): ByteArray {
        val bb = ByteBuffer.allocate(28).order(ByteOrder.LITTLE_ENDIAN)
        bb.put(1.toByte()) // exists
        bb.put(if (f.isDirectory) 1.toByte() else 0.toByte())
        bb.put(if (!f.canWrite()) 1.toByte() else 0.toByte())
        bb.put(0.toByte()) // reserved
        bb.putLong(if (f.isDirectory) 0L else f.length())
        val mtime = f.lastModified()
        bb.putLong(mtime)
        bb.putLong(mtime)
        return bb.array()
    }

    private fun resolvePath(relPath: String): File? {
        val normalized = relPath.replace('\\', '/').trim('/')
        if (normalized.isEmpty()) return rootDir
        val parts = normalized.split('/')
        for (p in parts) {
            if (p == ".." || p == ".") return null
        }
        val target = File(rootDir, normalized)
        val rootCanonical = rootDir.canonicalPath
        val targetCanonical = target.canonicalPath
        if (targetCanonical != rootCanonical && !targetCanonical.startsWith(rootCanonical + File.separator)) {
            return null
        }
        return target
    }
}
