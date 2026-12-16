package com.pocketfs.agent

import android.content.ContentValues
import android.content.Context
import android.media.MediaScannerConnection
import android.provider.MediaStore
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
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

class PocketFsServer(
    private val bindHost: String,
    private val port: Int,
    private val rootDir: File,
    private val deviceLabel: String = "Android",
    private val context: Context? = null,
    private val edgeLink: EdgeLinkManager? = null
) {
    private val running = AtomicBoolean(false)
    private var serverSocket: ServerSocket? = null
    private val pool = Executors.newCachedThreadPool()
    private val reaper: ScheduledExecutorService = Executors.newSingleThreadScheduledExecutor()
    private val indexer = StorageIndexer(rootDir)

    private data class WriteHandleEntry(
        val file: File,
        val raf: RandomAccessFile,
        @Volatile var dirty: Boolean = false,
        @Volatile var lastAccessMs: Long = System.currentTimeMillis()
    )

    private val writeHandles = ConcurrentHashMap<String, WriteHandleEntry>()

    @Volatile
    var onMediaCommittedListener: ((String) -> Unit)? = null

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
                                if (entry.dirty) {
                                    entry.raf.fd.sync()
                                    entry.dirty = false
                                }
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
                    client.tcpNoDelay = true
                    client.receiveBufferSize = 512 * 1024
                    client.sendBufferSize = 512 * 1024
                    pool.execute { handleClient(client) }
                } catch (_: IOException) {
                    if (!running.get()) break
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

    private fun handleClient(socket: Socket) {
        var cachedPath: String? = null
        var cachedRaf: RandomAccessFile? = null
        // Loopback (127.0.0.1) ADB tunnel is trusted; LAN/Hotspot requires OP_AUTH when edgeLink != null
        var authenticated = socket.inetAddress.isLoopbackAddress || edgeLink == null

        fun closeCachedRaf() {
            try {
                cachedRaf?.close()
            } catch (_: IOException) {
            }
            cachedRaf = null
            cachedPath = null
        }

        try {
            socket.use { s ->
                val input = DataInputStream(BufferedInputStream(s.getInputStream(), 65536))
                val output = BufferedOutputStream(s.getOutputStream(), 65536)
                val headerBuf = ByteArray(13)

                while (running.get()) {
                    try {
                        input.readFully(headerBuf)
                    } catch (_: EOFException) {
                        break
                    }

                    if (headerBuf[0] != Protocol.MAGIC[0] ||
                        headerBuf[1] != Protocol.MAGIC[1] ||
                        headerBuf[2] != Protocol.MAGIC[2] ||
                        headerBuf[3] != Protocol.MAGIC[3]
                    ) {
                        break
                    }

                    val bb = ByteBuffer.wrap(headerBuf).order(ByteOrder.LITTLE_ENDIAN)
                    bb.position(4)
                    val op = bb.get()
                    val reqId = bb.int
                    val payloadLen = bb.int
                    if (payloadLen < 0 || payloadLen > Protocol.MAX_PAYLOAD_LEN) {
                        break
                    }

                    val payload = ByteArray(payloadLen)
                    if (payloadLen > 0) {
                        input.readFully(payload)
                    }

                    val (status, resp) = try {
                        if (op == Protocol.OP_AUTH) {
                            val ok = handleAuth(payload)
                            if (ok) {
                                authenticated = true
                                Protocol.STATUS_OK to "AUTH_OK".toByteArray(StandardCharsets.UTF_8)
                            } else {
                                Protocol.STATUS_EACCES to ByteArray(0)
                            }
                        } else if (!authenticated &&
                            op != Protocol.OP_PING &&
                            op != Protocol.OP_PAIR_INIT &&
                            op != Protocol.OP_PAIR_STATUS
                        ) {
                            Protocol.STATUS_EACCES to ByteArray(0)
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
                    } catch (_: SecurityException) {
                        Protocol.STATUS_EACCES to ByteArray(0)
                    } catch (_: IllegalArgumentException) {
                        Protocol.STATUS_EINVAL to ByteArray(0)
                    } catch (_: IOException) {
                        closeCachedRaf()
                        Protocol.STATUS_EIO to ByteArray(0)
                    }

                    val respHeader = ByteBuffer.allocate(13).order(ByteOrder.LITTLE_ENDIAN)
                    respHeader.put(Protocol.MAGIC)
                    respHeader.put(status)
                    respHeader.putInt(reqId)
                    respHeader.putInt(resp.size)
                    output.write(respHeader.array())
                    if (resp.isNotEmpty()) {
                        output.write(resp)
                    }
                    output.flush()
                }
            }
        } catch (_: IOException) {
        } finally {
            closeCachedRaf()
        }
    }

    private fun handleAuth(payload: ByteArray): Boolean {
        val el = edgeLink ?: return true
        val bb = ByteBuffer.wrap(payload).order(ByteOrder.LITTLE_ENDIAN)
        val pcId = readString(bb)
        if (bb.remaining() < 12 + 32) return false
        val nonce = ByteArray(12)
        bb.get(nonce)
        val tag = ByteArray(32)
        bb.get(tag)
        return el.verifyAuth(pcId, nonce, tag)
    }

    private fun dispatch(
        op: Byte,
        payload: ByteArray,
        getReadRaf: (String) -> RandomAccessFile,
        invalidateReadRaf: () -> Unit
    ): Pair<Byte, ByteArray> {
        val bb = ByteBuffer.wrap(payload).order(ByteOrder.LITTLE_ENDIAN)
        return when (op) {
            Protocol.OP_PING -> {
                val info = "PONG:$deviceLabel:${rootDir.absolutePath}".toByteArray(StandardCharsets.UTF_8)
                Protocol.STATUS_OK to info
            }

            Protocol.OP_PAIR_INIT -> {
                val el = edgeLink ?: return Protocol.STATUS_EINVAL to ByteArray(0)
                val pcId = readString(bb)
                val pcName = readString(bb)
                if (bb.remaining() < 32) return Protocol.STATUS_EINVAL to ByteArray(0)
                val pcPub = ByteArray(32)
                bb.get(pcPub)
                val pairStatus = el.handlePairInit(pcId, pcName, pcPub)

                val idBytes = el.deviceId.toByteArray(StandardCharsets.UTF_8)
                val nameBytes = el.deviceName.toByteArray(StandardCharsets.UTF_8)
                val out = ByteBuffer.allocate(2 + idBytes.size + 2 + nameBytes.size + 32 + 1)
                    .order(ByteOrder.LITTLE_ENDIAN)
                out.putShort(idBytes.size.toShort())
                out.put(idBytes)
                out.putShort(nameBytes.size.toShort())
                out.put(nameBytes)
                out.put(el.pubKey)
                out.put(pairStatus.toByte())
                Protocol.STATUS_OK to out.array()
            }

            Protocol.OP_PAIR_STATUS -> {
                val el = edgeLink ?: return Protocol.STATUS_EINVAL to ByteArray(0)
                val pcId = readString(bb)
                val st = el.getPairStatus(pcId)
                Protocol.STATUS_OK to byteArrayOf(st.toByte())
            }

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
                val finalFile = if (pendingFile.exists() && !pendingFile.isDirectory) {
                    if (realFile.exists() && !realFile.isDirectory) {
                        realFile.delete()
                    }
                    if (pendingFile.renameTo(realFile)) realFile else pendingFile
                } else {
                    realFile
                }

                if (!finalFile.exists()) {
                    return Protocol.STATUS_ENOENT to ByteArray(0)
                }

                val nowMs = System.currentTimeMillis()
                finalFile.setLastModified(nowMs)
                if (isMediaGalleryPath(key)) {
                    scanAndPinMediaStore(finalFile, nowMs)
                    onMediaCommittedListener?.invoke(finalFile.name)
                }
                Protocol.STATUS_OK to encodeStat(finalFile)
            }

            Protocol.OP_DELETE -> {
                invalidateReadRaf()
                val path = readString(bb)
                closeWriteHandle(normalizeKey(path))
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
                if (!src.renameTo(dst)) return Protocol.STATUS_EIO to ByteArray(0)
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

    private fun closeWriteHandle(key: String) {
        val entry = writeHandles.remove(key) ?: return
        synchronized(entry) {
            try {
                if (entry.dirty) {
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
