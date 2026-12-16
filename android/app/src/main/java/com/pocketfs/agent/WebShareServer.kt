package com.pocketfs.agent

import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.os.Build
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.BufferedReader
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.InputStreamReader
import java.io.RandomAccessFile
import java.net.Inet4Address
import java.net.NetworkInterface
import java.net.ServerSocket
import java.net.Socket
import java.net.URLEncoder
import java.nio.charset.StandardCharsets
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

object WebShareServer {
    const val DEFAULT_PORT = 19680

    private val running = AtomicBoolean(false)
    private var serverSocket: ServerSocket? = null
    private val pool = Executors.newCachedThreadPool()
    private val sharedFiles = CopyOnWriteArrayList<File>()
    private val blockedIps = ConcurrentHashMap.newKeySet<String>()
    private val authorizedTokens = ConcurrentHashMap.newKeySet<String>()

    @Volatile
    var sessionPin: String = "0000"
        private set

    @Volatile
    var sessionActive: Boolean = false
        private set

    @Volatile
    var onStatusCallback: ((String) -> Unit)? = null

    fun setSharedFiles(files: List<File>) {
        sharedFiles.clear()
        sharedFiles.addAll(files.filter { it.exists() && it.isFile })
        authorizedTokens.clear()
        sessionPin = "%04d".format(SecureRandom().nextInt(10000))
        sessionActive = sharedFiles.isNotEmpty()
    }

    fun getSharedFiles(): List<File> = sharedFiles.toList()

    fun isRunning(): Boolean = running.get()

    fun start(port: Int = DEFAULT_PORT) {
        if (!running.compareAndSet(false, true)) return
        val ss = ServerSocket(port, 32)
        serverSocket = ss
        pool.execute {
            while (running.get()) {
                try {
                    val client = ss.accept()
                    pool.execute { handleHttp(client) }
                } catch (_: Exception) {
                    if (!running.get()) break
                }
            }
        }
    }

    fun stop() {
        running.set(false)
        sessionActive = false
        try {
            serverSocket?.close()
        } catch (_: Exception) {
        }
        serverSocket = null
    }

    fun getLocalShareUrl(port: Int = DEFAULT_PORT): String {
        val ips = mutableListOf<String>()
        try {
            val ifaces = NetworkInterface.getNetworkInterfaces()
            while (ifaces.hasMoreElements()) {
                val nif = ifaces.nextElement()
                if (!nif.isUp || nif.isLoopback) continue
                val addrs = nif.inetAddresses
                while (addrs.hasMoreElements()) {
                    val addr = addrs.nextElement()
                    if (addr is Inet4Address && !addr.isLoopbackAddress) {
                        val ip = addr.hostAddress ?: continue
                        if (nif.name.startsWith("wlan") || nif.name.startsWith("ap")) {
                            ips.add(0, ip)
                        } else {
                            ips.add(ip)
                        }
                    }
                }
            }
        } catch (_: Exception) {
        }
        val bestIp = ips.firstOrNull() ?: "127.0.0.1"
        return "http://$bestIp:$port/"
    }

    private fun handleHttp(socket: Socket) {
        try {
            socket.use { s ->
                s.soTimeout = 15_000
                val remoteIp = s.inetAddress.hostAddress ?: "unknown"
                val reader = BufferedReader(InputStreamReader(BufferedInputStream(s.getInputStream()), StandardCharsets.UTF_8))
                val out = BufferedOutputStream(s.getOutputStream(), 65536)

                val requestLine = reader.readLine() ?: return
                val parts = requestLine.split(' ')
                if (parts.size < 2) return
                val method = parts[0]
                val rawTarget = parts[1]
                val rawPath = rawTarget.substringBefore('?')
                val query = rawTarget.substringAfter('?', "")

                var rangeHeader: String? = null
                var contentLength = 0
                while (true) {
                    val line = reader.readLine() ?: break
                    if (line.isEmpty()) break
                    if (line.startsWith("Range:", ignoreCase = true)) {
                        rangeHeader = line.substringAfter(':').trim()
                    } else if (line.startsWith("Content-Length:", ignoreCase = true)) {
                        contentLength = line.substringAfter(':').trim().toIntOrNull() ?: 0
                    }
                }

                if (contentLength > 0 && contentLength < 8192) {
                    val bodyChars = CharArray(contentLength)
                    var read = 0
                    while (read < contentLength) {
                        val n = reader.read(bodyChars, read, contentLength - read)
                        if (n <= 0) break
                        read += n
                    }
                }

                if (blockedIps.contains(remoteIp)) {
                    writeText(out, 403, "Forbidden", "text/html; charset=utf-8", "<h3>已被屏蔽：此会话已拉黑</h3>")
                    return
                }

                if (!sessionActive) {
                    writeText(out, 410, "Gone", "text/html; charset=utf-8", "<h3>分享已结束或已被接收方拒绝，未传输任何文件。</h3>")
                    return
                }

                if (rawPath == "/" || rawPath == "/index.html") {
                    writeText(out, 200, "OK", "text/html; charset=utf-8", buildIndexHtml())
                    return
                }

                if (rawPath == "/reject" && (method == "POST" || method == "GET")) {
                    sessionActive = false
                    sharedFiles.clear()
                    authorizedTokens.clear()
                    onStatusCallback?.invoke("接收方 ($remoteIp) 已拒绝接收，未发送任何文件")
                    writeText(out, 200, "OK", "text/html; charset=utf-8", "<h3>已拒绝接收。发送通道已关闭，您的设备未下载任何文件。</h3>")
                    return
                }

                if (rawPath == "/block" && (method == "POST" || method == "GET")) {
                    blockedIps.add(remoteIp)
                    sessionActive = false
                    sharedFiles.clear()
                    authorizedTokens.clear()
                    onStatusCallback?.invoke("接收方 ($remoteIp) 已选择拉黑并中断分享")
                    writeText(out, 200, "OK", "text/html; charset=utf-8", "<h3>已拉黑并屏蔽本次分享，后续请求将被拦截。</h3>")
                    return
                }

                if (rawPath == "/verify") {
                    val pin = query.split('&')
                        .firstOrNull { it.startsWith("pin=") }
                        ?.removePrefix("pin=")
                        ?.trim()
                        ?: ""
                    if (pin == sessionPin) {
                        val token = java.util.UUID.randomUUID().toString()
                        authorizedTokens.add(token)
                        onStatusCallback?.invoke("接收方 ($remoteIp) 通过安全码校验，开始下载")
                        writeText(out, 200, "OK", "application/json", "{\"ok\":true,\"token\":\"$token\"}")
                    } else {
                        writeText(out, 403, "Forbidden", "application/json", "{\"ok\":false,\"error\":\"安全码错误\"}")
                    }
                    return
                }

                if (rawPath.startsWith("/preview/")) {
                    val idx = rawPath.removePrefix("/preview/").substringBefore('/').toIntOrNull()
                    val files = sharedFiles.toList()
                    if (idx == null || idx < 0 || idx >= files.size) {
                        writeText(out, 404, "Not Found", "text/plain", "Not found")
                        return
                    }
                    servePreview(out, files[idx])
                    return
                }

                if (rawPath.startsWith("/download/")) {
                    val token = query.split('&')
                        .firstOrNull { it.startsWith("token=") }
                        ?.removePrefix("token=")
                        ?.trim()
                        ?: ""
                    if (!authorizedTokens.contains(token)) {
                        writeText(out, 403, "Forbidden", "text/html; charset=utf-8", "<h3>未通过防误触安全码校验，禁止下载。</h3>")
                        return
                    }
                    val idxStr = rawPath.removePrefix("/download/").substringBefore('/')
                    val idx = idxStr.toIntOrNull()
                    val files = sharedFiles.toList()
                    if (idx == null || idx < 0 || idx >= files.size) {
                        writeText(out, 404, "Not Found", "text/plain", "File not found")
                        return
                    }
                    serveFile(out, files[idx], method == "HEAD", rangeHeader)
                    return
                }

                writeText(out, 404, "Not Found", "text/plain", "Not Found")
            }
        } catch (_: Exception) {
        }
    }

    private fun servePreview(out: BufferedOutputStream, file: File) {
        val mime = BluetoothShareHelper.mimeTypeFor(file)
        val ext = file.extension.lowercase()
        if (mime.startsWith("image/") || ext in setOf("jpg", "jpeg", "png", "webp")) {
            val opts = BitmapFactory.Options().apply { inJustDecodeBounds = true }
            BitmapFactory.decodeFile(file.absolutePath, opts)
            var sample = 1
            while (opts.outWidth / sample > 480 || opts.outHeight / sample > 480) {
                sample *= 2
            }
            val bmp = BitmapFactory.decodeFile(
                file.absolutePath,
                BitmapFactory.Options().apply { inSampleSize = sample }
            )
            if (bmp != null) {
                val baos = ByteArrayOutputStream()
                bmp.compress(Bitmap.CompressFormat.JPEG, 70, baos)
                bmp.recycle()
                val bytes = baos.toByteArray()
                val hdr = "HTTP/1.1 200 OK\r\nContent-Type: image/jpeg\r\nContent-Length: ${bytes.size}\r\nConnection: close\r\n\r\n"
                out.write(hdr.toByteArray(StandardCharsets.UTF_8))
                out.write(bytes)
                out.flush()
                return
            }
        }
        if (mime.startsWith("text/") || ext in setOf("txt", "md", "log", "json", "xml", "csv")) {
            val maxRead = minOf(file.length(), 4096L).toInt()
            val buf = ByteArray(maxRead)
            FileInputStream(file).use { it.read(buf) }
            writeText(out, 200, "OK", "text/plain; charset=utf-8", String(buf, StandardCharsets.UTF_8))
            return
        }
        writeText(out, 200, "OK", "text/plain; charset=utf-8", "(该文件类型不支持内容预览)")
    }

    private fun serveFile(
        out: BufferedOutputStream,
        file: File,
        headOnly: Boolean,
        rangeHeader: String?
    ) {
        if (!file.exists() || !file.isFile) {
            writeText(out, 404, "Not Found", "text/plain", "File missing")
            return
        }
        val total = file.length()
        val mime = BluetoothShareHelper.mimeTypeFor(file)
        val encodedName = URLEncoder.encode(file.name, "UTF-8").replace("+", "%20")

        var start = 0L
        var end = (total - 1).coerceAtLeast(0L)
        var isPartial = false

        if (rangeHeader != null && rangeHeader.startsWith("bytes=")) {
            val spec = rangeHeader.removePrefix("bytes=").substringBefore(',').trim()
            val dash = spec.indexOf('-')
            if (dash >= 0) {
                val sPart = spec.substring(0, dash).trim()
                val ePart = spec.substring(dash + 1).trim()
                if (sPart.isNotEmpty()) {
                    start = sPart.toLongOrNull() ?: 0L
                    end = if (ePart.isNotEmpty()) (ePart.toLongOrNull() ?: end) else end
                } else if (ePart.isNotEmpty()) {
                    val suffix = ePart.toLongOrNull() ?: 0L
                    start = (total - suffix).coerceAtLeast(0L)
                }
                if (start <= end && start < total) {
                    end = end.coerceAtMost(total - 1)
                    isPartial = true
                }
            }
        }

        val contentLen = if (total == 0L) 0L else (end - start + 1)
        val statusLine = if (isPartial) "HTTP/1.1 206 Partial Content" else "HTTP/1.1 200 OK"
        val headers = buildString {
            append("$statusLine\r\n")
            append("Content-Type: $mime\r\n")
            append("Content-Length: $contentLen\r\n")
            append("Accept-Ranges: bytes\r\n")
            if (isPartial) {
                append("Content-Range: bytes $start-$end/$total\r\n")
            }
            append("Content-Disposition: attachment; filename=\"${file.name}\"; filename*=UTF-8''$encodedName\r\n")
            append("Connection: close\r\n\r\n")
        }
        out.write(headers.toByteArray(StandardCharsets.UTF_8))

        if (!headOnly && contentLen > 0) {
            RandomAccessFile(file, "r").use { raf ->
                raf.seek(start)
                val buf = ByteArray(65536)
                var remaining = contentLen
                while (remaining > 0) {
                    val toRead = minOf(buf.size.toLong(), remaining).toInt()
                    val n = raf.read(buf, 0, toRead)
                    if (n <= 0) break
                    out.write(buf, 0, n)
                    remaining -= n
                }
            }
        }
        out.flush()
    }

    private fun writeText(
        out: BufferedOutputStream,
        code: Int,
        reason: String,
        contentType: String,
        body: String
    ) {
        val bytes = body.toByteArray(StandardCharsets.UTF_8)
        val hdr = "HTTP/1.1 $code $reason\r\nContent-Type: $contentType\r\nContent-Length: ${bytes.size}\r\nConnection: close\r\n\r\n"
        out.write(hdr.toByteArray(StandardCharsets.UTF_8))
        out.write(bytes)
        out.flush()
    }

    private fun buildIndexHtml(): String {
        val files = sharedFiles.toList()
        val sender = "${Build.MANUFACTURER} ${Build.MODEL}"
        val items = files.mapIndexed { idx, f ->
            val sizeKb = String.format("%.1f KB", f.length() / 1024.0)
            val escName = f.name.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            val mime = BluetoothShareHelper.mimeTypeFor(f)
            val ext = f.extension.lowercase()
            val warn = if (ext == "apk") "<div class='warn'>⚠️ 安装包 (.apk) 存在安全风险，请确认发送方可信！</div>" else ""
            val previewHtml = when {
                mime.startsWith("image/") || ext in setOf("jpg", "jpeg", "png", "webp") ->
                    "<img class='prev-img' src='/preview/$idx' alt='preview'>"
                mime.startsWith("text/") || ext in setOf("txt", "md", "log", "json", "xml", "csv") ->
                    "<iframe class='prev-txt' src='/preview/$idx'></iframe>"
                else -> "<div class='meta'>(此类型不支持内容预览，请核对文件名)</div>"
            }
            "<div class='card'><div class='name'>$escName</div><div class='meta'>$sizeKb · $mime</div>$warn$previewHtml<a class='btn dl-link' style='display:none' data-idx='$idx' href='#'>确认下载</a></div>"
        }.joinToString("\n")

        return """
            <!doctype html>
            <html><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>
            <title>PocketFS 安全接收确认</title>
            <style>
              body{font-family:sans-serif;background:#0f172a;color:#e2e8f0;margin:0;padding:18px}
              h2{margin:0 0 8px;font-size:20px;color:#38bdf8}
              .sub{font-size:13px;color:#94a3b8;margin-bottom:14px}
              .card{background:#1e293b;border-radius:12px;padding:14px;margin-bottom:12px;display:flex;flex-direction:column;gap:8px}
              .name{font-weight:600;word-break:break-all}
              .meta{font-size:12px;color:#94a3b8}
              .warn{background:#7f1d1d;color:#fecaca;padding:8px;border-radius:8px;font-size:12px}
              .prev-img{max-width:100%;max-height:240px;object-fit:contain;border-radius:8px;background:#020617}
              .prev-txt{width:100%;height:120px;border:none;border-radius:8px;background:#f8fafc}
              .gate{background:#1e293b;border-radius:12px;padding:14px;margin-bottom:12px}
              input{width:140px;padding:10px;border-radius:8px;border:1px solid #475569;background:#0f172a;color:#fff;font-size:16px;text-align:center}
              .row{display:flex;gap:8px;flex-wrap:wrap;margin-top:10px}
              .btn{border:none;background:#0284c7;color:#fff;text-decoration:none;padding:10px 14px;border-radius:8px;font-weight:600;font-size:14px;cursor:pointer}
              .btn-rej{background:#dc2626}
              .btn-blk{background:#475569}
            </style></head>
            <body>
              <h2>是否接收来自 $sender 的文件？</h2>
              <div class='sub'>当前未下载任何文件。您可先预览，拒绝则不会接收任何数据。</div>
              $items
              <div class='gate'>
                <div>防误触验证：请输入发送方屏幕上的 <b>4位安全码</b></div>
                <div class='row'>
                  <input id='pin' maxlength='4' placeholder='4位安全码' inputmode='numeric'>
                  <button class='btn' onclick='verifyPin()'>验证并解锁下载</button>
                </div>
                <div id='msg' class='meta' style='margin-top:8px'></div>
                <div class='row'>
                  <button class='btn btn-rej' onclick='doAction("/reject")'>否 · 拒绝接收</button>
                  <button class='btn btn-blk' onclick='doAction("/block")'>拉黑并屏蔽</button>
                </div>
              </div>
              <script>
                async function verifyPin(){
                  const p=document.getElementById('pin').value.trim();
                  const r=await fetch('/verify?pin='+encodeURIComponent(p));
                  const j=await r.json();
                  if(j.ok){
                    document.getElementById('msg').innerText='验证成功，请点击上方按钮下载';
                    document.querySelectorAll('.dl-link').forEach(a=>{
                      a.href='/download/'+a.dataset.idx+'?token='+encodeURIComponent(j.token);
                      a.style.display='inline-block';
                    });
                  }else{
                    document.getElementById('msg').innerText='安全码错误，请核对发送方屏幕';
                  }
                }
                async function doAction(path){
                  const r=await fetch(path,{method:'POST'});
                  document.body.innerHTML='<div style="padding:24px;font-family:sans-serif">'+await r.text()+'</div>';
                }
              </script>
            </body></html>
        """.trimIndent()
    }
}
