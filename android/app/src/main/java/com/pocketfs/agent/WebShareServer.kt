package com.pocketfs.agent

import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.os.Build
import android.util.Log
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
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/**
 * Browser-based file share. Security model:
 *  - 6-digit PIN shown only on the sender's screen; 5 wrong tries lock that IP out and
 *    20 wrong tries in total end the share, so brute force is not possible.
 *  - Nothing about the files (not even previews) is served before the PIN is verified.
 *  - Reject/Block need POST plus a per-session page nonce (no drive-by GET/CSRF kills).
 *  - The share ends automatically after 30 minutes, or when rejected/blocked.
 */
object WebShareServer {
    const val DEFAULT_PORT = 19680
    private const val TAG = "PocketFS"
    private const val MAX_FAILS_PER_IP = 5
    private const val MAX_FAILS_TOTAL = 20
    private const val SESSION_TTL_MIN = 30L

    private val running = AtomicBoolean(false)
    private var serverSocket: ServerSocket? = null
    private val pool = Executors.newCachedThreadPool()
    private val timer = Executors.newSingleThreadScheduledExecutor()
    private val sharedFiles = CopyOnWriteArrayList<File>()
    private val blockedIps = ConcurrentHashMap.newKeySet<String>()
    private val authorizedTokens = ConcurrentHashMap.newKeySet<String>()
    private val failsPerIp = ConcurrentHashMap<String, AtomicInteger>()
    private val failsTotal = AtomicInteger(0)
    private val rng = SecureRandom()
    @Volatile
    private var expiryTask: java.util.concurrent.ScheduledFuture<*>? = null

    @Volatile
    var sessionPin: String = "000000"
        private set

    @Volatile
    private var pageNonce: String = ""

    @Volatile
    var sessionActive: Boolean = false
        private set

    @Volatile
    var onStatusCallback: ((String) -> Unit)? = null

    private fun randomHex(n: Int): String {
        val b = ByteArray(n)
        rng.nextBytes(b)
        return b.joinToString("") { "%02x".format(it) }
    }

    fun setSharedFiles(files: List<File>) {
        sharedFiles.clear()
        sharedFiles.addAll(files.filter { it.exists() && it.isFile })
        authorizedTokens.clear()
        failsPerIp.clear()
        failsTotal.set(0)
        sessionPin = "%06d".format(rng.nextInt(1_000_000))
        pageNonce = randomHex(16)
        sessionActive = sharedFiles.isNotEmpty()
    }

    fun getSharedFiles(): List<File> = sharedFiles.toList()

    fun isRunning(): Boolean = running.get()

    fun start(port: Int = DEFAULT_PORT) {
        if (!running.compareAndSet(false, true)) return
        val ss = ServerSocket(port, 32)
        serverSocket = ss
        expiryTask?.cancel(false)
        expiryTask = timer.schedule({ endSession("分享已超过 $SESSION_TTL_MIN 分钟，已自动关闭") }, SESSION_TTL_MIN, TimeUnit.MINUTES)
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
        expiryTask?.cancel(false)
        expiryTask = null
        sessionActive = false
        sharedFiles.clear()
        authorizedTokens.clear()
        NfcNdefHceService.currentShareUrl = null
        try {
            serverSocket?.close()
        } catch (_: Exception) {
        }
        serverSocket = null
    }

    private fun endSession(msg: String) {
        if (!running.get()) return
        stop()
        onStatusCallback?.invoke(msg)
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

    private fun queryParam(query: String, name: String): String =
        query.split('&').firstOrNull { it.startsWith("$name=") }?.removePrefix("$name=")?.trim() ?: ""

    private fun handleHttp(socket: Socket) {
        try {
            socket.use { s ->
                s.soTimeout = 15_000
                val remoteIp = s.inetAddress.hostAddress ?: "unknown"
                val reader = BufferedReader(InputStreamReader(BufferedInputStream(s.getInputStream()), StandardCharsets.UTF_8))
                val out = BufferedOutputStream(s.getOutputStream(), 65536)

                val requestLine = reader.readLine() ?: return
                if (requestLine.length > 4096) return
                val parts = requestLine.split(' ')
                if (parts.size < 2) return
                val method = parts[0]
                val rawTarget = parts[1]
                val rawPath = rawTarget.substringBefore('?')
                val query = rawTarget.substringAfter('?', "")

                var rangeHeader: String? = null
                var headerCount = 0
                while (true) {
                    val line = reader.readLine() ?: break
                    if (line.isEmpty()) break
                    if (++headerCount > 100) return
                    if (line.startsWith("Range:", ignoreCase = true)) {
                        rangeHeader = line.substringAfter(':').trim()
                    }
                }

                if (blockedIps.contains(remoteIp)) {
                    writeText(out, 403, "Forbidden", "text/html; charset=utf-8", "<h3>访问已被拒绝。</h3>")
                    return
                }

                if (!sessionActive) {
                    writeText(out, 410, "Gone", "text/html; charset=utf-8", "<h3>分享已结束，未传输任何文件。</h3>")
                    return
                }

                if (rawPath == "/" || rawPath == "/index.html") {
                    writeText(out, 200, "OK", "text/html; charset=utf-8", buildIndexHtml())
                    return
                }

                if (rawPath == "/reject" || rawPath == "/block") {
                    if (method != "POST" || !SecureSession.ctEquals(
                            queryParam(query, "n").toByteArray(), pageNonce.toByteArray()
                        )
                    ) {
                        writeText(out, 403, "Forbidden", "text/plain", "Forbidden")
                        return
                    }
                    val isBlock = rawPath == "/block"
                    if (isBlock) blockedIps.add(remoteIp)
                    writeText(
                        out, 200, "OK", "text/html; charset=utf-8",
                        if (isBlock) "<h3>已拉黑并结束本次分享。</h3>" else "<h3>已拒绝接收。发送通道已关闭，未下载任何文件。</h3>"
                    )
                    endSession(
                        if (isBlock) "接收方 ($remoteIp) 已拉黑并中断分享" else "接收方 ($remoteIp) 已拒绝接收，未发送任何文件"
                    )
                    return
                }

                if (rawPath == "/verify") {
                    if (method != "POST") {
                        writeText(out, 405, "Method Not Allowed", "text/plain", "POST only")
                        return
                    }
                    val pin = queryParam(query, "pin")
                    if (SecureSession.ctEquals(pin.toByteArray(), sessionPin.toByteArray())) {
                        val token = randomHex(16)
                        authorizedTokens.add(token)
                        onStatusCallback?.invoke("接收方 ($remoteIp) 通过安全码校验，开始下载")
                        writeText(out, 200, "OK", "application/json", "{\"ok\":true,\"token\":\"$token\"}")
                    } else {
                        val ipFails = failsPerIp.computeIfAbsent(remoteIp) { AtomicInteger(0) }.incrementAndGet()
                        val total = failsTotal.incrementAndGet()
                        if (ipFails >= MAX_FAILS_PER_IP) blockedIps.add(remoteIp)
                        writeText(out, 403, "Forbidden", "application/json", "{\"ok\":false,\"error\":\"安全码错误\"}")
                        if (total >= MAX_FAILS_TOTAL) endSession("安全码错误次数过多，分享已自动关闭")
                    }
                    return
                }

                // Everything below reveals file content: PIN token required.
                val token = queryParam(query, "token")
                if (token.isEmpty() || !authorizedTokens.contains(token)) {
                    writeText(out, 403, "Forbidden", "text/html; charset=utf-8", "<h3>请先输入发送方屏幕上的安全码。</h3>")
                    return
                }

                val files = sharedFiles.toList()
                fun fileIdx(prefix: String): Int? = rawPath.removePrefix(prefix).substringBefore('/').toIntOrNull()
                    ?.takeIf { it >= 0 && it < files.size }

                if (rawPath.startsWith("/preview/")) {
                    val idx = fileIdx("/preview/")
                    if (idx == null) writeText(out, 404, "Not Found", "text/plain", "Not found")
                    else servePreview(out, files[idx])
                    return
                }

                if (rawPath.startsWith("/download/")) {
                    val idx = fileIdx("/download/")
                    if (idx == null) writeText(out, 404, "Not Found", "text/plain", "File not found")
                    else serveFile(out, files[idx], method == "HEAD", rangeHeader)
                    return
                }

                writeText(out, 404, "Not Found", "text/plain", "Not Found")
            }
        } catch (e: Exception) {
            Log.d(TAG, "web share request failed: ${e.javaClass.simpleName}")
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
            val n = FileInputStream(file).use { it.read(buf) }.coerceAtLeast(0)
            // Decode leniently: a 4 KiB cut may split a multi-byte character.
            val text = StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(java.nio.charset.CodingErrorAction.REPLACE)
                .onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPLACE)
                .decode(java.nio.ByteBuffer.wrap(buf, 0, n)).toString()
            writeText(out, 200, "OK", "text/plain; charset=utf-8", text)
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
        // Header-safe ASCII fallback name: no quotes, backslashes or control chars.
        val asciiName = file.name.map { c -> if (c.code in 0x20..0x7E && c != '"' && c != '\\') c else '_' }.joinToString("")

        var start = 0L
        var end = total - 1
        var isPartial = false

        if (rangeHeader != null && rangeHeader.startsWith("bytes=")) {
            val spec = rangeHeader.removePrefix("bytes=").substringBefore(',').trim()
            val dash = spec.indexOf('-')
            val sPart = if (dash >= 0) spec.substring(0, dash).trim() else ""
            val ePart = if (dash >= 0) spec.substring(dash + 1).trim() else ""
            var rs: Long? = null
            var re: Long? = null
            if (dash >= 0 && sPart.isNotEmpty()) {
                rs = sPart.toLongOrNull()
                re = if (ePart.isNotEmpty()) ePart.toLongOrNull() else total - 1
            } else if (dash >= 0 && ePart.isNotEmpty()) {
                val suffix = ePart.toLongOrNull()
                if (suffix != null && suffix > 0) {
                    rs = (total - suffix).coerceAtLeast(0L)
                    re = total - 1
                }
            }
            if (rs == null || re == null || rs < 0 || rs > re || rs >= total) {
                val hdr = "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Range: bytes */$total\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                out.write(hdr.toByteArray(StandardCharsets.UTF_8))
                out.flush()
                return
            }
            start = rs
            end = re.coerceAtMost(total - 1)
            isPartial = true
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
            append("Content-Disposition: attachment; filename=\"$asciiName\"; filename*=UTF-8''$encodedName\r\n")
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
        val hdr = "HTTP/1.1 $code $reason\r\nContent-Type: $contentType\r\nContent-Length: ${bytes.size}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n"
        out.write(hdr.toByteArray(StandardCharsets.UTF_8))
        out.write(bytes)
        out.flush()
    }

    private fun esc(s: String) = s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        .replace("\"", "&quot;").replace("'", "&#39;")

    private fun buildIndexHtml(): String {
        val files = sharedFiles.toList()
        val sender = esc("${Build.MANUFACTURER} ${Build.MODEL}")
        val items = files.mapIndexed { idx, f ->
            val sizeKb = String.format("%.1f KB", f.length() / 1024.0)
            val mime = BluetoothShareHelper.mimeTypeFor(f)
            val ext = f.extension.lowercase()
            val warn = if (ext == "apk") "<div class='warn'>⚠️ 安装包 (.apk) 存在安全风险，请确认发送方可信！</div>" else ""
            val kind = when {
                mime.startsWith("image/") || ext in setOf("jpg", "jpeg", "png", "webp") -> "img"
                mime.startsWith("text/") || ext in setOf("txt", "md", "log", "json", "xml", "csv") -> "txt"
                else -> "none"
            }
            "<div class='card'><div class='name'>${esc(f.name)}</div><div class='meta'>$sizeKb · ${esc(mime)}</div>$warn" +
                "<div class='prev' data-idx='$idx' data-kind='$kind'></div>" +
                "<a class='btn dl-link' style='display:none' data-idx='$idx' href='#'>下载</a></div>"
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
              .prev img{max-width:100%;max-height:240px;object-fit:contain;border-radius:8px;background:#020617}
              .prev iframe{width:100%;height:120px;border:none;border-radius:8px;background:#f8fafc}
              .gate{background:#1e293b;border-radius:12px;padding:14px;margin-bottom:12px}
              input{width:160px;padding:10px;border-radius:8px;border:1px solid #475569;background:#0f172a;color:#fff;font-size:16px;text-align:center}
              .row{display:flex;gap:8px;flex-wrap:wrap;margin-top:10px}
              .btn{border:none;background:#0284c7;color:#fff;text-decoration:none;padding:10px 14px;border-radius:8px;font-weight:600;font-size:14px;cursor:pointer}
              .btn-rej{background:#dc2626}
              .btn-blk{background:#475569}
            </style></head>
            <body>
              <h2>是否接收来自 $sender 的文件？</h2>
              <div class='sub'>当前未下载任何文件。输入安全码后可预览和下载；拒绝则不会接收任何数据。</div>
              <div class='gate'>
                <div>请输入发送方屏幕上的 <b>6 位安全码</b></div>
                <div class='row'>
                  <input id='pin' maxlength='6' placeholder='6 位安全码' inputmode='numeric'>
                  <button class='btn' onclick='verifyPin()'>验证</button>
                </div>
                <div id='msg' class='meta' style='margin-top:8px'></div>
                <div class='row'>
                  <button class='btn btn-rej' onclick='doAction("/reject")'>拒绝接收</button>
                  <button class='btn btn-blk' onclick='doAction("/block")'>拉黑并屏蔽</button>
                </div>
              </div>
              $items
              <script>
                const NONCE='$pageNonce';
                async function verifyPin(){
                  const p=document.getElementById('pin').value.trim();
                  const r=await fetch('/verify?pin='+encodeURIComponent(p),{method:'POST'});
                  const j=await r.json().catch(()=>({ok:false}));
                  if(j.ok){
                    const t=encodeURIComponent(j.token);
                    document.getElementById('msg').innerText='验证成功，可预览并下载';
                    document.querySelectorAll('.dl-link').forEach(a=>{
                      a.href='/download/'+a.dataset.idx+'?token='+t;
                      a.style.display='inline-block';
                    });
                    document.querySelectorAll('.prev').forEach(d=>{
                      const src='/preview/'+d.dataset.idx+'?token='+t;
                      if(d.dataset.kind==='img'){const i=document.createElement('img');i.src=src;d.appendChild(i);}
                      else if(d.dataset.kind==='txt'){const f=document.createElement('iframe');f.src=src;f.sandbox='';d.appendChild(f);}
                    });
                  }else{
                    document.getElementById('msg').innerText='安全码错误（多次错误将被拒绝访问）';
                  }
                }
                async function doAction(path){
                  const r=await fetch(path+'?n='+NONCE,{method:'POST'});
                  document.body.innerHTML='<div style="padding:24px;font-family:sans-serif">'+await r.text()+'</div>';
                }
              </script>
            </body></html>
        """.trimIndent()
    }
}
