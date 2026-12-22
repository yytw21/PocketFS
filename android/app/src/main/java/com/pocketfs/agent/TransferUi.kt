package com.pocketfs.agent

import android.app.DownloadManager
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.provider.DocumentsContract
import android.provider.MediaStore
import android.provider.OpenableColumns
import android.util.Log
import android.webkit.MimeTypeMap
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.FileProvider
import androidx.core.content.pm.ShortcutInfoCompat
import androidx.core.content.pm.ShortcutManagerCompat
import androidx.core.graphics.drawable.IconCompat
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.atomic.AtomicInteger

private const val TAG = "PocketFS"

/** Notifications for files received from a PC. */
object TransferNotify {
    private const val CHANNEL = "pocketfs_transfer"
    private val nextId = AtomicInteger(500)

    private fun ensureChannel(ctx: Context) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            ctx.getSystemService(NotificationManager::class.java).createNotificationChannel(
                NotificationChannel(CHANNEL, "电脑传来的文件", NotificationManager.IMPORTANCE_DEFAULT)
            )
        }
    }

    fun received(ctx: Context, from: String, files: List<File>) {
        ensureChannel(ctx)
        val id = nextId.incrementAndGet()
        val first = files.first()
        val folder = first.parentFile?.let { relativeToStorage(it) } ?: ""
        val title = "收到来自「$from」的 ${files.size} 个文件"
        val text = if (files.size == 1) "${first.name} · 已保存到 $folder" else "已保存到 $folder"
        // Open the phone's brand File Manager (Browse/Home tab) directly.
        val intent = openSystemFolderIntent(ctx, folder)
        val pi = PendingIntent.getActivity(
            ctx, id, intent, PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val n = NotificationCompat.Builder(ctx, CHANNEL)
            .setSmallIcon(android.R.drawable.stat_sys_download_done)
            .setContentTitle(title)
            .setContentText(text)
            .setStyle(NotificationCompat.BigTextStyle().bigText(files.joinToString("\n") { it.name } + "\n" + "保存位置：$folder"))
            .setAutoCancel(true)
            .setContentIntent(pi)
            .build()
        try {
            NotificationManagerCompat.from(ctx).notify(id, n)
        } catch (e: SecurityException) {
            Log.w(TAG, "notification permission missing", e)
        }
        Popups.notifyReceivedFolder(folder)
    }

    fun openSystemFolderIntent(ctx: Context, relDir: String): Intent {
        val pm = ctx.packageManager
        // 1. Xiaomi / HyperOS: open File Manager directly on the "浏览" (Browse) tab.
        val miBrowse = Intent("com.android.fileexplorer.export.VIEW_HOME").apply {
            setPackage("com.android.fileexplorer")
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
        }
        if (miBrowse.resolveActivity(pm) != null) return miBrowse

        // 2. Other brand File Managers (OPPO/ColorOS, vivo, Honor, Huawei, etc.).
        val oemPkgs = listOf(
            "com.coloros.filemanager",
            "com.oplus.filemanager",
            "com.vivo.filemanager",
            "com.hihonor.filemanager",
            "com.huawei.hidisk",
            "com.android.fileexplorer"
        )
        for (pkg in oemPkgs) {
            pm.getLaunchIntentForPackage(pkg)?.let { launch ->
                launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
                return launch
            }
        }

        val cleanRel = relDir.trim('/').replace('\\', '/')
        val docId = if (cleanRel.isEmpty()) "primary:" else "primary:$cleanRel"
        val docUri = DocumentsContract.buildDocumentUri("com.android.externalstorage.documents", docId)
        val viewIntent = Intent(Intent.ACTION_VIEW).apply {
            setDataAndType(docUri, DocumentsContract.Document.MIME_TYPE_DIR)
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        val matches = pm.queryIntentActivities(viewIntent, 0)
        val preferredPkgs = listOf(
            "com.google.android.documentsui",
            "com.android.documentsui"
        )
        val chosen = preferredPkgs.firstOrNull { pkg ->
            matches.any { it.activityInfo?.packageName == pkg }
        }
        if (chosen != null) {
            viewIntent.setPackage(chosen)
            return viewIntent
        }
        if (cleanRel.equals("Download", ignoreCase = true) || cleanRel.startsWith("Download/", ignoreCase = true)) {
            val dlIntent = Intent(DownloadManager.ACTION_VIEW_DOWNLOADS).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            if (dlIntent.resolveActivity(pm) != null) return dlIntent
        }
        return viewIntent
    }

    fun openSystemFolder(ctx: Context, relDir: String): Boolean {
        return try {
            ctx.startActivity(openSystemFolderIntent(ctx, relDir))
            true
        } catch (e: Exception) {
            Log.w(TAG, "openSystemFolder failed for $relDir", e)
            false
        }
    }

    private fun viewIntent(ctx: Context, f: File): Intent? = try {
        val uri = FileProvider.getUriForFile(ctx, "${ctx.packageName}.fileprovider", f)
        val ext = f.extension.lowercase()
        val mime = MimeTypeMap.getSingleton().getMimeTypeFromExtension(ext) ?: "*/*"
        Intent(Intent.ACTION_VIEW).setDataAndType(uri, mime).addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
    } catch (_: Exception) {
        null
    }
}

fun relativeToStorage(f: File): String {
    val root = Environment.getExternalStorageDirectory().absolutePath.trimEnd('/')
    val p = f.absolutePath
    return if (p == root) "" else if (p.startsWith("$root/")) p.substring(root.length + 1) else p
}

/**
 * Shows each connected PC as a direct-share target ("Sharing Shortcuts") in the system
 * share sheet, so a photo can be sent from the gallery with one tap.
 */
object ShareTargets {
    const val CATEGORY = "com.pocketfs.agent.category.SEND_TO_PC"
    const val ID_PREFIX = "pc:"

    @Volatile
    private var published: Set<Pair<String, String>> = emptySet()

    @Synchronized
    fun update(ctx: Context, sessions: SessionRegistry) {
        val online = sessions.list().filter { it.online }
        val key = online.map { it.sessionId to it.peerName }.toSet()
        if (key == published) return
        published = key
        try {
            val max = ShortcutManagerCompat.getMaxShortcutCountPerActivity(ctx).coerceAtLeast(1)
            val shortcuts = online.take(max).map { pc ->
                ShortcutInfoCompat.Builder(ctx, ID_PREFIX + pc.sessionId)
                    .setShortLabel(pc.peerName)
                    .setLongLabel("发送到 ${pc.peerName}")
                    .setIcon(IconCompat.createWithResource(ctx, R.drawable.ic_share_pc))
                    .setIntent(
                        Intent(ctx, ShareReceiverActivity::class.java).setAction(Intent.ACTION_DEFAULT)
                    )
                    .setCategories(setOf(CATEGORY))
                    .setLongLived(true)
                    .build()
            }
            ShortcutManagerCompat.removeAllDynamicShortcuts(ctx)
            if (shortcuts.isNotEmpty()) ShortcutManagerCompat.addDynamicShortcuts(ctx, shortcuts)
        } catch (e: Exception) {
            Log.w(TAG, "share shortcuts update failed", e)
        }
    }
}

/** Turns shared content into an outbox job the PC can fetch with ordinary reads. */
object PhoneToPc {
    data class Prepared(val job: OutboxJob, val count: Int, val totalBytes: Long)

    private class Item(val path: String, val name: String, val size: Long, val mtime: Long)

    fun prepare(ctx: Context, uris: List<Uri>, paths: List<String>, text: String?): Prepared {
        val id = SecureSession.toHex(SecureSession.randomBytes(16))
        val storage = Environment.getExternalStorageDirectory().canonicalFile
        var tempDir: File? = null
        val usedNames = HashSet<String>()

        fun temp(): File {
            val base = ctx.getExternalFilesDir("outbox") ?: throw IllegalStateException("外部存储不可用")
            return tempDir ?: File(base, id).also { it.mkdirs(); tempDir = it }
        }

        fun uniqueName(name: String): String {
            var n = name
            var i = 1
            while (!usedNames.add(n.lowercase())) {
                val dot = name.lastIndexOf('.')
                n = if (dot > 0) "${name.substring(0, dot)} ($i)${name.substring(dot)}" else "$name ($i)"
                i++
            }
            return n
        }

        /** A plain readable file on shared storage is offered as is: no copy. */
        fun direct(f: File, name: String = f.name): Item? {
            val c = try { f.canonicalFile } catch (_: Exception) { return null }
            if (!c.isFile || !c.canRead() || !c.path.startsWith(storage.path + File.separator)) return null
            return Item(relativeToStorage(c), uniqueName(name), c.length(), c.lastModified())
        }

        val items = ArrayList<Item>()
        for (p in paths) direct(File(p))?.let { items.add(it) }
        for (uri in uris) {
            var name: String? = null
            var dataPath: String? = null
            try {
                ctx.contentResolver.query(uri, null, null, null, null)?.use { c ->
                    if (c.moveToFirst()) {
                        val ni = c.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                        if (ni >= 0) name = c.getString(ni)
                        val di = c.getColumnIndex(MediaStore.MediaColumns.DATA)
                        if (di >= 0) dataPath = c.getString(di)
                    }
                }
            } catch (_: Exception) {
            }
            if (uri.scheme == "file") dataPath = uri.path
            val displayName = sanitizeName(name ?: dataPath?.substringAfterLast('/') ?: "file")
            val d = dataPath?.let { direct(File(it), displayName) }
            if (d != null) {
                items.add(d)
                continue
            }
            // Not a plain file (another app's private data, cloud item...): copy it.
            val out = File(temp(), uniqueName(displayName))
            ctx.contentResolver.openInputStream(uri)?.use { input ->
                out.outputStream().use { input.copyTo(it, 1 shl 20) }
            } ?: throw IllegalStateException("无法读取 $displayName")
            items.add(Item(relativeToStorage(out), out.name, out.length(), System.currentTimeMillis()))
        }
        if (!text.isNullOrBlank() && items.isEmpty()) {
            val stamp = SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(Date())
            val out = File(temp(), uniqueName("分享的文本_$stamp.txt"))
            out.writeText(text)
            items.add(Item(relativeToStorage(out), out.name, out.length(), System.currentTimeMillis()))
        }
        if (items.isEmpty()) throw IllegalStateException("没有可发送的文件")

        val arr = JSONArray()
        for (it in items) {
            arr.put(
                JSONObject().put("path", it.path).put("name", it.name)
                    .put("size", it.size).put("mtime", it.mtime)
            )
        }
        val json = JSONObject().put("type", "send").put("id", id)
            .put("from", Build.MODEL).put("files", arr).toString()
        return Prepared(OutboxJob(id, json, tempDir), items.size, items.sumOf { it.size })
    }

    private fun sanitizeName(n: String): String =
        n.replace(Regex("[\\\\/:*?\"<>|\\p{Cntrl}]"), "_").trim().trimStart('.').ifEmpty { "file" }.take(150)
}
