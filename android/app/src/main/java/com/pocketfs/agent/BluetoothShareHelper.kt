package com.pocketfs.agent

import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothManager
import android.content.ClipData
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.webkit.MimeTypeMap
import androidx.core.content.FileProvider
import java.io.File

object BluetoothShareHelper {
    private const val AUTHORITY = "com.pocketfs.agent.fileprovider"

    fun isBluetoothEnabled(context: Context): Boolean {
        val bm = context.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager
        return bm?.adapter?.isEnabled == true
    }

    fun mimeTypeFor(file: File): String {
        val ext = file.extension.lowercase()
        return when (ext) {
            "apk" -> "application/vnd.android.package-archive"
            "docx" -> "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
            "doc" -> "application/msword"
            "xlsx" -> "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
            "pptx" -> "application/vnd.openxmlformats-officedocument.presentationml.presentation"
            "pdf" -> "application/pdf"
            "jpg", "jpeg" -> "image/jpeg"
            "png" -> "image/png"
            "webp" -> "image/webp"
            "gif" -> "image/gif"
            "mp4" -> "video/mp4"
            "mp3" -> "audio/mpeg"
            "txt", "log", "md" -> "text/plain"
            "zip" -> "application/zip"
            else -> MimeTypeMap.getSingleton().getMimeTypeFromExtension(ext) ?: "*/*"
        }
    }

    fun toContentUri(context: Context, file: File): Uri {
        return FileProvider.getUriForFile(context, AUTHORITY, file)
    }

    /**
     * Send one or more files via Bluetooth OPP (supports Android 13+ Google Bluetooth module
     * and OEM Bluetooth OPP with proper ClipData URI grants, falling back to system chooser).
     */
    fun sendViaBluetooth(context: Context, files: List<File>): Boolean {
        if (files.isEmpty()) return false
        val uris = ArrayList<Uri>(files.size)
        for (f in files) {
            uris.add(toContentUri(context, f))
        }

        val commonMime = if (uris.size == 1) {
            mimeTypeFor(files[0])
        } else if (files.all { mimeTypeFor(it).startsWith("image/") }) {
            "image/*"
        } else {
            "*/*"
        }

        val intent = if (uris.size == 1) {
            Intent(Intent.ACTION_SEND).apply {
                type = commonMime
                putExtra(Intent.EXTRA_STREAM, uris[0])
            }
        } else {
            Intent(Intent.ACTION_SEND_MULTIPLE).apply {
                type = commonMime
                putParcelableArrayListExtra(Intent.EXTRA_STREAM, uris)
            }
        }

        // Attach ClipData so Android 11-15 grants FileProvider read permissions reliably
        val clip = ClipData.newRawUri("PocketFS", uris[0])
        for (i in 1 until uris.size) {
            clip.addItem(ClipData.Item(uris[i]))
        }
        intent.clipData = clip
        intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)

        val pm = context.packageManager
        for (pkg in listOf("com.google.android.bluetooth", "com.android.bluetooth")) {
            val btIntent = Intent(intent).apply {
                setPackage(pkg)
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            if (btIntent.resolveActivity(pm) != null) {
                try {
                    context.startActivity(btIntent)
                    return true
                } catch (_: Exception) {
                }
            }
        }

        // Fallback: system share chooser (includes Bluetooth, Quick Share / Nearby Share, etc.)
        val chooser = Intent.createChooser(intent, "选择蓝牙或附近分享发送").apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        context.startActivity(chooser)
        return true
    }

    fun sendViaSystemChooser(context: Context, files: List<File>) {
        if (files.isEmpty()) return
        val uris = ArrayList<Uri>(files.map { toContentUri(context, it) })
        val intent = if (uris.size == 1) {
            Intent(Intent.ACTION_SEND).apply {
                type = mimeTypeFor(files[0])
                putExtra(Intent.EXTRA_STREAM, uris[0])
            }
        } else {
            Intent(Intent.ACTION_SEND_MULTIPLE).apply {
                type = "*/*"
                putParcelableArrayListExtra(Intent.EXTRA_STREAM, uris)
            }
        }
        val clip = ClipData.newRawUri("PocketFS", uris[0])
        for (i in 1 until uris.size) {
            clip.addItem(ClipData.Item(uris[i]))
        }
        intent.clipData = clip
        intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        val chooser = Intent.createChooser(intent, "分享文件").apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        context.startActivity(chooser)
    }

    fun requestEnableBluetoothIntent(): Intent {
        return Intent(BluetoothAdapter.ACTION_REQUEST_ENABLE)
    }
}
