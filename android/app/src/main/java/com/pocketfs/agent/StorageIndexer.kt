package com.pocketfs.agent

import java.io.File

data class IndexedFile(
    val relPath: String,
    val name: String,
    val isDir: Boolean,
    val readonly: Boolean,
    val size: Long,
    val mtimeMs: Long,
    val ext: String
)

class StorageIndexer(private val rootDir: File) {
    @Volatile
    private var cachedFiles: List<IndexedFile> = emptyList()

    @Volatile
    private var lastScanMs: Long = 0L

    private val scanLock = Any()

    fun getIndex(forceRefresh: Boolean = false): List<IndexedFile> {
        val now = System.currentTimeMillis()
        if (!forceRefresh && cachedFiles.isNotEmpty() && now - lastScanMs < 30_000L) {
            return cachedFiles
        }
        synchronized(scanLock) {
            val now2 = System.currentTimeMillis()
            if (!forceRefresh && cachedFiles.isNotEmpty() && now2 - lastScanMs < 30_000L) {
                return cachedFiles
            }
            val list = ArrayList<IndexedFile>(2048)
            val rootPath = rootDir.absolutePath.trimEnd('/')
            scanDir(rootDir, rootPath, list, 0)
            cachedFiles = list
            lastScanMs = System.currentTimeMillis()
            return list
        }
    }

    private fun scanDir(dir: File, rootPath: String, out: MutableList<IndexedFile>, depth: Int) {
        if (depth > 8 || out.size > 30_000) return
        val children = dir.listFiles() ?: return
        for (f in children) {
            val name = f.name
            if (name.startsWith(".")) continue
            val full = f.absolutePath
            val rel = if (full.length > rootPath.length + 1) {
                full.substring(rootPath.length + 1).replace('\\', '/')
            } else {
                name
            }
            if (f.isDirectory) {
                // Skip heavy/irrelevant Android cache dirs, but keep QQfile_recv
                if (rel == "Android/obb" || rel == "Android/media" || rel == "oua_classifier") continue
                if (rel.startsWith("Android/data/") &&
                    !rel.startsWith("Android/data/com.tencent.mobileqq")
                ) {
                    continue
                }
                scanDir(f, rootPath, out, depth + 1)
            } else {
                val ext = f.extension.lowercase()
                out.add(
                    IndexedFile(
                        relPath = rel,
                        name = name,
                        isDir = false,
                        readonly = !f.canWrite(),
                        size = f.length(),
                        mtimeMs = f.lastModified(),
                        ext = ext
                    )
                )
            }
        }
    }

    fun query(kind: Int, arg: String): List<IndexedFile> {
        val all = getIndex(false)
        val key = arg.lowercase()
        val matched = when (kind) {
            1 -> { // Category
                when (key) {
                    "docs" -> all.filter { it.ext in DOC_EXTS }
                    "images" -> all.filter { it.ext in IMG_EXTS }
                    "videos" -> all.filter { it.ext in VID_EXTS }
                    "audio" -> all.filter { it.ext in AUD_EXTS }
                    "archives" -> all.filter { it.ext in ARC_EXTS }
                    "apks" -> all.filter { it.ext == "apk" }
                    else -> emptyList()
                }
            }
            2 -> { // Source
                when (key) {
                    "camera" -> all.filter { it.relPath.startsWith("DCIM/Camera/", true) }
                    "screenshots" -> all.filter {
                        it.relPath.startsWith("Pictures/Screenshots/", true) ||
                            it.relPath.startsWith("DCIM/Screenshots/", true) ||
                            it.relPath.startsWith("Movies/Screenrecords/", true)
                    }
                    "recordings" -> all.filter {
                        it.relPath.startsWith("Recordings/", true) ||
                            it.relPath.startsWith("Music/Recordings/", true) ||
                            it.relPath.startsWith("MIUI/sound_recorder/", true)
                    }
                    "qq" -> all.filter {
                        it.relPath.startsWith("Android/data/com.tencent.mobileqq/Tencent/QQfile_recv/", true) ||
                            it.relPath.startsWith("Pictures/QQ/", true) ||
                            it.relPath.startsWith("Download/QQ/", true)
                    }
                    "wechat" -> all.filter {
                        it.relPath.startsWith("Download/WeiXin/", true) ||
                            it.relPath.startsWith("Pictures/WeiXin/", true)
                    }
                    "downloads" -> all.filter { it.relPath.startsWith("Download/", true) }
                    else -> emptyList()
                }
            }
            3 -> { // Recent
                all
            }
            4 -> { // Search
                if (key.isEmpty()) emptyList()
                else all.filter { it.name.lowercase().contains(key) || it.relPath.lowercase().contains(key) }
            }
            else -> emptyList()
        }
        return matched.sortedByDescending { it.mtimeMs }.take(200)
    }

    companion object {
        private val DOC_EXTS = setOf("doc", "docx", "pdf", "xls", "xlsx", "ppt", "pptx", "txt", "md", "csv")
        private val IMG_EXTS = setOf("jpg", "jpeg", "png", "webp", "gif", "heic", "bmp")
        private val VID_EXTS = setOf("mp4", "mkv", "mov", "avi", "webm", "flv", "3gp")
        private val AUD_EXTS = setOf("mp3", "flac", "wav", "aac", "m4a", "ogg", "amr")
        private val ARC_EXTS = setOf("zip", "rar", "7z", "tar", "gz", "bz2", "xz")
    }
}
