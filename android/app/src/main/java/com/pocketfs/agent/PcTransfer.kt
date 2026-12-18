package com.pocketfs.agent

import android.content.Context
import java.io.File
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/** What the PC reported after fetching a batch. */
data class AckResult(val ok: Boolean, val dir: String, val error: String)

/**
 * One batch of files offered to a PC. [json] is what the PC receives from EVENT_WAIT;
 * [tempDir] holds copies made for files that are not plain files on shared storage.
 */
class OutboxJob(val id: String, val json: String, val tempDir: File?) {
    @Volatile
    var lastDeliveredMs = 0L
    val result = CompletableFuture<AckResult>()
}

/**
 * Jobs stay queued until the PC acknowledges them. A job handed out but not acknowledged
 * (the response was lost with the connection) is handed out again after [REDELIVER_MS];
 * the PC ignores ids it already handled, so a batch is never saved twice.
 */
class OutboxQueue {
    private val jobs = ConcurrentLinkedQueue<OutboxJob>()
    private val lock = ReentrantLock()
    private val changed = lock.newCondition()

    companion object {
        const val REDELIVER_MS = 30_000L
        const val MAX_WAIT_MS = 12_000L
    }

    fun offer(job: OutboxJob) {
        jobs.add(job)
        lock.withLock { changed.signalAll() }
    }

    /** Blocks up to [waitMs] for a job to hand out; null on timeout. */
    fun next(waitMs: Long): OutboxJob? {
        val deadline = System.currentTimeMillis() + waitMs.coerceIn(0, MAX_WAIT_MS)
        lock.withLock {
            while (true) {
                val now = System.currentTimeMillis()
                jobs.removeIf { it.result.isDone }
                val job = jobs.firstOrNull { now - it.lastDeliveredMs > REDELIVER_MS }
                if (job != null) {
                    job.lastDeliveredMs = now
                    return job
                }
                val left = deadline - now
                if (left <= 0) return null
                changed.await(left, TimeUnit.MILLISECONDS)
            }
        }
    }

    fun ack(id: String, result: AckResult): Boolean {
        val job = jobs.firstOrNull { it.id == id } ?: return false
        jobs.remove(job)
        return job.result.complete(result)
    }

    /** The PC went away for good: fail everything still queued. */
    fun failAll(reason: String) {
        for (job in jobs) job.result.complete(AckResult(false, "", reason))
        jobs.clear()
    }
}

/** Phone-side folder (relative to shared storage) for files sent from a PC. */
object InboxSettings {
    private const val PREFS = "pocketfs_ui"
    private const val KEY = "inbox_dir"
    const val DEFAULT = "Download"

    fun dir(ctx: Context?): String =
        ctx?.getSharedPreferences(PREFS, Context.MODE_PRIVATE)?.getString(KEY, DEFAULT)
            ?.takeIf { it.isNotBlank() } ?: DEFAULT

    fun set(ctx: Context, dir: String) {
        val clean = dir.replace('\\', '/').split('/')
            .filter { it.isNotBlank() && it != "." && it != ".." }
            .joinToString("/")
            .ifEmpty { DEFAULT }
        ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putString(KEY, clean).apply()
    }
}
