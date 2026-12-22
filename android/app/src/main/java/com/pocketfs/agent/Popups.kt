package com.pocketfs.agent

import android.app.Activity
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Build
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import java.lang.ref.WeakReference

/**
 * Shows an activity that needs a user decision from a background service.
 *
 * On Android 14-17 / HyperOS / ColorOS, calling startActivity() from a Service context
 * is often blocked even while the app's MainActivity is visible in the foreground.
 * We therefore keep a weak reference to the resumed Activity and launch directly from it
 * when available, while still posting a high-priority notification for background cases.
 */
object Popups {
    const val CHANNEL_ALERTS = "pocketfs_alerts"

    const val NOTIF_FS_SERVICE = 101
    const val NOTIF_RECEIVE_SERVICE = 102
    const val NOTIF_PAIR_REQUEST = 201
    const val NOTIF_OFFER_BASE = 300

    @Volatile
    private var foregroundRef: WeakReference<Activity>? = null

    @Volatile
    var onForegroundChanged: ((Boolean) -> Unit)? = null

    fun notifyReceivedFolder(relDir: String) {
        val fg = foregroundRef?.get()
        if (fg != null && !fg.isFinishing && !fg.isDestroyed) {
            fg.runOnUiThread { TransferNotify.openSystemFolder(fg, relDir) }
        }
    }

    fun hasForegroundActivity(): Boolean {
        val fg = foregroundRef?.get()
        return fg != null && !fg.isFinishing && !fg.isDestroyed
    }

    fun setForeground(activity: Activity) {
        foregroundRef = WeakReference(activity)
        onForegroundChanged?.invoke(true)
    }

    fun clearForeground(activity: Activity) {
        if (foregroundRef?.get() === activity) {
            foregroundRef = null
            onForegroundChanged?.invoke(false)
        }
    }

    fun ensureChannel(context: Context) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = context.getSystemService(NotificationManager::class.java)
            nm.createNotificationChannel(
                NotificationChannel(CHANNEL_ALERTS, "PocketFS 连接与接收确认", NotificationManager.IMPORTANCE_HIGH)
            )
        }
    }

    fun show(context: Context, activityIntent: Intent, notifId: Int, title: String, text: String) {
        ensureChannel(context)
        val notifIntent = Intent(activityIntent).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        val pi = PendingIntent.getActivity(
            context,
            notifId,
            notifIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val notif = NotificationCompat.Builder(context, CHANNEL_ALERTS)
            .setSmallIcon(android.R.drawable.ic_dialog_alert)
            .setContentTitle(title)
            .setContentText(text)
            .setStyle(NotificationCompat.BigTextStyle().bigText(text))
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setCategory(NotificationCompat.CATEGORY_CALL)
            .setAutoCancel(true)
            .setContentIntent(pi)
            .setFullScreenIntent(pi, true)
            .build()
        try {
            NotificationManagerCompat.from(context).notify(notifId, notif)
        } catch (e: SecurityException) {
            Log.w("PocketFS", "POST_NOTIFICATIONS not granted", e)
        }

        val fg = foregroundRef?.get()
        if (fg != null && !fg.isFinishing && !fg.isDestroyed) {
            val fgIntent = Intent(activityIntent)
            fg.runOnUiThread {
                try {
                    fg.startActivity(fgIntent)
                } catch (e: Exception) {
                    Log.w("PocketFS", "foreground activity start failed", e)
                }
            }
            return
        }

        try {
            context.startActivity(notifIntent)
        } catch (e: Exception) {
            Log.i("PocketFS", "direct activity start blocked; relying on notification")
        }
    }

    fun cancel(context: Context, notifId: Int) {
        NotificationManagerCompat.from(context).cancel(notifId)
    }
}
