package com.pocketfs.agent

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Build
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat

/**
 * Shows an activity that needs a user decision from a background service.
 *
 * Since Android 10 a service cannot simply startActivity() while the app is in the
 * background, so we always post a high-priority notification (heads-up, with a
 * full-screen intent where allowed) and additionally try a direct start, which works
 * when the app is in the foreground.
 */
object Popups {
    const val CHANNEL_ALERTS = "pocketfs_alerts"

    const val NOTIF_FS_SERVICE = 101
    const val NOTIF_RECEIVE_SERVICE = 102
    const val NOTIF_PAIR_REQUEST = 201
    const val NOTIF_OFFER_BASE = 300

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
        activityIntent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        val pi = PendingIntent.getActivity(
            context,
            notifId,
            activityIntent,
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
        try {
            context.startActivity(activityIntent)
        } catch (e: Exception) {
            Log.i("PocketFS", "direct activity start blocked; relying on notification")
        }
    }

    fun cancel(context: Context, notifId: Int) {
        NotificationManagerCompat.from(context).cancel(notifId)
    }
}
