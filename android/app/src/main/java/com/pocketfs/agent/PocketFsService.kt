package com.pocketfs.agent

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.net.wifi.WifiManager
import android.os.Build
import android.os.Environment
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.PowerManager
import android.widget.Toast

object EdgeLinkHolder {
    @Volatile
    private var instance: EdgeLinkManager? = null

    fun get(context: Context): EdgeLinkManager {
        return instance ?: synchronized(this) {
            instance ?: EdgeLinkManager(context.applicationContext).also { instance = it }
        }
    }
}

class PocketFsService : Service() {
    private var server: PocketFsServer? = null
    private var wakeLock: PowerManager.WakeLock? = null
    private var wifiLock: WifiManager.WifiLock? = null
    private val mainHandler = Handler(Looper.getMainLooper())

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        ensureNotificationChannel()
        val launchIntent = Intent(this, MainActivity::class.java).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
        }
        val pi = PendingIntent.getActivity(
            this,
            0,
            launchIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val notification = Notification.Builder(this, CHANNEL_ID)
            .setContentTitle("PocketFS 无线挂载服务运行中")
            .setContentText("电脑连接需双端输入一次性验证码确认 · 端口 :19600")
            .setSmallIcon(android.R.drawable.stat_sys_data_bluetooth)
            .setContentIntent(pi)
            .build()
        startForeground(Popups.NOTIF_FS_SERVICE, notification)

        val edgeLink = EdgeLinkHolder.get(this)
        HandshakeRegistry.onNewRequest = { req ->
            val intent = Intent(this, PairVerifyActivity::class.java)
                .putExtra(PairVerifyActivity.EXTRA_ID, req.id)
            Popups.show(
                this,
                intent,
                Popups.NOTIF_PAIR_REQUEST,
                "电脑「${req.peerName}」请求连接",
                "来自 ${req.peerIp}，点击查看并输入双端验证码"
            )
        }
        edgeLink.startDiscovery(19600)
        if (shareTargetsListener == null) {
            val app = applicationContext
            val l: () -> Unit = { ShareTargets.update(app, edgeLink.sessions) }
            shareTargetsListener = l
            edgeLink.sessions.listeners.add(l)
            l()
        }

        if (server == null) {
            val root = Environment.getExternalStorageDirectory()
            server = PocketFsServer(
                bindHost = "0.0.0.0",
                port = 19600,
                rootDir = root,
                deviceLabel = Build.MODEL,
                context = applicationContext,
                sessions = edgeLink.sessions
            ).also { srv ->
                srv.onMediaCommittedListener = { fileName ->
                    mainHandler.post {
                        Toast.makeText(
                            applicationContext,
                            "新成片已同步至相册，可直接发布: $fileName",
                            Toast.LENGTH_SHORT
                        ).show()
                    }
                }
                // Hold wake/Wi-Fi locks only while a PC is actually connected.
                srv.onActiveConnectionsChanged = { count ->
                    mainHandler.post { if (count > 0) acquireLocks() else releaseLocks() }
                }
                srv.start()
            }
        }
        return START_STICKY
    }

    private fun acquireLocks() {
        try {
            if (wakeLock == null) {
                val pm = getSystemService(Context.POWER_SERVICE) as PowerManager
                wakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "PocketFS:KeepAlive").apply {
                    setReferenceCounted(false)
                    acquire()
                }
            }
        } catch (_: Exception) {
        }
        try {
            if (wifiLock == null) {
                val wm = applicationContext.getSystemService(Context.WIFI_SERVICE) as WifiManager
                val mode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    WifiManager.WIFI_MODE_FULL_LOW_LATENCY
                } else {
                    @Suppress("DEPRECATION")
                    WifiManager.WIFI_MODE_FULL_HIGH_PERF
                }
                wifiLock = wm.createWifiLock(mode, "PocketFS:LowLatencyWifi").apply {
                    setReferenceCounted(false)
                    acquire()
                }
            }
        } catch (_: Exception) {
        }
    }

    private fun releaseLocks() {
        try {
            if (wakeLock?.isHeld == true) wakeLock?.release()
        } catch (_: Exception) {
        }
        wakeLock = null
        try {
            if (wifiLock?.isHeld == true) wifiLock?.release()
        } catch (_: Exception) {
        }
        wifiLock = null
    }

    /** Keeps the share sheet's "send to PC" icons in step with the connected PCs. */
    private var shareTargetsListener: (() -> Unit)? = null

    override fun onDestroy() {
        shareTargetsListener?.let { EdgeLinkHolder.get(this).sessions.listeners.remove(it) }
        shareTargetsListener = null
        server?.stop()
        server = null
        EdgeLinkHolder.get(this).stopDiscovery()
        EdgeLinkHolder.get(this).sessions.revokeAll()
        ShareTargets.update(applicationContext, EdgeLinkHolder.get(this).sessions)
        HandshakeRegistry.onNewRequest = null
        releaseLocks()
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    private fun ensureNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(NotificationManager::class.java)
            val ch = NotificationChannel(
                CHANNEL_ID,
                "PocketFS Agent",
                NotificationManager.IMPORTANCE_LOW
            )
            nm.createNotificationChannel(ch)
        }
    }

    companion object {
        private const val CHANNEL_ID = "pocketfs_agent"
    }
}
