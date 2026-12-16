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
            .setContentTitle("PocketFS 2.0 无线挂载服务运行中")
            .setContentText("EdgeLink v2 免 ADB 发现 (:27204) · 文件服务 (:19600)")
            .setSmallIcon(android.R.drawable.stat_sys_data_bluetooth)
            .setContentIntent(pi)
            .build()
        startForeground(101, notification)

        acquireLocks()

        val edgeLink = EdgeLinkHolder.get(this)
        edgeLink.onPairRequestListener = { req ->
            val bcast = Intent(ACTION_PAIR_REQUEST).apply {
                setPackage(packageName)
                putExtra("pc_id", req.pcId)
                putExtra("pc_name", req.pcName)
                putExtra("sas_code", req.sasCode)
            }
            sendBroadcast(bcast)
            showPairNotification(req)
        }
        edgeLink.startDiscovery(19600)

        if (server == null) {
            val root = Environment.getExternalStorageDirectory()
            server = PocketFsServer(
                bindHost = "0.0.0.0",
                port = 19600,
                rootDir = root,
                deviceLabel = Build.MODEL,
                context = applicationContext,
                edgeLink = edgeLink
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

    private fun showPairNotification(req: PendingPairRequest) {
        try {
            val nm = getSystemService(NotificationManager::class.java)
            val intent = Intent(this, MainActivity::class.java).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
                putExtra("pair_pc_id", req.pcId)
            }
            val pi = PendingIntent.getActivity(
                this,
                req.pcId.hashCode(),
                intent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            )
            val notif = Notification.Builder(this, CHANNEL_ID)
                .setContentTitle("电脑请求挂载: ${req.pcName}")
                .setContentText("6 位安全校验码: ${req.sasCode}（点击确认允许挂载）")
                .setSmallIcon(android.R.drawable.ic_dialog_info)
                .setContentIntent(pi)
                .setAutoCancel(true)
                .build()
            nm.notify(102, notif)
        } catch (_: Exception) {
        }
    }

    override fun onDestroy() {
        server?.stop()
        server = null
        EdgeLinkHolder.get(this).stopDiscovery()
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
        const val ACTION_PAIR_REQUEST = "com.pocketfs.agent.PAIR_REQUEST"
    }
}
