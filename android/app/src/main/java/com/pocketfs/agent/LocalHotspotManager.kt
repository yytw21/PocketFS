package com.pocketfs.agent

import android.annotation.SuppressLint
import android.content.Context
import android.net.wifi.WifiManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import java.net.Inet4Address
import java.net.NetworkInterface

data class HotspotInfo(
    val ssid: String,
    val password: String,
    val hostIp: String
)

object LocalHotspotManager {
    private var reservation: WifiManager.LocalOnlyHotspotReservation? = null

    @SuppressLint("MissingPermission")
    fun start(
        context: Context,
        onStarted: (HotspotInfo) -> Unit,
        onError: (String) -> Unit
    ) {
        stop()
        val wm = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
        if (wm == null) {
            onError("WifiManager 不可用")
            return
        }

        val handler = Handler(Looper.getMainLooper())
        try {
            wm.startLocalOnlyHotspot(
                object : WifiManager.LocalOnlyHotspotCallback() {
                    override fun onStarted(res: WifiManager.LocalOnlyHotspotReservation) {
                        reservation = res
                        val (ssid, pass) = extractCredentials(res)
                        // Give interface a moment to get its IPv4 address
                        handler.postDelayed({
                            val ip = findHotspotIp() ?: "192.168.43.1"
                            onStarted(HotspotInfo(ssid, pass, ip))
                        }, 500)
                    }

                    override fun onStopped() {
                        reservation = null
                    }

                    override fun onFailed(reason: Int) {
                        reservation = null
                        val desc = when (reason) {
                            ERROR_NO_CHANNEL -> "无可用信道"
                            ERROR_GENERIC -> "系统拒绝开启(请检查定位/附近设备权限或关闭系统热点)"
                            ERROR_INCOMPATIBLE_MODE -> "当前模式冲突(可能已开启系统热点)"
                            ERROR_TETHERING_DISALLOWED -> "系统禁止共享"
                            else -> "错误码 $reason"
                        }
                        onError("启动临时热点失败: $desc")
                    }
                },
                handler
            )
        } catch (e: SecurityException) {
            onError("缺少定位/附近Wi-Fi设备权限: ${e.message}")
        } catch (e: Exception) {
            onError("启动临时热点异常: ${e.message}")
        }
    }

    fun stop() {
        try {
            reservation?.close()
        } catch (_: Exception) {
        }
        reservation = null
    }

    @Suppress("DEPRECATION")
    private fun extractCredentials(res: WifiManager.LocalOnlyHotspotReservation): Pair<String, String> {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            val cfg = res.softApConfiguration
            val ssid = cfg.ssid ?: "PocketFS-Hotspot"
            val pass = cfg.passphrase ?: ""
            ssid to pass
        } else {
            val cfg = res.wifiConfiguration
            val ssid = cfg?.SSID?.trim('"') ?: "PocketFS-Hotspot"
            val pass = cfg?.preSharedKey?.trim('"') ?: ""
            ssid to pass
        }
    }

    private fun findHotspotIp(): String? {
        val candidates = mutableListOf<String>()
        try {
            val ifaces = NetworkInterface.getNetworkInterfaces()
            while (ifaces.hasMoreElements()) {
                val nif = ifaces.nextElement()
                if (!nif.isUp || nif.isLoopback) continue
                val name = nif.name.lowercase()
                val addrs = nif.inetAddresses
                while (addrs.hasMoreElements()) {
                    val addr = addrs.nextElement()
                    if (addr is Inet4Address && !addr.isLoopbackAddress) {
                        val ip = addr.hostAddress ?: continue
                        if (name.contains("ap") || name.contains("p2p") || name.contains("wlan1") || name.contains("swlan")) {
                            candidates.add(0, ip)
                        } else if (ip.startsWith("192.168.43.") || ip.startsWith("192.168.49.")) {
                            candidates.add(0, ip)
                        } else {
                            candidates.add(ip)
                        }
                    }
                }
            }
        } catch (_: Exception) {
        }
        return candidates.firstOrNull()
    }
}
