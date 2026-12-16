package com.pocketfs.agent

import android.content.Context
import android.provider.Settings
import org.json.JSONArray
import org.json.JSONObject

data class BlockedPeer(
    val peerId: String,
    val peerName: String,
    val blockedAtMs: Long,
    /** The sender ID is self-reported and trivially changed, so the source IP is blocked too. */
    val ip: String = ""
)

object BlacklistStore {
    private const val PREFS = "pocketfs_security"
    private const val KEY_BLOCKED = "blocked_peers_json"

    fun localPeerId(context: Context): String {
        val aid = Settings.Secure.getString(context.contentResolver, Settings.Secure.ANDROID_ID)
        return aid ?: "unknown-device"
    }

    @Synchronized
    fun isBlocked(context: Context, peerId: String, ip: String): Boolean {
        return listBlocked(context).any { it.peerId == peerId || (ip.isNotEmpty() && it.ip == ip) }
    }

    @Synchronized
    fun blockPeer(context: Context, peerId: String, peerName: String, ip: String) {
        val current = listBlocked(context).filterNot { it.peerId == peerId }.toMutableList()
        current.add(BlockedPeer(peerId, peerName, System.currentTimeMillis(), ip))
        save(context, current)
    }

    @Synchronized
    fun unblockPeer(context: Context, peerId: String) {
        val current = listBlocked(context).filterNot { it.peerId == peerId }
        save(context, current)
    }

    @Synchronized
    fun listBlocked(context: Context): List<BlockedPeer> {
        val raw = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getString(KEY_BLOCKED, null) ?: return emptyList()
        return try {
            val arr = JSONArray(raw)
            (0 until arr.length()).map { i ->
                val o = arr.getJSONObject(i)
                BlockedPeer(
                    peerId = o.getString("id"),
                    peerName = o.optString("name", "Unknown"),
                    blockedAtMs = o.optLong("ts", 0L),
                    ip = o.optString("ip", "")
                )
            }
        } catch (_: Exception) {
            emptyList()
        }
    }

    private fun save(context: Context, list: List<BlockedPeer>) {
        val arr = JSONArray()
        for (p in list) {
            arr.put(
                JSONObject()
                    .put("id", p.peerId)
                    .put("name", p.peerName)
                    .put("ts", p.blockedAtMs)
                    .put("ip", p.ip)
            )
        }
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit()
            .putString(KEY_BLOCKED, arr.toString())
            .apply()
    }
}
