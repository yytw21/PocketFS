package com.pocketfs.agent

import android.content.Intent
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.Gravity
import android.view.ViewGroup
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.pm.ShortcutManagerCompat
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException

/**
 * "Send to PC": target of the system share sheet (and of PocketFS's own file browser).
 * Stays on screen until the PC has fetched the files, which keeps the app in the
 * foreground: ColorOS / MIUI would otherwise freeze it mid-transfer.
 */
class ShareReceiverActivity : AppCompatActivity() {
    companion object {
        /** In-app use: absolute file paths instead of content URIs. */
        const val EXTRA_PATHS = "com.pocketfs.agent.extra.PATHS"
        private const val ACK_TIMEOUT_MIN = 10L
    }

    private val main = Handler(Looper.getMainLooper())
    private lateinit var body: LinearLayout
    private lateinit var title: TextView
    private var job: OutboxJob? = null

    private fun dp(v: Int) = (v * resources.displayMetrics.density).toInt()
    private fun round(fill: String, r: Int, stroke: String? = null) = GradientDrawable().apply {
        setColor(Color.parseColor(fill))
        cornerRadius = dp(r).toFloat()
        if (stroke != null) setStroke(dp(1), Color.parseColor(stroke))
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setFinishOnTouchOutside(false)
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(22), dp(20), dp(22), dp(18))
            background = round("#FFFFFF", 20)
            minimumWidth = dp(300)
        }
        title = TextView(this).apply {
            text = "发送到电脑"
            textSize = 18f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(Color.parseColor("#111827"))
        }
        body = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(0, dp(12), 0, 0)
        }
        root.addView(title)
        root.addView(body)
        setContentView(root)

        val uris = sharedUris(intent)
        val paths = intent.getStringArrayListExtra(EXTRA_PATHS) ?: arrayListOf()
        val text = if (uris.isEmpty() && paths.isEmpty()) intent.getStringExtra(Intent.EXTRA_TEXT) else null
        if (uris.isEmpty() && paths.isEmpty() && text.isNullOrBlank()) {
            showMessage("没有可发送的内容。", ok = false)
            return
        }

        val sessions = EdgeLinkHolder.get(this).sessions
        val online = sessions.list().filter { it.online }
        val shortcutId = intent.getStringExtra(ShortcutManagerCompat.EXTRA_SHORTCUT_ID)
        val chosen = shortcutId?.removePrefix(ShareTargets.ID_PREFIX)?.let { sid -> online.firstOrNull { it.sessionId == sid } }
        when {
            chosen != null -> send(chosen, uris, paths, text)
            online.isEmpty() -> showMessage(
                "没有已连接的电脑。\n请先在电脑上打开 PocketFS 并连接这台手机，然后再发送。",
                ok = false
            )
            online.size == 1 -> send(online[0], uris, paths, text)
            else -> pickPc(online, uris, paths, text)
        }
    }

    private fun sharedUris(i: Intent): List<Uri> {
        val out = ArrayList<Uri>()
        when (i.action) {
            Intent.ACTION_SEND -> {
                val u = if (Build.VERSION.SDK_INT >= 33) {
                    i.getParcelableExtra(Intent.EXTRA_STREAM, Uri::class.java)
                } else {
                    @Suppress("DEPRECATION") i.getParcelableExtra(Intent.EXTRA_STREAM)
                }
                if (u != null) out.add(u)
            }
            Intent.ACTION_SEND_MULTIPLE -> {
                val l = if (Build.VERSION.SDK_INT >= 33) {
                    i.getParcelableArrayListExtra(Intent.EXTRA_STREAM, Uri::class.java)
                } else {
                    @Suppress("DEPRECATION") i.getParcelableArrayListExtra(Intent.EXTRA_STREAM)
                }
                if (l != null) out.addAll(l)
            }
        }
        return out
    }

    private fun pickPc(online: List<PcSession>, uris: List<Uri>, paths: List<String>, sharedText: String?) {
        body.removeAllViews()
        body.addView(TextView(this).apply {
            text = "选择要发送到的电脑："
            textSize = 13f
            setTextColor(Color.parseColor("#6B7280"))
        })
        for (pc in online) {
            body.addView(TextView(this).apply {
                text = "🖥  ${pc.peerName}   (${pc.peerIp})"
                textSize = 15f
                setTextColor(Color.parseColor("#111827"))
                background = round("#F3F4F6", 12, "#E5E7EB")
                setPadding(dp(14), dp(12), dp(14), dp(12))
                layoutParams = LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
                ).apply { topMargin = dp(8) }
                setOnClickListener { send(pc, uris, paths, sharedText) }
            })
        }
        addButton("取消", primary = false) { finish() }
    }

    private fun send(pc: PcSession, uris: List<Uri>, paths: List<String>, sharedText: String?) {
        title.text = "发送到 ${pc.peerName}"
        body.removeAllViews()
        val status = TextView(this).apply {
            text = "正在准备文件..."
            textSize = 14f
            setTextColor(Color.parseColor("#374151"))
        }
        body.addView(ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal).apply {
            isIndeterminate = true
            layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(8)).apply {
                bottomMargin = dp(10)
            }
        })
        body.addView(status)
        addButton("取消", primary = false) {
            job?.result?.complete(AckResult(false, "", "已取消"))
            finish()
        }

        Thread {
            val prepared = try {
                PhoneToPc.prepare(applicationContext, uris, paths, sharedText)
            } catch (e: Exception) {
                main.post { showMessage("准备文件失败：${e.message}", ok = false) }
                return@Thread
            }
            job = prepared.job
            main.post {
                status.text = "正在发送 ${prepared.count} 个文件（${human(prepared.totalBytes)}），" +
                    "请保持此窗口打开..."
            }
            pc.outbox.offer(prepared.job)
            val result = try {
                prepared.job.result.get(ACK_TIMEOUT_MIN, TimeUnit.MINUTES)
            } catch (_: TimeoutException) {
                AckResult(false, "", "电脑长时间没有响应，请确认电脑上的 PocketFS 正在运行")
            } catch (e: Exception) {
                AckResult(false, "", e.message ?: "发送失败")
            }
            prepared.job.tempDir?.deleteRecursively()
            main.post {
                if (isFinishing) return@post
                if (result.ok) {
                    Toast.makeText(this, "已发送到 ${pc.peerName}", Toast.LENGTH_SHORT).show()
                    showMessage(
                        "已发送 ${prepared.count} 个文件到「${pc.peerName}」\n保存位置：${result.dir}",
                        ok = true
                    )
                    main.postDelayed({ if (!isFinishing) finish() }, 1500)
                } else {
                    showMessage("发送失败：${result.error}", ok = false)
                }
            }
        }.start()
    }

    private fun showMessage(msg: String, ok: Boolean) {
        body.removeAllViews()
        body.addView(TextView(this).apply {
            text = msg
            textSize = 14f
            setTextColor(Color.parseColor(if (ok) "#047857" else "#B91C1C"))
        })
        addButton(if (ok) "完成" else "关闭", primary = true) { finish() }
    }

    private fun addButton(label: String, primary: Boolean, onClick: () -> Unit) {
        body.addView(TextView(this).apply {
            text = label
            textSize = 14f
            gravity = Gravity.CENTER
            setTextColor(Color.parseColor(if (primary) "#FFFFFF" else "#374151"))
            background = if (primary) round("#2563EB", 12) else round("#F3F4F6", 12, "#E5E7EB")
            setPadding(dp(12), dp(10), dp(12), dp(10))
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = dp(16) }
            setOnClickListener { onClick() }
        })
    }

    private fun human(b: Long): String = when {
        b >= 1L shl 30 -> String.format("%.1f GB", b / (1L shl 30).toDouble())
        b >= 1L shl 20 -> String.format("%.1f MB", b / (1L shl 20).toDouble())
        else -> String.format("%.0f KB", b / 1024.0)
    }

    override fun onDestroy() {
        // Leaving the window cancels a send the PC has not finished.
        job?.result?.complete(AckResult(false, "", "已取消"))
        super.onDestroy()
    }
}
