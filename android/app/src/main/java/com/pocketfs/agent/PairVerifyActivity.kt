package com.pocketfs.agent

import android.graphics.Color
import android.graphics.Typeface
import android.os.Build
import android.os.Bundle
import android.text.InputFilter
import android.text.InputType
import android.view.Gravity
import android.view.ViewGroup
import android.view.WindowManager
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity

/**
 * Phone half of the dual one-time-code check. Shows the requesting PC, the code to type
 * on the PC, and an input for the code shown on the PC. The connection is only created
 * when this side typed the right code AND the PC side did the same.
 */
class PairVerifyActivity : AppCompatActivity() {
    private var pending: PendingHandshake? = null
    private lateinit var statusView: TextView
    private val listener: () -> Unit = { refresh() }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O_MR1) {
            setShowWhenLocked(true)
            setTurnScreenOn(true)
        }
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE) // keep the code out of screenshots
        val h = HandshakeRegistry.get(intent.getLongExtra(EXTRA_ID, -1L))
        if (h == null || h.decision.isDone) {
            finish()
            return
        }
        pending = h
        Popups.cancel(this, Popups.NOTIF_PAIR_REQUEST)

        val density = resources.displayMetrics.density
        fun dp(v: Int) = (v * density).toInt()

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(24), dp(32), dp(24), dp(24))
            setBackgroundColor(Color.parseColor("#F8FAFC"))
        }
        fun label(text: String, size: Float, color: String, bold: Boolean = false) = TextView(this).apply {
            this.text = text
            textSize = size
            setTextColor(Color.parseColor(color))
            if (bold) typeface = Typeface.DEFAULT_BOLD
            setPadding(0, dp(4), 0, dp(4))
        }

        root.addView(label("电脑请求连接本机存储", 20f, "#111827", true))
        root.addView(label("设备：${h.peerName}\n系统：${h.peerInfo}\n地址：${h.peerIp}", 14f, "#374151"))
        root.addView(label("如果这不是你正在操作的电脑，请直接拒绝。", 12.5f, "#B91C1C"))

        root.addView(label("① 在电脑上输入此验证码", 14f, "#1E3A8A", true).apply { setPadding(0, dp(18), 0, 0) })
        root.addView(label(h.localCode.chunked(3).joinToString(" "), 36f, "#2563EB", true).apply {
            gravity = Gravity.CENTER
            letterSpacing = 0.1f
        })

        root.addView(label("② 输入电脑屏幕上显示的验证码", 14f, "#1E3A8A", true).apply { setPadding(0, dp(14), 0, 0) })
        val input = EditText(this).apply {
            inputType = InputType.TYPE_CLASS_NUMBER
            filters = arrayOf(InputFilter.LengthFilter(6))
            hint = "6 位数字"
            textSize = 22f
            gravity = Gravity.CENTER
        }
        root.addView(input)

        statusView = label("", 13f, "#6B7280")
        root.addView(statusView)

        val row = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            setPadding(0, dp(16), 0, 0)
        }
        val reject = Button(this).apply {
            text = "拒绝"
            setOnClickListener {
                h.decide(false)
                finish()
            }
        }
        val confirm = Button(this).apply {
            text = "确认连接"
            setOnClickListener {
                when (h.checkCode(input.text.toString())) {
                    PendingHandshake.CodeResult.CORRECT -> {
                        h.decide(true)
                        statusView.text = "本机已确认，等待电脑端确认…"
                        isEnabled = false
                        input.isEnabled = false
                        if (h.pcConfirmed) finish()
                    }
                    PendingHandshake.CodeResult.WRONG -> {
                        input.setText("")
                        statusView.setTextColor(Color.parseColor("#DC2626"))
                        statusView.text = "验证码不正确，还可尝试 ${h.attemptsLeft} 次"
                    }
                    PendingHandshake.CodeResult.EXHAUSTED -> {
                        statusView.text = "错误次数过多，已拒绝本次连接"
                        finish()
                    }
                }
            }
        }
        row.addView(reject, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        row.addView(confirm, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
            leftMargin = dp(12)
        })
        root.addView(row)
        setContentView(root)

        h.listeners.add(listener)
        refresh()
    }

    private fun refresh() {
        val h = pending ?: return
        if (h.closed) {
            finish()
            return
        }
        if (h.decision.isDone) {
            val accepted = try { h.decision.getNow(false) } catch (_: Exception) { false }
            if (!accepted || h.pcConfirmed) {
                finish()
                return
            }
        }
        if (h.pcConfirmed && !h.decision.isDone) {
            statusView.setTextColor(Color.parseColor("#059669"))
            statusView.text = "电脑端已输入正确验证码并确认，请完成本机确认"
        }
    }

    override fun onDestroy() {
        pending?.let {
            it.listeners.remove(listener)
            // Leaving the screen without confirming counts as a rejection.
            if (!it.decision.isDone && isFinishing) it.decide(false)
        }
        super.onDestroy()
    }

    companion object {
        const val EXTRA_ID = "handshake_id"
    }
}
