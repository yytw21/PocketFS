package com.pocketfs.agent

import android.graphics.BitmapFactory
import android.graphics.Color
import android.os.Bundle
import android.view.ViewGroup
import android.widget.Button
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import java.nio.charset.StandardCharsets

class ReceiveConfirmActivity : AppCompatActivity() {
    private var offerId: Long = -1L
    private var decided = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        offerId = intent.getLongExtra(EXTRA_OFFER_ID, -1L)
        val offer = PendingOfferRegistry.get(offerId)
        if (offer == null) {
            finish()
            return
        }

        val density = resources.displayMetrics.density
        fun dp(v: Int): Int = (v * density).toInt()
        fun roundBg(fillHex: String, radiusDp: Int = 16, strokeHex: String? = null) =
            android.graphics.drawable.GradientDrawable().apply {
                setColor(Color.parseColor(fillHex))
                cornerRadius = dp(radiusDp).toFloat()
                if (strokeHex != null) setStroke(dp(1), Color.parseColor(strokeHex))
            }

        window.statusBarColor = Color.parseColor("#F5F6FA")
        if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.M) {
            @Suppress("DEPRECATION")
            window.decorView.systemUiVisibility = android.view.View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR
        }

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(Color.parseColor("#F5F6FA"))
            setPadding(dp(18), dp(24), dp(18), dp(20))
        }

        val infoCard = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = roundBg("#FFFFFF", 18, "#E5E7EB")
            setPadding(dp(16), dp(16), dp(16), dp(16))
        }

        val title = TextView(this).apply {
            text = "收到文件传输请求"
            textSize = 20f
            typeface = android.graphics.Typeface.DEFAULT_BOLD
            setTextColor(Color.parseColor("#111827"))
        }

        val isApk = offer.fileName.lowercase().endsWith(".apk")
        val sizeKb = offer.fileSize / 1024.0
        val infoTv = TextView(this).apply {
            textSize = 13.5f
            setTextColor(Color.parseColor(if (isApk) "#DC2626" else "#4B5563"))
            setPadding(0, dp(10), 0, 0)
            text = buildString {
                appendLine("发送方: ${offer.senderName} (${offer.senderIp})")
                appendLine("设备ID: ${offer.senderId}")
                appendLine("文件名: ${offer.fileName}")
                appendLine("大小: ${String.format("%.1f KB", sizeKb)} (${offer.fileSize} B)")
                appendLine("类型: ${offer.mimeType}")
                if (isApk) {
                    appendLine("⚠️ 安全提示: 这是安装包 (.apk)，请务必确认发送方可信！")
                }
            }
        }
        infoCard.addView(title)
        infoCard.addView(infoTv)

        val previewScroll = ScrollView(this).apply {
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                0,
                1f
            ).apply { topMargin = dp(12); bottomMargin = dp(12) }
        }
        val previewBox = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(14), dp(14), dp(14), dp(14))
            background = roundBg("#FFFFFF", 18, "#E5E7EB")
        }

        when (offer.previewType) {
            "image" -> {
                val bmp = BitmapFactory.decodeByteArray(offer.previewBytes, 0, offer.previewBytes.size)
                if (bmp != null) {
                    val iv = ImageView(this).apply {
                        setImageBitmap(bmp)
                        adjustViewBounds = true
                    }
                    previewBox.addView(iv)
                }
            }
            "text" -> {
                val tv = TextView(this).apply {
                    text = String(offer.previewBytes, StandardCharsets.UTF_8)
                    textSize = 12.5f
                    setTextColor(Color.parseColor("#1F2937"))
                }
                previewBox.addView(tv)
            }
            else -> {
                val tv = TextView(this).apply {
                    text = "该文件类型不支持内容预览，请核对文件名与发送方后再决定是否接收。"
                    textSize = 13f
                    setTextColor(Color.parseColor("#6B7280"))
                }
                previewBox.addView(tv)
            }
        }
        previewScroll.addView(previewBox)

        val btnRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            setPadding(0, dp(4), 0, 0)
        }

        fun pillAction(label: String, bgHex: String, fgHex: String, strokeHex: String?, onClick: () -> Unit) =
            TextView(this).apply {
                text = label
                textSize = 14f
                typeface = android.graphics.Typeface.DEFAULT_BOLD
                setTextColor(Color.parseColor(fgHex))
                gravity = android.view.Gravity.CENTER
                background = roundBg(bgHex, 14, strokeHex)
                setPadding(dp(12), dp(12), dp(12), dp(12))
                setOnClickListener { onClick() }
            }

        val rejectBtn = pillAction("拒绝", "#FFFFFF", "#374151", "#E5E7EB") {
            finishWithDecision(OfferDecision.REJECT)
        }.apply { layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f) }

        val blockBtn = pillAction("拉黑", "#FEF2F2", "#DC2626", "#FECACA") {
            finishWithDecision(OfferDecision.BLOCK)
        }.apply { layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply { leftMargin = dp(8) } }

        val acceptBtn = pillAction("指纹确认接收", "#2563EB", "#FFFFFF", null) {
            verifyAndAccept()
        }.apply { layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1.6f).apply { leftMargin = dp(8) } }

        btnRow.addView(rejectBtn)
        btnRow.addView(blockBtn)
        btnRow.addView(acceptBtn)

        root.addView(infoCard)
        root.addView(previewScroll)
        root.addView(btnRow)
        setContentView(root)
    }

    private fun verifyAndAccept() {
        val authenticators =
            BiometricManager.Authenticators.BIOMETRIC_STRONG or
                BiometricManager.Authenticators.BIOMETRIC_WEAK or
                BiometricManager.Authenticators.DEVICE_CREDENTIAL

        val bm = BiometricManager.from(this)
        if (bm.canAuthenticate(authenticators) == BiometricManager.BIOMETRIC_SUCCESS) {
            val executor = ContextCompat.getMainExecutor(this)
            val prompt = BiometricPrompt(
                this,
                executor,
                object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                        finishWithDecision(OfferDecision.ACCEPT)
                    }

                    override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                        Toast.makeText(
                            this@ReceiveConfirmActivity,
                            "验证未通过: $errString",
                            Toast.LENGTH_SHORT
                        ).show()
                    }
                }
            )
            val info = BiometricPrompt.PromptInfo.Builder()
                .setTitle("安全验证")
                .setSubtitle("请验证指纹或锁屏密码以确认接收文件")
                .setAllowedAuthenticators(authenticators)
                .build()
            prompt.authenticate(info)
        } else {
            // Fallback for test devices with no lock-screen / biometric enrolled
            AlertDialog.Builder(this)
                .setTitle("二次确认")
                .setMessage("当前设备未设置指纹/锁屏密码，为避免误触，请再次确认是否接收？")
                .setPositiveButton("确认接收") { _, _ -> finishWithDecision(OfferDecision.ACCEPT) }
                .setNegativeButton("取消", null)
                .show()
        }
    }

    private fun finishWithDecision(decision: OfferDecision) {
        if (!decided) {
            decided = true
            PendingOfferRegistry.complete(offerId, decision)
        }
        finish()
    }

    override fun onDestroy() {
        if (!decided) {
            decided = true
            PendingOfferRegistry.complete(offerId, OfferDecision.REJECT)
        }
        super.onDestroy()
    }

    companion object {
        const val EXTRA_OFFER_ID = "offer_id"
    }
}
