package com.pocketfs.agent

import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.ColorFilter
import android.graphics.Paint
import android.graphics.Path
import android.graphics.PixelFormat
import android.graphics.RectF
import android.graphics.drawable.Drawable

object PocketIcons {
    enum class Kind {
        DOC, IMAGE, VIDEO, AUDIO, ZIP, APK,
        DOWNLOAD, PHONE, GALLERY,
        CAMERA, SCREENSHOT, RECORDER, QQ, WECHAT,
        NAV_RECENT, NAV_BROWSE, NAV_SEARCH,
        ITEM_DIR, ITEM_FILE, LOGO
    }

    fun badgeIcon(context: Context, kind: Kind, bgHex: String, sizeDp: Int = 34): Drawable {
        val density = context.resources.displayMetrics.density
        val px = (sizeDp * density).toInt()
        val bgColor = Color.parseColor(bgHex)
        return object : Drawable() {
            private val bgPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
                color = bgColor
                style = Paint.Style.FILL
            }
            private val fgPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
                color = Color.WHITE
                style = Paint.Style.STROKE
                strokeWidth = 1.9f * density
                strokeCap = Paint.Cap.ROUND
                strokeJoin = Paint.Join.ROUND
            }
            private val fgFill = Paint(Paint.ANTI_ALIAS_FLAG).apply {
                color = Color.WHITE
                style = Paint.Style.FILL
            }

            override fun getIntrinsicWidth(): Int = px
            override fun getIntrinsicHeight(): Int = px

            override fun draw(canvas: Canvas) {
                val b = bounds
                val rect = RectF(b)
                val r = rect.width() * 0.28f
                canvas.drawRoundRect(rect, r, r, bgPaint)
                drawGlyph(canvas, rect, kind, fgPaint, fgFill, density, filled = true)
            }

            override fun setAlpha(alpha: Int) {
                bgPaint.alpha = alpha
                fgPaint.alpha = alpha
                fgFill.alpha = alpha
            }

            override fun setColorFilter(colorFilter: ColorFilter?) {
                bgPaint.colorFilter = colorFilter
                fgPaint.colorFilter = colorFilter
                fgFill.colorFilter = colorFilter
            }

            @Deprecated("Deprecated in Java")
            override fun getOpacity(): Int = PixelFormat.TRANSLUCENT
        }
    }

    fun outlineIcon(context: Context, kind: Kind, tintHex: String = "#374151", sizeDp: Int = 22): Drawable {
        val density = context.resources.displayMetrics.density
        val px = (sizeDp * density).toInt()
        val tint = Color.parseColor(tintHex)
        return object : Drawable() {
            private val strokePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
                color = tint
                style = Paint.Style.STROKE
                strokeWidth = 1.8f * density
                strokeCap = Paint.Cap.ROUND
                strokeJoin = Paint.Join.ROUND
            }
            private val fillPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
                color = tint
                style = Paint.Style.FILL
            }

            override fun getIntrinsicWidth(): Int = px
            override fun getIntrinsicHeight(): Int = px

            override fun draw(canvas: Canvas) {
                val rect = RectF(bounds)
                drawGlyph(canvas, rect, kind, strokePaint, fillPaint, density, filled = false)
            }

            override fun setAlpha(alpha: Int) {
                strokePaint.alpha = alpha
                fillPaint.alpha = alpha
            }

            override fun setColorFilter(colorFilter: ColorFilter?) {
                strokePaint.colorFilter = colorFilter
                fillPaint.colorFilter = colorFilter
            }

            @Deprecated("Deprecated in Java")
            override fun getOpacity(): Int = PixelFormat.TRANSLUCENT
        }
    }

    private fun drawGlyph(
        c: Canvas,
        box: RectF,
        kind: Kind,
        stroke: Paint,
        fill: Paint,
        density: Float,
        filled: Boolean
    ) {
        val cx = box.centerX()
        val cy = box.centerY()
        val w = box.width()
        val s = if (filled) w * 0.27f else w * 0.38f

        when (kind) {
            Kind.DOC -> {
                val r = RectF(cx - s * 0.85f, cy - s, cx + s * 0.85f, cy + s)
                c.drawRoundRect(r, s * 0.25f, s * 0.25f, fill)
                val lineP = Paint(stroke).apply { color = Color.parseColor("#F59E0B"); strokeWidth = 1.6f * density }
                c.drawLine(cx - s * 0.45f, cy - s * 0.35f, cx + s * 0.45f, cy - s * 0.35f, lineP)
                c.drawLine(cx - s * 0.45f, cy, cx + s * 0.45f, cy, lineP)
                c.drawLine(cx - s * 0.45f, cy + s * 0.35f, cx + s * 0.18f, cy + s * 0.35f, lineP)
            }

            Kind.IMAGE -> {
                val r = RectF(cx - s, cy - s * 0.82f, cx + s, cy + s * 0.82f)
                c.drawRoundRect(r, s * 0.22f, s * 0.22f, stroke)
                c.drawCircle(cx - s * 0.38f, cy - s * 0.28f, s * 0.16f, fill)
                val p = Path().apply {
                    moveTo(cx - s * 0.72f, cy + s * 0.52f)
                    lineTo(cx - s * 0.15f, cy - s * 0.05f)
                    lineTo(cx + s * 0.22f, cy + s * 0.32f)
                    lineTo(cx + s * 0.48f, cy + s * 0.05f)
                    lineTo(cx + s * 0.78f, cy + s * 0.52f)
                }
                c.drawPath(p, stroke)
            }

            Kind.VIDEO -> {
                val body = RectF(cx - s * 0.95f, cy - s * 0.62f, cx + s * 0.35f, cy + s * 0.62f)
                c.drawRoundRect(body, s * 0.24f, s * 0.24f, fill)
                val tri = Path().apply {
                    moveTo(cx + s * 0.45f, cy - s * 0.18f)
                    lineTo(cx + s * 0.95f, cy - s * 0.48f)
                    lineTo(cx + s * 0.95f, cy + s * 0.48f)
                    lineTo(cx + s * 0.45f, cy + s * 0.18f)
                    close()
                }
                c.drawPath(tri, fill)
            }

            Kind.AUDIO -> {
                c.drawCircle(cx - s * 0.28f, cy + s * 0.48f, s * 0.32f, fill)
                c.drawLine(cx + s * 0.02f, cy + s * 0.45f, cx + s * 0.02f, cy - s * 0.78f, stroke)
                c.drawLine(cx + s * 0.02f, cy - s * 0.78f, cx + s * 0.62f, cy - s * 0.48f, stroke)
            }

            Kind.ZIP -> {
                val r = RectF(cx - s * 0.75f, cy - s * 0.95f, cx + s * 0.75f, cy + s * 0.95f)
                c.drawRoundRect(r, s * 0.22f, s * 0.22f, stroke)
                for (i in -2..1) {
                    val y = cy + i * s * 0.34f
                    val dx = if (i % 2 == 0) -s * 0.18f else s * 0.02f
                    c.drawLine(cx + dx, y, cx + dx + s * 0.2f, y, stroke)
                }
                val tab = RectF(cx - s * 0.22f, cy + s * 0.28f, cx + s * 0.22f, cy + s * 0.68f)
                c.drawRoundRect(tab, s * 0.1f, s * 0.1f, fill)
            }

            Kind.APK -> {
                val head = RectF(cx - s * 0.72f, cy - s * 0.35f, cx + s * 0.72f, cy + s * 0.95f)
                c.drawArc(head, 180f, 180f, true, fill)
                c.drawLine(cx - s * 0.45f, cy - s * 0.35f, cx - s * 0.68f, cy - s * 0.75f, stroke)
                c.drawLine(cx + s * 0.45f, cy - s * 0.35f, cx + s * 0.68f, cy - s * 0.75f, stroke)
                val eyeP = Paint(fill).apply { color = Color.parseColor("#22C55E") }
                c.drawCircle(cx - s * 0.28f, cy - s * 0.05f, s * 0.09f, eyeP)
                c.drawCircle(cx + s * 0.28f, cy - s * 0.05f, s * 0.09f, eyeP)
            }

            Kind.DOWNLOAD -> {
                c.drawLine(cx, cy - s * 0.8f, cx, cy + s * 0.35f, stroke)
                c.drawLine(cx - s * 0.42f, cy - s * 0.02f, cx, cy + s * 0.42f, stroke)
                c.drawLine(cx + s * 0.42f, cy - s * 0.02f, cx, cy + s * 0.42f, stroke)
                val tray = Path().apply {
                    moveTo(cx - s * 0.82f, cy + s * 0.32f)
                    lineTo(cx - s * 0.82f, cy + s * 0.78f)
                    lineTo(cx + s * 0.82f, cy + s * 0.78f)
                    lineTo(cx + s * 0.82f, cy + s * 0.32f)
                }
                c.drawPath(tray, stroke)
            }

            Kind.PHONE -> {
                val r = RectF(cx - s * 0.56f, cy - s * 0.92f, cx + s * 0.56f, cy + s * 0.92f)
                c.drawRoundRect(r, s * 0.22f, s * 0.22f, stroke)
                c.drawLine(cx - s * 0.22f, cy + s * 0.62f, cx + s * 0.22f, cy + s * 0.62f, stroke)
            }

            Kind.GALLERY, Kind.CAMERA -> {
                val body = RectF(cx - s * 0.92f, cy - s * 0.55f, cx + s * 0.92f, cy + s * 0.75f)
                if (filled) {
                    c.drawRoundRect(body, s * 0.24f, s * 0.24f, fill)
                    val top = RectF(cx - s * 0.38f, cy - s * 0.82f, cx + s * 0.38f, cy - s * 0.45f)
                    c.drawRoundRect(top, s * 0.14f, s * 0.14f, fill)
                    val lensP = Paint(fill).apply { color = Color.parseColor("#64748B") }
                    c.drawCircle(cx, cy + s * 0.1f, s * 0.32f, lensP)
                } else {
                    c.drawRoundRect(body, s * 0.22f, s * 0.22f, stroke)
                    c.drawCircle(cx, cy + s * 0.1f, s * 0.32f, stroke)
                }
            }

            Kind.SCREENSHOT -> {
                val p = Path().apply {
                    moveTo(cx - s * 0.85f, cy - s * 0.35f); lineTo(cx - s * 0.85f, cy - s * 0.85f); lineTo(cx - s * 0.35f, cy - s * 0.85f)
                    moveTo(cx + s * 0.35f, cy - s * 0.85f); lineTo(cx + s * 0.85f, cy - s * 0.85f); lineTo(cx + s * 0.85f, cy - s * 0.35f)
                    moveTo(cx - s * 0.85f, cy + s * 0.35f); lineTo(cx - s * 0.85f, cy + s * 0.85f); lineTo(cx - s * 0.35f, cy + s * 0.85f)
                    moveTo(cx + s * 0.35f, cy + s * 0.85f); lineTo(cx + s * 0.85f, cy + s * 0.85f); lineTo(cx + s * 0.85f, cy + s * 0.35f)
                }
                c.drawPath(p, stroke)
                c.drawCircle(cx, cy, s * 0.22f, fill)
            }

            Kind.RECORDER -> {
                val heights = floatArrayOf(0.32f, 0.72f, 0.95f, 0.58f, 0.32f)
                for (i in heights.indices) {
                    val x = cx + (i - 2) * s * 0.42f
                    val h = s * heights[i]
                    c.drawLine(x, cy - h, x, cy + h, stroke)
                }
            }

            Kind.QQ -> {
                val body = RectF(cx - s * 0.72f, cy - s * 0.78f, cx + s * 0.72f, cy + s * 0.72f)
                c.drawOval(body, fill)
                val eye = Paint(fill).apply { color = Color.parseColor("#0EA5E9") }
                c.drawCircle(cx - s * 0.24f, cy - s * 0.15f, s * 0.12f, eye)
                c.drawCircle(cx + s * 0.24f, cy - s * 0.15f, s * 0.12f, eye)
            }

            Kind.WECHAT -> {
                c.drawCircle(cx - s * 0.22f, cy - s * 0.16f, s * 0.52f, fill)
                c.drawCircle(cx + s * 0.28f, cy + s * 0.24f, s * 0.42f, fill)
            }

            Kind.NAV_RECENT -> {
                c.drawCircle(cx, cy, s * 0.85f, stroke)
                c.drawLine(cx, cy, cx, cy - s * 0.46f, stroke)
                c.drawLine(cx, cy, cx + s * 0.38f, cy + s * 0.22f, stroke)
            }

            Kind.NAV_BROWSE, Kind.ITEM_DIR -> {
                val p = Path().apply {
                    moveTo(cx - s * 0.88f, cy - s * 0.65f)
                    lineTo(cx - s * 0.22f, cy - s * 0.65f)
                    lineTo(cx, cy - s * 0.42f)
                    lineTo(cx + s * 0.88f, cy - s * 0.42f)
                    lineTo(cx + s * 0.88f, cy + s * 0.72f)
                    lineTo(cx - s * 0.88f, cy + s * 0.72f)
                    close()
                }
                c.drawPath(p, if (filled) fill else stroke)
            }

            Kind.NAV_SEARCH -> {
                c.drawCircle(cx - s * 0.16f, cy - s * 0.16f, s * 0.58f, stroke)
                c.drawLine(cx + s * 0.26f, cy + s * 0.26f, cx + s * 0.78f, cy + s * 0.78f, stroke)
            }

            Kind.ITEM_FILE -> {
                val r = RectF(cx - s * 0.68f, cy - s * 0.85f, cx + s * 0.68f, cy + s * 0.85f)
                c.drawRoundRect(r, s * 0.18f, s * 0.18f, stroke)
                c.drawLine(cx - s * 0.34f, cy - s * 0.22f, cx + s * 0.34f, cy - s * 0.22f, stroke)
                c.drawLine(cx - s * 0.34f, cy + s * 0.18f, cx + s * 0.22f, cy + s * 0.18f, stroke)
            }

            Kind.LOGO -> {
                // PocketFS Drive + Sync Arrow
                val r = RectF(cx - s * 0.85f, cy - s * 0.65f, cx + s * 0.85f, cy + s * 0.65f)
                c.drawRoundRect(r, s * 0.28f, s * 0.28f, stroke)
                c.drawLine(cx - s * 0.42f, cy - s * 0.12f, cx + s * 0.42f, cy - s * 0.12f, stroke)
                c.drawLine(cx + s * 0.18f, cy - s * 0.36f, cx + s * 0.42f, cy - s * 0.12f, stroke)
                c.drawLine(cx - s * 0.42f, cy + s * 0.22f, cx + s * 0.42f, cy + s * 0.22f, stroke)
                c.drawLine(cx - s * 0.42f, cy + s * 0.22f, cx - s * 0.18f, cy + s * 0.46f, stroke)
            }
        }
    }
}
