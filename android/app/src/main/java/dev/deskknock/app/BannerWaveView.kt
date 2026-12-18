package dev.deskknock.app

import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Canvas
import android.graphics.Paint
import android.graphics.RectF
import android.os.SystemClock
import android.view.View
import kotlin.math.PI
import kotlin.math.min
import kotlin.math.roundToInt
import kotlin.math.sin

/**
 * Draws the DeskKnock banner in nine character strips taken from the guides in
 * scratchpad/banner2.psd and ripples them left-to-right when desk impacts arrive.
 */
class BannerWaveView(context: Context) : View(context) {
    private val banner: Bitmap = BitmapFactory.decodeResource(
        context.resources,
        R.drawable.banner,
        BitmapFactory.Options().apply { inScaled = false },
    )
    private val paint = Paint(Paint.ANTI_ALIAS_FLAG or Paint.FILTER_BITMAP_FLAG)
    private val waveStarts = ArrayList<Long>()
    private val density = context.resources.displayMetrics.density
    private val amplitudePx = 8f * density
    private val ambientAmplitudePx = 3f * density
    private val maxLiftPx = 16f * density
    private var ambientActive = false
    private var ambientStartMs = 0L

    fun knock() {
        val now = SystemClock.uptimeMillis()
        waveStarts.removeAll { now - it >= WAVE_TOTAL_MS }
        waveStarts.add(now)
        while (waveStarts.size > MAX_CONCURRENT_WAVES) waveStarts.removeAt(0)
        invalidate()
    }

    fun clearWaves() {
        if (waveStarts.isNotEmpty()) {
            waveStarts.clear()
            invalidate()
        }
    }

    fun setAmbientActive(active: Boolean) {
        if (ambientActive == active) return
        ambientActive = active
        if (active) ambientStartMs = SystemClock.uptimeMillis()
        invalidate()
    }

    override fun onMeasure(widthMeasureSpec: Int, heightMeasureSpec: Int) {
        val widthMode = MeasureSpec.getMode(widthMeasureSpec)
        val measuredWidth = MeasureSpec.getSize(widthMeasureSpec)
        val horizontalPadding = paddingLeft + paddingRight
        val desiredWidth = if (widthMode == MeasureSpec.UNSPECIFIED) {
            banner.width + horizontalPadding
        } else {
            measuredWidth
        }
        val contentWidth = (desiredWidth - horizontalPadding).coerceAtLeast(1).toFloat()
        val contentHeight = contentWidth * banner.height / banner.width
        val desiredHeight = (contentHeight + paddingTop + paddingBottom).roundToInt()
        setMeasuredDimension(
            resolveSize(desiredWidth, widthMeasureSpec),
            resolveSize(desiredHeight, heightMeasureSpec),
        )
    }

    override fun onDraw(canvas: Canvas) {
        if (banner.isRecycled || banner.width <= 0) return
        val now = SystemClock.uptimeMillis()
        while (waveStarts.isNotEmpty() && now - waveStarts.first() >= WAVE_TOTAL_MS) {
            waveStarts.removeAt(0)
        }
        val offsets = FloatArray(CHAR_COUNT)
        if (ambientActive) {
            val t = (now - ambientStartMs) / 1000f
            for (i in 0 until CHAR_COUNT) {
                val phase = 2f * PI.toFloat() * t / AMBIENT_PERIOD_S - i * AMBIENT_PHASE
                offsets[i] += ambientAmplitudePx * sin(phase)
            }
        }
        if (waveStarts.isNotEmpty()) {
            for (start in waveStarts) {
                val elapsed = (now - start).toFloat()
                for (i in 0 until CHAR_COUNT) {
                    val local = (elapsed - i * STAGGER_MS) / PULSE_MS
                    if (local > 0f && local < 1f) {
                        val hump = sin(local * PI).toFloat()
                        offsets[i] -= amplitudePx * hump
                    }
                }
            }
        }
        for (i in offsets.indices) {
            offsets[i] = offsets[i].coerceIn(-maxLiftPx, ambientAmplitudePx)
        }

        val availWidth = (width - paddingLeft - paddingRight).coerceAtLeast(1).toFloat()
        val availHeight = (height - paddingTop - paddingBottom).coerceAtLeast(1).toFloat()
        val scale = min(availWidth / banner.width, availHeight / banner.height)
        val drawWidth = banner.width * scale
        val drawHeight = banner.height * scale
        val left = paddingLeft + (availWidth - drawWidth) / 2f
        val top = paddingTop + (availHeight - drawHeight) / 2f
        val fullRect = RectF(left, top, left + drawWidth, top + drawHeight)
        val guideScale = banner.width / GUIDE_WIDTH

        for (i in 0 until CHAR_COUNT) {
            val x0 = left + drawWidth * (GUIDE_BOUNDS[i] * guideScale) / banner.width
            val x1 = left + drawWidth * (GUIDE_BOUNDS[i + 1] * guideScale) / banner.width
            canvas.save()
            canvas.clipRect(x0, 0f, x1, height.toFloat())
            canvas.translate(0f, offsets[i])
            canvas.drawBitmap(banner, null, fullRect, paint)
            canvas.restore()
        }

        if (ambientActive || waveStarts.isNotEmpty()) {
            postInvalidateOnAnimation()
        }
    }

    companion object {
        private const val GUIDE_WIDTH = 630f
        // Vertical guides from scratchpad/banner2.psd (x/32 px), plus edges.
        private val GUIDE_BOUNDS = intArrayOf(0, 70, 134, 202, 273, 343, 418, 488, 556, 630)
        private const val CHAR_COUNT = 9
        private const val PULSE_MS = 250f
        private const val STAGGER_MS = 27f
        private const val WAVE_TOTAL_MS = 480L
        private const val MAX_CONCURRENT_WAVES = 4
        private const val AMBIENT_PERIOD_S = 1.9f
        private const val AMBIENT_PHASE = 0.55f
    }
}
