package dev.deskknock.app

import kotlin.math.abs
import kotlin.math.exp
import kotlin.math.sqrt

/**
 * Detects desk taps from Z-axis linear acceleration samples.
 *
 * Real desks/phones ring after a tap, so peak amplitude alone cannot separate
 * consecutive taps from ring peaks. Instead we track a short-time RMS energy
 * envelope (15 ms) against a slow adaptive envelope:
 *
 *  - A tap is detected when the short RMS exceeds
 *    max(minThreshold, slowEnvelope * ratio) and the refractory period has
 *    elapsed.
 *  - The slow envelope rises quickly after an onset, then decays slowly so it
 *    follows ring decay without re-triggering on ringing peaks.
 *  - The onset timestamp is used (not the later peak), which better matches
 *    the Linux keydown timestamp.
 *  - Deltas are milliseconds relative to the first tap, rounded to nearest ms.
 */
class TapDetector(
    private val minThreshold: Float = 0.03f,
    private val ratio: Float = 1.5f,
    private val tauUpNs: Double = 22_000_000.0,
    private val tauDownNs: Double = 47_500_000.0,
    private val refractoryNs: Long = 140_000_000L,
    private val windowSamples: Int = 3,
    private val onTap: (() -> Unit)? = null,
) {
    private var slow = 0.0
    private var lastEmitNs = Long.MIN_VALUE
    private var lastSampleNs = 0L
    private var haveLastSample = false
    private val energyWindow = DoubleArray(windowSamples)
    private var windowPos = 0
    private var windowCount = 0
    private val tapTimestampsNs = ArrayList<Long>()

    /** Diagnostics. */
    var maxAbsZ: Float = 0f
        private set
    val eventPeaksAbs = ArrayList<Float>()
    val eventPeaksTsNs = ArrayList<Long>()

    val currentNoiseFloor: Float
        get() = slow.toFloat()

    val currentThreshold: Float
        get() = maxOf(minThreshold, (slow * ratio).toFloat())

    fun reset() {
        slow = 0.0
        lastEmitNs = Long.MIN_VALUE
        lastSampleNs = 0L
        haveLastSample = false
        energyWindow.fill(0.0)
        windowPos = 0
        windowCount = 0
        tapTimestampsNs.clear()
        maxAbsZ = 0f
        eventPeaksAbs.clear()
        eventPeaksTsNs.clear()
    }

    private fun refractoryClear(timestampNs: Long): Boolean =
        lastEmitNs == Long.MIN_VALUE || timestampNs - lastEmitNs >= refractoryNs

    fun onSample(timestampNs: Long, z: Float) {
        onSample(timestampNs, 0f, 0f, z)
    }

    fun onSample(timestampNs: Long, x: Float, y: Float, z: Float) {
        if (!x.isFinite() || !y.isFinite() || !z.isFinite()) return
        val magnitude = sqrt(x.toDouble() * x + y.toDouble() * y + z.toDouble() * z).toFloat()
        val a = abs(magnitude)
        if (a > maxAbsZ) maxAbsZ = a

        energyWindow[windowPos] = magnitude.toDouble() * magnitude.toDouble()
        windowPos = (windowPos + 1) % windowSamples
        if (windowCount < windowSamples) windowCount++
        var sum = 0.0
        for (i in 0 until windowCount) sum += energyWindow[i]
        val rms = sqrt(sum / windowCount)

        var dtNs = 5_000_000L
        if (haveLastSample) {
            val d = timestampNs - lastSampleNs
            if (d > 0) dtNs = d.coerceIn(1_000_000L, 50_000_000L)
        }
        lastSampleNs = timestampNs
        haveLastSample = true

        if (refractoryClear(timestampNs)) {
            val threshold = maxOf(minThreshold.toDouble(), slow * ratio)
            if (rms > threshold) {
                tapTimestampsNs.add(timestampNs)
                lastEmitNs = timestampNs
                eventPeaksAbs.add(rms.toFloat())
                eventPeaksTsNs.add(timestampNs)
                if (rms > slow) slow = rms
                onTap?.invoke()
                return
            }
        }

        val alpha = if (rms < slow) {
            1.0 - exp(-dtNs.toDouble() / tauDownNs)
        } else {
            1.0 - exp(-dtNs.toDouble() / tauUpNs)
        }
        slow += (rms - slow) * alpha
    }

    /** Kept for API symmetry; onset detections are emitted immediately. */
    fun flush() {}

    /** Relative millisecond deltas beginning with 0, rounded to nearest ms. */
    fun deltasMs(): IntArray {
        if (tapTimestampsNs.isEmpty()) return IntArray(0)
        val first = tapTimestampsNs[0]
        return IntArray(tapTimestampsNs.size) { i ->
            ((tapTimestampsNs[i] - first + 500_000L) / 1_000_000L).toInt()
        }
    }
}
