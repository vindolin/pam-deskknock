package dev.deskknock.app

import kotlin.math.abs
import kotlin.math.exp
import kotlin.math.sqrt

/**
 * Impact detector for the 400 Hz raw accelerometer stream.
 *
 * The desk/phone rings strongly after each tap, so simple threshold or peak
 * detectors emit many ring peaks per tap. Instead we:
 *  1. High-pass the raw Z acceleration with a slow gravity-tracking EMA
 *     (tau = 100 ms) to isolate the dynamic acceleration.
 *  2. Find local extrema of |residual| above an impact floor.
 *  3. Apply non-maximum suppression with a ~130 ms window, keeping the
 *     strongest impact per tap and rejecting secondary bounces/ring peaks.
 *  4. Backdate each retained impact to the start of its burst (first sample in
 *     the preceding 40 ms exceeding 30% of the peak), which is stable against
 *     which ringing half-cycle happens to be largest.
 */
class RawImpactDetector(
    private val highPassTauNs: Double = 100_000_000.0,
    private val impactFloorMps2: Double = 0.8,
    private val suppressionNs: Long = 130_000_000L,
    private val onsetBackNs: Long = 40_000_000L,
    private val onsetFraction: Double = 0.3,
    private val maxTaps: Int = Protocol.MAX_TAPS,
) {
    private val timestampsNs = ArrayList<Long>(2048)
    private val xValues = ArrayList<Float>(2048)
    private val yValues = ArrayList<Float>(2048)
    private val zValues = ArrayList<Float>(2048)

    fun reset() {
        timestampsNs.clear()
        xValues.clear()
        yValues.clear()
        zValues.clear()
    }

    /** Single-axis convenience overload (kept for tests/backward compatibility). */
    fun addSample(timestampNs: Long, z: Float) {
        addSample(timestampNs, 0f, 0f, z)
    }

    fun addSample(timestampNs: Long, x: Float, y: Float, z: Float) {
        if (!x.isFinite() || !y.isFinite() || !z.isFinite()) return
        if (timestampsNs.size >= 8192) return
        timestampsNs.add(timestampNs)
        xValues.add(x)
        yValues.add(y)
        zValues.add(z)
    }

    private data class Candidate(val index: Int, val amplitude: Double)

    fun detectDeltasMs(): IntArray {
        val n = timestampsNs.size
        if (n < 5) return IntArray(0)

        val residual = DoubleArray(n)
        var gx = xValues[0].toDouble()
        var gy = yValues[0].toDouble()
        var gz = zValues[0].toDouble()
        residual[0] = 0.0
        var previousTs = timestampsNs[0]
        for (i in 1 until n) {
            val dt = (timestampsNs[i] - previousTs).coerceIn(500_000L, 50_000_000L)
            val alpha = 1.0 - exp(-dt.toDouble() / highPassTauNs)
            val x = xValues[i].toDouble()
            val y = yValues[i].toDouble()
            val z = zValues[i].toDouble()
            val dx = x - gx
            val dy = y - gy
            val dz = z - gz
            residual[i] = sqrt(dx * dx + dy * dy + dz * dz)
            gx += alpha * dx
            gy += alpha * dy
            gz += alpha * dz
            previousTs = timestampsNs[i]
        }

        val candidates = ArrayList<Candidate>()
        for (i in 1 until n - 1) {
            val a = abs(residual[i])
            if (a >= impactFloorMps2 &&
                a >= abs(residual[i - 1]) &&
                a >= abs(residual[i + 1])
            ) {
                candidates.add(Candidate(i, a))
            }
        }
        if (candidates.isEmpty()) return IntArray(0)

        // Non-maximum suppression: strongest impact wins within each window.
        candidates.sortByDescending { it.amplitude }
        val accepted = ArrayList<Candidate>()
        for (candidate in candidates) {
            val t = timestampsNs[candidate.index]
            if (accepted.none { abs(t - timestampsNs[it.index]) < suppressionNs }) {
                accepted.add(candidate)
            }
        }
        if (accepted.isEmpty()) return IntArray(0)

        // Protocol limit: keep the strongest maxTaps impacts if there are more.
        if (accepted.size > maxTaps) {
            accepted.sortByDescending { it.amplitude }
            while (accepted.size > maxTaps) accepted.removeAt(accepted.size - 1)
        }
        accepted.sortBy { timestampsNs[it.index] }

        val onsetTimes = LongArray(accepted.size)
        for (k in accepted.indices) {
            val candidate = accepted[k]
            val peakIdx = candidate.index
            val threshold = candidate.amplitude * onsetFraction
            var onsetIdx = peakIdx
            var j = peakIdx - 1
            val minTs = timestampsNs[peakIdx] - onsetBackNs
            while (j > 0 && timestampsNs[j] >= minTs) {
                if (abs(residual[j]) >= threshold) {
                    onsetIdx = j
                }
                j--
            }
            onsetTimes[k] = timestampsNs[onsetIdx]
        }

        val first = onsetTimes[0]
        val deltas = IntArray(onsetTimes.size)
        var count = 0
        for (t in onsetTimes) {
            val delta = ((t - first + 500_000L) / 1_000_000L).toInt()
            if (delta < 0) continue
            if (count > 0 && delta <= deltas[count - 1]) continue
            deltas[count++] = delta
        }
        return deltas.copyOf(count)
    }
}
