package dev.deskknock.app

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.exp
import kotlin.math.sin

class TapDetectorTest {
    private fun synthesize(
        tapsMs: IntArray,
        durationMs: Int,
        sampleMs: Int = 5,
        noiseAmp: Double = 0.004,
        withDecay: Boolean = true,
    ): IntArray {
        val detector = TapDetector()
        for (t in 0..durationMs step sampleMs) {
            var z = noiseAmp * sin(2.0 * PI * 3.0 * t / 1000.0)
            for (tap in tapsMs) {
                val dt = t - tap
                if (dt in 0..40) {
                    z += 1.2 * exp(-dt / 12.0) * cos(2.0 * PI * 40.0 * dt / 1000.0)
                }
            }
            if (!withDecay) {
                // unused variant kept for readability of test signals
                z = 0.004 * sin(2.0 * PI * 3.0 * t / 1000.0)
            }
            detector.onSample(t.toLong() * 1_000_000L, z.toFloat())
        }
        detector.flush()
        return detector.deltasMs()
    }

    @Test
    fun detectsFourTapsWithinTolerance() {
        val deltas = synthesize(intArrayOf(100, 300, 520, 760), 1100)
        assertEquals(4, deltas.size)
        val expected = intArrayOf(0, 200, 420, 660)
        // Compare intervals with the same tolerance as the Linux matcher.
        for (i in 1 until deltas.size) {
            val got = deltas[i] - deltas[i - 1]
            val want = expected[i] - expected[i - 1]
            assertTrue("interval $i: $got vs $want", kotlin.math.abs(got - want) <= 15)
        }
    }

    @Test
    fun quietSignalProducesNoTaps() {
        assertTrue(synthesize(intArrayOf(), 1000).isEmpty())
    }

    @Test
    fun refractoryMergesNearbyImpulses() {
        assertEquals(1, synthesize(intArrayOf(100, 140), 400).size)
    }

    @Test
    fun capturesTapAtWindowEnd() {
        assertArrayEquals(intArrayOf(0), synthesize(intArrayOf(400), 420))
    }

    @Test
    fun tapAboveRollingNoiseFloorIsDetected() {
        val detector = TapDetector()
        for (t in 0..500 step 5) {
            var z = 0.02 * sin(2.0 * PI * 11.0 * t / 1000.0)
            if (t in 200..230) {
                z += 1.0 * exp(-(t - 200) / 10.0) * cos(2.0 * PI * 40.0 * (t - 200) / 1000.0)
            }
            detector.onSample(t.toLong() * 1_000_000L, z.toFloat())
        }
        detector.flush()
        assertEquals(1, detector.deltasMs().size)
    }

    @Test
    fun resetClearsState() {
        val detector = TapDetector()
        detector.onSample(0L, 0f)
        detector.onSample(10_000_000L, 1.0f)
        detector.onSample(50_000_000L, 0f)
        detector.flush()
        assertEquals(1, detector.deltasMs().size)
        detector.reset()
        assertEquals(0, detector.deltasMs().size)
    }
}
