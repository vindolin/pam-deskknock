package dev.deskknock.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import kotlin.math.PI
import kotlin.math.abs
import kotlin.math.cos
import kotlin.math.exp
import kotlin.math.sin

class RawImpactDetectorTest {
    private fun generate(tapTimesMs: IntArray, durationMs: Int, noiseAmp: Double = 0.01): IntArray {
        val detector = RawImpactDetector()
        val dt = 2.5
        val startNs = 1_000_000_000L
        var t = 0.0
        while (t <= durationMs) {
            var z = 9.81 + noiseAmp * sin(2.0 * PI * 7.0 * t / 1000.0)
            for (tap in tapTimesMs) {
                val dtMs = t - tap
                if (dtMs >= 0.0 && dtMs < 250.0) {
                    // Strong tap impact followed by a damped ring.
                    z += 4.5 * exp(-dtMs / 35.0) * cos(2.0 * PI * 22.0 * dtMs / 1000.0)
                    // Secondary smaller bounce ~85 ms later that NMS must reject.
                    val bounce = dtMs - 85.0
                    if (bounce >= 0.0) {
                        z += 1.1 * exp(-bounce / 30.0) * cos(2.0 * PI * 22.0 * bounce / 1000.0)
                    }
                }
            }
            val tsNs = startNs + (t * 1_000_000.0).toLong()
            detector.addSample(tsNs, z.toFloat())
            t += dt
        }
        return detector.detectDeltasMs()
    }

    @Test
    fun detectsImpactSequenceWithBouncesSuppressed() {
        val deltas = generate(intArrayOf(600, 770, 940, 1120), 2000)
        assertEquals(4, deltas.size)
        val expected = intArrayOf(0, 170, 340, 520)
        for (i in 1 until deltas.size) {
            val got = deltas[i] - deltas[i - 1]
            val want = expected[i] - expected[i - 1]
            assertTrue("interval $i: $got vs $want", abs(got - want) <= 15)
        }
    }

    @Test
    fun detectsImpactsWhenPhoneIsVerticalOnAStand() {
        // Gravity along Y, desk vibration arriving mostly along X/Z.
        val detector = RawImpactDetector()
        val dt = 2.5
        val startNs = 1_000_000_000L
        val taps = intArrayOf(600, 770, 940, 1120)
        var t = 0.0
        while (t <= 2000.0) {
            var x = 0.01 * sin(2.0 * PI * 7.0 * t / 1000.0)
            val y = 9.81
            var z = 0.01 * cos(2.0 * PI * 5.0 * t / 1000.0)
            for (tap in taps) {
                val dtMs = t - tap
                if (dtMs >= 0.0 && dtMs < 250.0) {
                    val impulse = 3.2 * exp(-dtMs / 35.0) *
                        cos(2.0 * PI * 22.0 * dtMs / 1000.0)
                    x += impulse * 0.7
                    z += impulse * 0.5
                }
            }
            val tsNs = startNs + (t * 1_000_000.0).toLong()
            detector.addSample(tsNs, x.toFloat(), y.toFloat(), z.toFloat())
            t += dt
        }
        val deltas = detector.detectDeltasMs()
        assertEquals(4, deltas.size)
        for (i in 1 until deltas.size) {
            assertTrue(abs((deltas[i] - deltas[i - 1]) - 170) <= 20)
        }
    }

    @Test
    fun quietSignalHasNoImpacts() {
        assertEquals(0, generate(intArrayOf(), 2500).size)
    }

    @Test
    fun lowAmplitudeNoiseIsIgnored() {
        val detector = RawImpactDetector()
        val startNs = 1_000_000_000L
        for (i in 0 until 1000) {
            val t = i * 2.5
            val z = 9.81 + 0.2 * sin(2.0 * PI * 22.0 * t / 1000.0)
            detector.addSample(startNs + i * 2_500_000L, z.toFloat())
        }
        assertEquals(0, detector.detectDeltasMs().size)
    }

    @Test
    fun resetClearsSamples() {
        val detector = RawImpactDetector()
        detector.addSample(1_000_000_000L, 9.81f)
        detector.addSample(1_002_500_000L, 12.0f)
        detector.addSample(1_005_000_000L, 9.81f)
        detector.reset()
        assertEquals(0, detector.detectDeltasMs().size)
    }
}
