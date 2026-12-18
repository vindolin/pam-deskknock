package dev.deskknock.app

import android.content.Context
import android.hardware.Sensor
import android.hardware.SensorEvent
import android.hardware.SensorEventListener
import android.hardware.SensorManager
import android.os.Handler
import android.os.HandlerThread
import android.os.Looper
import kotlin.math.exp
import kotlin.math.sqrt

/**
 * Watches the accelerometer while the GUI is open so the banner can react to
 * desk vibrations even outside a login challenge. Mirrors the impact threshold
 * and gravity tracking used by the capture path.
 */
class BannerVibrationMonitor(
    context: Context,
    private val onVibration: () -> Unit,
) : SensorEventListener {
    private val sensorManager = context.getSystemService(Context.SENSOR_SERVICE) as SensorManager
    private val accelerometer = sensorManager.getDefaultSensor(Sensor.TYPE_ACCELEROMETER)
    private val linearAcceleration =
        sensorManager.getDefaultSensor(Sensor.TYPE_LINEAR_ACCELERATION)
    private val mainHandler = Handler(Looper.getMainLooper())
    private val dispatch = Runnable { onVibration() }

    private var sensorThread: HandlerThread? = null
    private var sensorHandler: Handler? = null
    private var haveGravity = false
    private var gravityX = 0.0
    private var gravityY = 0.0
    private var gravityZ = 0.0
    private var previousTimestampNs = 0L
    private var lastPulseNs = 0L

    fun start() {
        if (sensorThread != null) return
        val sensor = accelerometer ?: linearAcceleration ?: return
        haveGravity = false
        previousTimestampNs = 0L
        lastPulseNs = 0L
        val thread = HandlerThread("banner-vibration").also { it.start() }
        val handler = Handler(thread.looper)
        val rateUs = if (accelerometer != null) 5_000 else SensorManager.SENSOR_DELAY_FASTEST
        if (!sensorManager.registerListener(this, sensor, rateUs, handler)) {
            thread.quitSafely()
            return
        }
        sensorThread = thread
        sensorHandler = handler
    }

    fun stop() {
        mainHandler.removeCallbacks(dispatch)
        sensorManager.unregisterListener(this)
        sensorThread?.quitSafely()
        sensorThread = null
        sensorHandler = null
    }

    override fun onSensorChanged(event: SensorEvent) {
        if (event.sensor.type == Sensor.TYPE_ACCELEROMETER) {
            val ax = event.values[0].toDouble()
            val ay = event.values[1].toDouble()
            val az = event.values[2].toDouble()
            if (!ax.isFinite() || !ay.isFinite() || !az.isFinite()) return
            if (!haveGravity) {
                gravityX = ax
                gravityY = ay
                gravityZ = az
                haveGravity = true
                previousTimestampNs = event.timestamp
                return
            }
            val dtNs = (event.timestamp - previousTimestampNs).coerceIn(500_000L, 50_000_000L)
            previousTimestampNs = event.timestamp
            val dx = ax - gravityX
            val dy = ay - gravityY
            val dz = az - gravityZ
            val residual = sqrt(dx * dx + dy * dy + dz * dz)
            val alpha = 1.0 - exp(-dtNs / 100_000_000.0)
            gravityX += alpha * dx
            gravityY += alpha * dy
            gravityZ += alpha * dz
            if (residual >= VIBRATION_THRESHOLD &&
                event.timestamp - lastPulseNs >= PULSE_COOLDOWN_NS
            ) {
                lastPulseNs = event.timestamp
                mainHandler.post(dispatch)
            }
        } else if (event.sensor.type == Sensor.TYPE_LINEAR_ACCELERATION) {
            val x = event.values[0].toDouble()
            val y = event.values[1].toDouble()
            val z = event.values[2].toDouble()
            if (!x.isFinite() || !y.isFinite() || !z.isFinite()) return
            val magnitude = sqrt(x * x + y * y + z * z)
            if (magnitude >= VIBRATION_THRESHOLD &&
                event.timestamp - lastPulseNs >= PULSE_COOLDOWN_NS
            ) {
                lastPulseNs = event.timestamp
                mainHandler.post(dispatch)
            }
        }
    }

    override fun onAccuracyChanged(sensor: Sensor?, accuracy: Int) {}

    companion object {
        private const val VIBRATION_THRESHOLD = 0.8
        private const val PULSE_COOLDOWN_NS = 150_000_000L
    }
}
