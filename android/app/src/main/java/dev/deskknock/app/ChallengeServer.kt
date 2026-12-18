package dev.deskknock.app

import android.content.Context
import android.hardware.Sensor
import android.hardware.SensorEvent
import android.hardware.SensorEventListener
import android.hardware.SensorManager
import android.os.Handler
import android.os.HandlerThread
import android.os.SystemClock
import android.util.Base64
import android.util.Log
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.SocketException
import java.util.ArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/**
 * UDP challenge listener + vibration capture. For each valid challenge it
 * captures Z-axis linear acceleration for the requested window, extracts
 * relative tap deltas, and replies with a Keystore-signed response packet.
 */
class ChallengeServer(
    context: Context,
    private val listenPort: Int = Protocol.DEFAULT_PORT,
    private val onStatus: (String) -> Unit,
) {
    private val appContext = context.applicationContext
    private val sensorManager =
        appContext.getSystemService(Context.SENSOR_SERVICE) as SensorManager
    private val linearAccel: Sensor? =
        sensorManager.getDefaultSensor(Sensor.TYPE_LINEAR_ACCELERATION)
    private val accelerometer: Sensor? =
        sensorManager.getDefaultSensor(Sensor.TYPE_ACCELEROMETER)
    private val sensorThread = HandlerThread("deskknock-sensor").apply { start() }
    private val sensorHandler = Handler(sensorThread.looper)

    private val running = AtomicBoolean(false)
    private val mdnsLock = Any()
    @Volatile
    private var advertiser: MdnsAdvertiser? = null
    @Volatile
    private var serverThread: Thread? = null
    @Volatile
    private var socket: DatagramSocket? = null

    private val cacheLock = Any()
    private var capturingNonceKey: String? = null
    private var cachedNonceKey: String? = null
    private var cachedPacket: ByteArray? = null
    private var cachedAtMs = 0L
    private val cacheTtlMs = 10_000L

    // Abuse limits for the unauthenticated UDP listener: bound how often a
    // LAN peer can trigger captures (each capture occupies the sensor and
    // blocks legitimate challenges until its window ends).
    private val rateLock = Any()
    private val captureTimesBySource = HashMap<String, ArrayList<Long>>()
    private val captureTimesGlobal = ArrayList<Long>()
    private var lastCaptureFinishedMs = 0L

    fun start() {
        if (!running.compareAndSet(false, true)) return
        val thread = Thread({ runLoop() }, "deskknock-udp").apply { isDaemon = true }
        serverThread = thread
        thread.start()
        Thread({ startMdnsAdvertiser() }, "deskknock-mdns").apply {
            isDaemon = true
            start()
        }
    }

    private fun startMdnsAdvertiser() {
        val key = try {
            DeskKnockCrypto.getOrCreateKey().spkiBase64
        } catch (e: Exception) {
            Log.w(TAG, "mDNS public key unavailable", e)
            return
        }
        synchronized(mdnsLock) {
            if (!running.get()) return
            val adv = MdnsAdvertiser(appContext, listenPort)
            advertiser = adv
            adv.start(key)
        }
    }

    fun stop() {
        if (!running.compareAndSet(true, false)) return
        synchronized(mdnsLock) {
            advertiser?.stop()
            advertiser = null
        }
        try {
            socket?.close()
        } catch (_: Exception) {
        }
        serverThread?.interrupt()
        try {
            serverThread?.join(1000)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
        }
        serverThread = null
        sensorThread.quitSafely()
        onStatus("Stopped")
    }

    private fun runLoop() {
        try {
            val sock = DatagramSocket(null).apply {
                reuseAddress = true
                broadcast = false
                bind(InetSocketAddress(listenPort))
            }
            socket = sock
            if (!running.get()) {
                sock.close()
                return
            }
            Log.i(TAG, "listening on UDP $listenPort")
            onStatus("Listening on UDP $listenPort")

            while (running.get()) {
                val buf = ByteArray(2048)
                val packet = DatagramPacket(buf, buf.size)
                try {
                    sock.receive(packet)
                } catch (e: SocketException) {
                    if (!running.get()) break
                    Log.w(TAG, "receive error", e)
                    continue
                }
                if (packet.length > Protocol.MAX_PACKET) {
                    Log.w(TAG, "dropping oversized packet (${packet.length} bytes)")
                    continue
                }
                val data = packet.data.copyOfRange(packet.offset, packet.offset + packet.length)
                handlePacket(sock, data, packet.address, packet.port)
            }
        } catch (e: Exception) {
            if (running.get()) {
                Log.e(TAG, "listener failed", e)
                onStatus("Listener error: ${e.message}")
            }
        } finally {
            try {
                socket?.close()
            } catch (_: Exception) {
            }
            socket = null
        }
    }

    private fun sourceAllowed(address: InetAddress): Boolean {
        val hosts = pairedHosts(appContext)
        if (hosts.isEmpty()) return false
        val host = address.hostAddress ?: return false
        return hosts.any { entry -> host.equals(entry, ignoreCase = true) }
    }

    /** Reserve a capture slot; returns false when rate-limited. */
    private fun reserveCapture(address: InetAddress): Boolean {
        val now = SystemClock.elapsedRealtime()
        val src = address.hostAddress ?: return false
        synchronized(rateLock) {
            captureTimesGlobal.removeAll { now - it > CAPTURE_BUDGET_WINDOW_MS }
            val perSource = captureTimesBySource[src]
            if (perSource != null) {
                perSource.removeAll { now - it > CAPTURE_BUDGET_WINDOW_MS }
                if (perSource.isEmpty()) captureTimesBySource.remove(src)
            }
            if (now - lastCaptureFinishedMs < MIN_CAPTURE_GAP_MS) return false
            if (captureTimesGlobal.size >= MAX_CAPTURES_GLOBAL) return false
            if ((perSource?.size ?: 0) >= MAX_CAPTURES_PER_SOURCE) return false
            captureTimesGlobal.add(now)
            captureTimesBySource.getOrPut(src) { ArrayList() }.add(now)
            return true
        }
    }

    private fun markCaptureFinished() {
        synchronized(rateLock) {
            lastCaptureFinishedMs = SystemClock.elapsedRealtime()
        }
    }

    private fun handlePacket(
        sock: DatagramSocket,
        data: ByteArray,
        address: InetAddress,
        port: Int,
    ) {
        if (!sourceAllowed(address)) {
            Log.w(TAG, "ignoring challenge from unlisted peer ${address.hostAddress}")
            return
        }
        val challenge = Protocol.parseChallenge(data)
        if (challenge == null) {
            Log.d(TAG, "ignoring malformed packet (${data.size} bytes)")
            return
        }
        val key = Base64.encodeToString(challenge.nonce, Base64.NO_WRAP)
        val now = SystemClock.elapsedRealtime()

        synchronized(cacheLock) {
            val cached = cachedPacket
            if (cached != null && cachedNonceKey == key && now - cachedAtMs <= cacheTtlMs) {
                sendPacket(sock, cached, address, port)
                Log.d(TAG, "re-sent cached reply for ${key.take(8)}...")
                return
            }
            if (capturingNonceKey != null) {
                if (capturingNonceKey == key) {
                    Log.d(TAG, "duplicate challenge during capture; ignoring")
                } else if (sourceAllowed(address)) {
                    sendError(sock, challenge.nonce, "busy", address, port)
                }
                return
            }
            if (!reserveCapture(address)) {
                Log.w(TAG, "rate-limited challenge from ${address.hostAddress}")
                sendError(sock, challenge.nonce, "rate_limited", address, port)
                onStatus("Rate limited - wait a moment")
                return
            }
            capturingNonceKey = key
        }

        try {
            if (linearAccel == null && accelerometer == null) {
                Log.w(TAG, "device has no accelerometer sensor")
                val err = Protocol.buildError(challenge.nonce, "sensor_unavailable")
                cacheReply(key, err)
                sendPacket(sock, err, address, port)
                return
            }
            onStatus("Capturing ${challenge.windowMs} ms (${key.take(8)}...)")
            val deltas = captureTaps(challenge.windowMs) ?: return
            if (deltas.size < Protocol.MIN_TAPS) {
                val err = Protocol.buildError(challenge.nonce, "too_few_taps")
                cacheReply(key, err)
                sendPacket(sock, err, address, port)
                onStatus("Too few taps (${deltas.size}); replied error")
                return
            }
            val taps = if (deltas.size > Protocol.MAX_TAPS) {
                deltas.copyOf(Protocol.MAX_TAPS)
            } else {
                deltas
            }
            val payload = Protocol.buildSignedPayload(challenge.nonce, taps)
            val signature = DeskKnockCrypto.sign(payload)
            val response = Protocol.buildResponse(challenge.nonce, taps, signature)
            cacheReply(key, response)
            sendPacket(sock, response, address, port)
            onStatus("Signed ${taps.size} taps (${key.take(8)}...)")
        } catch (e: Exception) {
            Log.e(TAG, "capture/sign failed", e)
            val err = Protocol.buildError(challenge.nonce, "internal_error")
            cacheReply(key, err)
            sendPacket(sock, err, address, port)
        } finally {
            synchronized(cacheLock) {
                if (capturingNonceKey == key) capturingNonceKey = null
            }
            markCaptureFinished()
        }
    }

    private fun captureTaps(windowMs: Int): IntArray? {
        val accel = accelerometer
        val linear = linearAccel
        val useRawAccel = accel != null
        val primary: Sensor = accel ?: linear ?: return IntArray(0)

        val rawDetector = if (useRawAccel) RawImpactDetector() else null
        val envelopeDetector = if (!useRawAccel) {
            TapDetector(onTap = { DeskKnockEvents.pulse() })
        } else {
            null
        }
        var rawGx = 0.0
        var rawGy = 0.0
        var rawGz = 0.0
        var rawHaveGravity = false
        var rawPrevTs = 0L
        var rawLastPulseNs = 0L

        val listener = object : SensorEventListener {
            override fun onSensorChanged(event: SensorEvent) {
                if (useRawAccel) {
                    if (event.sensor.type == Sensor.TYPE_ACCELEROMETER) {
                        val ax = event.values[0].toDouble()
                        val ay = event.values[1].toDouble()
                        val az = event.values[2].toDouble()
                        if (ax.isFinite() && ay.isFinite() && az.isFinite()) {
                            if (!rawHaveGravity) {
                                rawGx = ax
                                rawGy = ay
                                rawGz = az
                                rawHaveGravity = true
                                rawPrevTs = event.timestamp
                            } else {
                                val dtNs = (event.timestamp - rawPrevTs)
                                    .coerceIn(500_000L, 50_000_000L)
                                rawPrevTs = event.timestamp
                                val dx = ax - rawGx
                                val dy = ay - rawGy
                                val dz = az - rawGz
                                val residual = kotlin.math.sqrt(
                                    dx * dx + dy * dy + dz * dz,
                                )
                                val alpha = 1.0 - kotlin.math.exp(
                                    -dtNs / 100_000_000.0,
                                )
                                rawGx += alpha * dx
                                rawGy += alpha * dy
                                rawGz += alpha * dz
                                if (residual >= 0.8 &&
                                    event.timestamp - rawLastPulseNs >= 150_000_000L
                                ) {
                                    rawLastPulseNs = event.timestamp
                                    DeskKnockEvents.pulse()
                                }
                            }
                        }
                        rawDetector?.addSample(
                            event.timestamp,
                            event.values[0],
                            event.values[1],
                            event.values[2],
                        )
                    }
                } else {
                    if (event.sensor.type == Sensor.TYPE_LINEAR_ACCELERATION) {
                        synchronized(this) {
                            envelopeDetector?.onSample(
                                event.timestamp,
                                event.values[0],
                                event.values[1],
                                event.values[2],
                            )
                        }
                    }
                }
            }

            override fun onAccuracyChanged(sensor: Sensor?, accuracy: Int) {}
        }

        val periodUs = if (useRawAccel) 2500 else SensorManager.SENSOR_DELAY_FASTEST
        val registered = sensorManager.registerListener(listener, primary, periodUs, sensorHandler)
        if (!registered) {
            Log.w(TAG, "registerListener failed")
            return IntArray(0)
        }

        var interrupted = false
        try {
            Thread.sleep(windowMs.toLong())
        } catch (_: InterruptedException) {
            interrupted = true
        } finally {
            sensorManager.unregisterListener(listener)
        }
        if (interrupted) {
            Thread.currentThread().interrupt()
            return null
        }

        // Drain already-queued sensor callbacks before reading the detectors.
        val drained = CountDownLatch(1)
        sensorHandler.post { drained.countDown() }
        try {
            drained.await(200, TimeUnit.MILLISECONDS)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            return null
        }

        val deltas: IntArray = if (useRawAccel) {
            rawDetector?.detectDeltasMs() ?: IntArray(0)
        } else {
            synchronized(listener) {
                envelopeDetector?.flush()
                envelopeDetector?.deltasMs() ?: IntArray(0)
            }
        }
        Log.d(
            TAG,
            "capture(${if (useRawAccel) "raw400" else "linear"}): ${deltas.size} taps, " +
                "deltas=[${deltas.joinToString(",")}]",
        )
        return deltas
    }

    private fun cacheReply(key: String, packet: ByteArray) {
        synchronized(cacheLock) {
            cachedNonceKey = key
            cachedPacket = packet
            cachedAtMs = SystemClock.elapsedRealtime()
        }
    }

    private fun sendError(
        sock: DatagramSocket,
        nonce: ByteArray,
        code: String,
        address: InetAddress,
        port: Int,
    ) {
        sendPacket(sock, Protocol.buildError(nonce, code), address, port)
    }

    private fun sendPacket(
        sock: DatagramSocket,
        packet: ByteArray,
        address: InetAddress,
        port: Int,
    ) {
        try {
            sock.send(DatagramPacket(packet, packet.size, address, port))
        } catch (e: Exception) {
            Log.w(TAG, "send failed: ${e.message}")
        }
    }

    companion object {
        private const val TAG = "DeskKnockServer"
        const val PREFS_NAME = "deskknock_prefs"
        const val KEY_ALLOWED_LINUX_IP = "allowed_linux_ip"

        fun pairedHosts(context: Context): List<String> {
            val prefs = context.applicationContext.getSharedPreferences(
                PREFS_NAME,
                Context.MODE_PRIVATE,
            )
            return prefs.getString(KEY_ALLOWED_LINUX_IP, "")
                ?.split(',', ' ', '\t', '\n', '\r')
                ?.map { it.trim() }
                ?.filter { it.isNotEmpty() }
                ?: emptyList()
        }

        fun hasPairedHost(context: Context): Boolean =
            pairedHosts(context).isNotEmpty()

        private const val MAX_CAPTURES_PER_SOURCE = 6
        private const val MAX_CAPTURES_GLOBAL = 12
        private const val CAPTURE_BUDGET_WINDOW_MS = 60_000L
        private const val MIN_CAPTURE_GAP_MS = 500L
    }
}
