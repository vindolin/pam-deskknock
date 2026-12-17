package dev.deskknock.app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Intent
import android.content.pm.ServiceInfo
import android.graphics.drawable.Icon
import android.os.Build
import android.os.IBinder
import android.os.PowerManager

/**
 * Foreground listener service. Keeps the CPU awake and the UDP server/sensor
 * registration alive while the phone is locked on the desk.
 */
class DeskKnockService : Service() {
    private var server: ChallengeServer? = null
    private var wakeLock: PowerManager.WakeLock? = null

    override fun onCreate() {
        super.onCreate()
        createNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                setAutoStart(false)
                stopServer()
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
                return START_NOT_STICKY
            }
            else -> startServer()
        }
        return START_STICKY
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onDestroy() {
        stopServer()
        super.onDestroy()
    }

    private fun startServer() {
        if (server != null) return
        if (!ChallengeServer.hasPairedHost(this)) {
            lastStatus = "Not paired - pair with Linux first"
            postForegroundNotification(lastStatus)
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            return
        }
        setAutoStart(true)
        lastStatus = "Starting listener..."
        postForegroundNotification(lastStatus)
        running = true

        val pm = getSystemService(PowerManager::class.java)
        val lock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "deskknock:listener")
        lock.setReferenceCounted(false)
        lock.acquire()
        wakeLock = lock

        val srv = ChallengeServer(this, Protocol.DEFAULT_PORT) { status ->
            updateStatus(status)
        }
        server = srv
        srv.start()
    }

    private fun setAutoStart(enabled: Boolean) {
        getSharedPreferences(BootReceiver.PREFS_NAME, MODE_PRIVATE)
            .edit()
            .putBoolean(BootReceiver.KEY_AUTO_START, enabled)
            .apply()
    }

    private fun stopServer() {
        server?.stop()
        server = null
        running = false
        lastStatus = "Stopped"
        wakeLock?.let { if (it.isHeld) it.release() }
        wakeLock = null
    }

    private fun updateStatus(status: String) {
        lastStatus = status
        val nm = getSystemService(NotificationManager::class.java)
        nm.notify(NOTIF_ID, buildNotification(status))
    }

    private fun postForegroundNotification(status: String) {
        val notification = buildNotification(status)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            startForeground(NOTIF_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE)
        } else {
            startForeground(NOTIF_ID, notification)
        }
    }

    private fun createNotificationChannel() {
        val nm = getSystemService(NotificationManager::class.java)
        val channel = NotificationChannel(
            CHANNEL_ID,
            "DeskKnock listener",
            NotificationManager.IMPORTANCE_LOW,
        ).apply {
            description = "Shows whether DeskKnock is listening for unlock challenges"
            setShowBadge(false)
        }
        nm.createNotificationChannel(channel)
    }

    private fun buildNotification(status: String): Notification {
        val flags = PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        val contentIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            flags,
        )
        val stopIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, DeskKnockService::class.java).setAction(ACTION_STOP),
            flags,
        )
        val stopAction = Notification.Action.Builder(
            Icon.createWithResource(this, android.R.drawable.ic_menu_close_clear_cancel),
            "Stop",
            stopIntent,
        ).build()
        return Notification.Builder(this, CHANNEL_ID)
            .setContentTitle("DeskKnock")
            .setContentText(status)
            .setSmallIcon(R.drawable.ic_notification)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setContentIntent(contentIntent)
            .addAction(stopAction)
            .build()
    }

    companion object {
        const val ACTION_START = "dev.deskknock.app.action.START"
        const val ACTION_STOP = "dev.deskknock.app.action.STOP"
        private const val CHANNEL_ID = "deskknock_listener"
        private const val NOTIF_ID = 1

        @Volatile
        var running: Boolean = false

        @Volatile
        var lastStatus: String = "Stopped"
    }
}
