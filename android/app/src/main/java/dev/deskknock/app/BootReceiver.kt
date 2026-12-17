package dev.deskknock.app

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent

/**
 * Restarts the listener after a reboot or app update, but only if the user
 * had the listener enabled (Start listening was used and Stop was not).
 */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val action = intent.action ?: return
        if (action != Intent.ACTION_BOOT_COMPLETED &&
            action != Intent.ACTION_MY_PACKAGE_REPLACED
        ) {
            return
        }
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        if (!prefs.getBoolean(KEY_AUTO_START, false)) return
        if (!ChallengeServer.hasPairedHost(context)) return
        val serviceIntent = Intent(context, DeskKnockService::class.java)
            .setAction(DeskKnockService.ACTION_START)
        context.startForegroundService(serviceIntent)
    }

    companion object {
        const val PREFS_NAME = "deskknock_prefs"
        const val KEY_AUTO_START = "auto_start"
    }
}
