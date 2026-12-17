package dev.deskknock.app

import android.os.SystemClock

/** Lightweight cross-thread event state for cosmetic UI feedback. */
object DeskKnockEvents {
    @Volatile
    var impactSeq: Long = 0L
        private set

    @Volatile
    var lastImpactMs: Long = 0L
        private set

    fun pulse() {
        lastImpactMs = SystemClock.elapsedRealtime()
        impactSeq++
    }
}
