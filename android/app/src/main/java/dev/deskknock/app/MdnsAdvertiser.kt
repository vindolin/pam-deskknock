package dev.deskknock.app

import android.content.Context
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.net.wifi.WifiManager
import android.os.Build
import android.util.Log

/**
 * Advertises the DeskKnock listener over mDNS/DNS-SD as _deskknock._udp so the
 * Linux setup wizard can discover the phone's address and public key.
 */
class MdnsAdvertiser(context: Context, private val listenPort: Int) {
    private val appContext = context.applicationContext
    private val nsd = appContext.getSystemService(Context.NSD_SERVICE) as NsdManager
    private var listener: NsdManager.RegistrationListener? = null
    private var multicastLock: WifiManager.MulticastLock? = null
    private var registered = false
    private var serviceName = "DeskKnock"

    fun start(publicKeyB64: String) {
        stop()
        try {
            val wifi = appContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
            multicastLock = wifi?.createMulticastLock("deskknock-mdns")?.apply {
                setReferenceCounted(false)
                acquire()
            }
        } catch (e: Exception) {
            Log.w(TAG, "multicast lock unavailable", e)
        }
        val info = NsdServiceInfo().apply {
            serviceName = this@MdnsAdvertiser.serviceName
            serviceType = "_deskknock._udp"
            port = listenPort
            setAttribute("v", "1")
            setAttribute("pub", publicKeyB64)
            setAttribute("model", Build.MODEL ?: "Android")
        }
        val l = object : NsdManager.RegistrationListener {
            override fun onServiceRegistered(info: NsdServiceInfo) {
                serviceName = info.serviceName
                Log.i(TAG, "mDNS registered: $serviceName")
            }

            override fun onRegistrationFailed(info: NsdServiceInfo, errorCode: Int) {
                Log.w(TAG, "mDNS registration failed: $errorCode")
                registered = false
                releaseLock()
            }

            override fun onServiceUnregistered(info: NsdServiceInfo) {
                Log.i(TAG, "mDNS unregistered")
            }

            override fun onUnregistrationFailed(info: NsdServiceInfo, errorCode: Int) {
                Log.w(TAG, "mDNS unregistration failed: $errorCode")
            }
        }
        listener = l
        try {
            nsd.registerService(info, NsdManager.PROTOCOL_DNS_SD, l)
            registered = true
        } catch (e: Exception) {
            Log.w(TAG, "mDNS register failed", e)
            listener = null
            releaseLock()
        }
    }

    fun stop() {
        if (registered) {
            listener?.let {
                try {
                    nsd.unregisterService(it)
                } catch (e: Exception) {
                    Log.w(TAG, "mDNS unregister failed", e)
                }
            }
        }
        registered = false
        listener = null
        releaseLock()
    }

    private fun releaseLock() {
        try {
            multicastLock?.release()
        } catch (_: Exception) {
        }
        multicastLock = null
    }

    private companion object {
        const val TAG = "DeskKnockMdns"
    }
}
