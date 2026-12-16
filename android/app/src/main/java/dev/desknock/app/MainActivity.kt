package dev.desknock.app

import android.Manifest
import android.app.Activity
import android.app.AlertDialog
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.graphics.Typeface
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import java.net.Inet4Address
import java.net.NetworkInterface

class MainActivity : Activity() {
    private lateinit var statusView: TextView
    private lateinit var infoView: TextView
    private lateinit var keyView: TextView
    private var keyInfo: DeskKnockCrypto.PublicKeyInfo? = null

    private val handler = Handler(Looper.getMainLooper())
    private val refreshTask = object : Runnable {
        override fun run() {
            refreshStatus()
            handler.postDelayed(this, 1000)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(24), dp(20), dp(24))
        }

        root.addView(TextView(this).apply {
            text = "DeskKnock"
            textSize = 28f
            setTypeface(typeface, Typeface.BOLD)
        })
        root.addView(TextView(this).apply {
            text = "Unlock your Linux desktop by tapping a key on the desk while this phone senses the vibration."
            textSize = 14f
            setPadding(0, dp(4), 0, dp(16))
        })

        statusView = TextView(this).apply {
            textSize = 16f
            setTypeface(typeface, Typeface.BOLD)
        }
        root.addView(statusView)
        infoView = TextView(this).apply {
            textSize = 13f
            setPadding(0, dp(4), 0, dp(12))
            setTextIsSelectable(true)
        }
        root.addView(infoView)

        val buttonRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        val startButton = Button(this).apply {
            text = "Start listening"
            setOnClickListener { startListener() }
        }
        val stopButton = Button(this).apply {
            text = "Stop"
            setOnClickListener { stopListener() }
        }
        buttonRow.addView(startButton, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        buttonRow.addView(stopButton, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        root.addView(buttonRow)

        root.addView(TextView(this).apply {
            text = "Public key for /etc/pam_desknock.conf (public_key_b64)"
            textSize = 14f
            setTypeface(typeface, Typeface.BOLD)
            setPadding(0, dp(20), 0, dp(6))
        })
        keyView = TextView(this).apply {
            typeface = Typeface.MONOSPACE
            textSize = 11f
            setTextIsSelectable(true)
            setPadding(dp(10), dp(10), dp(10), dp(10))
            setBackgroundColor(Color.parseColor("#EEEEEE"))
            setTextColor(Color.BLACK)
            text = "Generating key in Android Keystore..."
        }
        root.addView(keyView)

        val keyButtons = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        val copyKeyButton = Button(this).apply {
            text = "Copy key"
            setOnClickListener { copyKeyInfo(asConfig = false) }
        }
        val copyConfigButton = Button(this).apply {
            text = "Copy config"
            setOnClickListener { copyKeyInfo(asConfig = true) }
        }
        val regenButton = Button(this).apply {
            text = "New key"
            setOnClickListener { confirmRegenerate() }
        }
        keyButtons.addView(copyKeyButton, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        keyButtons.addView(copyConfigButton, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        keyButtons.addView(regenButton, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        root.addView(keyButtons)

        root.addView(TextView(this).apply {
            text = "Keep the service running while the phone is locked. Linux sends a UDP challenge to this phone's LAN IP on port ${Protocol.DEFAULT_PORT}; the phone captures Z-axis vibration for the requested window and signs the tap timing with its P-256 Keystore key."
            textSize = 12f
            setPadding(0, dp(12), 0, 0)
        })

        setContentView(ScrollView(this).apply { addView(root) })

        if (Build.VERSION.SDK_INT >= 33 &&
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 42)
        }

        Thread {
            try {
                val info = DeskKnockCrypto.getOrCreateKey()
                runOnUiThread { showKey(info) }
            } catch (e: Exception) {
                runOnUiThread {
                    keyInfo = null
                    keyView.text = "Key generation failed: ${e.message}"
                }
            }
        }.start()
    }

    override fun onResume() {
        super.onResume()
        handler.removeCallbacks(refreshTask)
        handler.post(refreshTask)
    }

    override fun onPause() {
        super.onPause()
        handler.removeCallbacks(refreshTask)
    }

    private fun startListener() {
        val intent = Intent(this, DeskKnockService::class.java)
            .setAction(DeskKnockService.ACTION_START)
        startForegroundService(intent)
    }

    private fun stopListener() {
        val intent = Intent(this, DeskKnockService::class.java)
            .setAction(DeskKnockService.ACTION_STOP)
        startService(intent)
    }

    private fun refreshStatus() {
        val ips = localIpv4Addresses()
        val ipText = if (ips.isEmpty()) {
            "no LAN IPv4 address detected (connect Wi-Fi)"
        } else {
            ips.joinToString(", ")
        }
        val serviceText = if (DeskKnockService.running) {
            "running — ${DeskKnockService.lastStatus}"
        } else {
            "stopped"
        }
        infoView.text = "Phone LAN IP: $ipText\nUDP port: ${Protocol.DEFAULT_PORT}\nService: $serviceText"
        statusView.text = if (DeskKnockService.running) "Listening" else "Stopped"
    }

    private fun showKey(info: DeskKnockCrypto.PublicKeyInfo) {
        keyInfo = info
        keyView.text = info.spkiBase64
    }

    private fun confirmRegenerate() {
        AlertDialog.Builder(this)
            .setTitle("Generate a new key?")
            .setMessage("The old key stops working immediately and /etc/pam_desknock.conf must be updated with the new public key.")
            .setPositiveButton("Regenerate") { _, _ -> regenerateKey() }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun regenerateKey() {
        Thread {
            try {
                val info = DeskKnockCrypto.regenerateKey()
                runOnUiThread {
                    showKey(info)
                    toast("New key generated; update the Linux config")
                }
            } catch (e: Exception) {
                runOnUiThread { toast("Key generation failed: ${e.message}") }
            }
        }.start()
    }

    private fun copyKeyInfo(asConfig: Boolean) {
        val info = keyInfo
        if (info == null) {
            toast("Key not ready yet")
            return
        }
        if (!asConfig) {
            copyToClipboard("DeskKnock public key", info.spkiBase64)
            return
        }
        val ip = localIpv4Addresses().firstOrNull() ?: "<THIS_PHONE_LAN_IP>"
        val snippet = buildString {
            append("# /etc/pam_desknock.conf\n")
            append("phone_ip = ").append(ip).append('\n')
            append("phone_port = ").append(Protocol.DEFAULT_PORT).append('\n')
            append("public_key_b64 = ").append(info.spkiBase64).append('\n')
        }
        copyToClipboard("DeskKnock config", snippet)
    }

    private fun localIpv4Addresses(): List<String> {
        val result = ArrayList<String>()
        try {
            val interfaces = NetworkInterface.getNetworkInterfaces() ?: return result
            while (interfaces.hasMoreElements()) {
                val iface = interfaces.nextElement()
                if (!iface.isUp || iface.isLoopback) continue
                val addrs = iface.inetAddresses
                while (addrs.hasMoreElements()) {
                    val addr = addrs.nextElement()
                    if (addr is Inet4Address && !addr.isLoopbackAddress && !addr.isLinkLocalAddress) {
                        val host = addr.hostAddress
                        if (host != null) result.add(host)
                    }
                }
            }
        } catch (_: Exception) {
        }
        result.sort()
        return result
    }

    private fun copyToClipboard(label: String, text: String) {
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        cm.setPrimaryClip(ClipData.newPlainText(label, text))
        toast("Copied $label")
    }

    private fun toast(message: String) {
        Toast.makeText(this, message, Toast.LENGTH_SHORT).show()
    }

    private fun dp(value: Int): Int =
        (value * resources.displayMetrics.density).toInt()
}
