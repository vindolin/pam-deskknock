package dev.deskknock.app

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
import android.graphics.drawable.GradientDrawable
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.text.SpannableString
import android.text.Spanned
import android.text.TextUtils
import android.text.style.ForegroundColorSpan
import android.view.Gravity
import android.view.HapticFeedbackConstants
import android.view.MotionEvent
import android.view.View
import android.util.TypedValue
import android.view.WindowInsets
import android.view.animation.DecelerateInterpolator
import android.widget.Button
import android.widget.EditText
import android.widget.ImageButton
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.NetworkInterface
import kotlin.math.roundToInt

class MainActivity : Activity() {
    private lateinit var statusView: TextView
    private lateinit var infoView: TextView
    private lateinit var keyView: TextView
    private lateinit var fingerprintView: TextView
    private lateinit var startButton: Button
    private lateinit var allowEdit: EditText
    private lateinit var stopButton: Button
    private lateinit var pairButton: Button
    private lateinit var buttonRow: LinearLayout
    private lateinit var pairHintView: TextView
    private lateinit var hostListContainer: LinearLayout
    private lateinit var pixelFont: Typeface
    private lateinit var pixelFontBold: Typeface
    private lateinit var bannerView: ImageView
    private var keyInfo: DeskKnockCrypto.PublicKeyInfo? = null

    private val handler = Handler(Looper.getMainLooper())
    private val refreshTask = object : Runnable {
        override fun run() {
            refreshStatus()
            handler.postDelayed(this, 1000)
        }
    }
    private var lastImpactSeq = 0L
    private val pulseTask = object : Runnable {
        override fun run() {
            val seq = DeskKnockEvents.impactSeq
            if (seq != lastImpactSeq) {
                lastImpactSeq = seq
                animateBannerKnock()
            }
            handler.postDelayed(this, 40)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        pixelFont = resources.getFont(R.font.press_start_2p)
        pixelFontBold = Typeface.create(pixelFont, Typeface.BOLD)

        val baseLeft = dp(20)
        val baseTop = dp(16)
        val baseRight = dp(20)
        val baseBottom = dp(24)
        bannerView = ImageView(this).apply {
            setImageResource(R.drawable.banner)
            contentDescription = "DeskKnock"
            adjustViewBounds = true
            scaleType = ImageView.ScaleType.FIT_CENTER
            setPadding(baseLeft, baseTop, baseRight, dp(8))
        }
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(baseLeft, 0, baseRight, baseBottom)
            setOnApplyWindowInsetsListener { view, insets ->
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    val bars = insets.getInsets(
                        WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout()
                    )
                    view.setPadding(
                        baseLeft + bars.left,
                        0,
                        baseRight + bars.right,
                        baseBottom + bars.bottom,
                    )
                } else {
                    @Suppress("DEPRECATION")
                    view.setPadding(
                        baseLeft + insets.systemWindowInsetLeft,
                        0,
                        baseRight + insets.systemWindowInsetRight,
                        baseBottom + insets.systemWindowInsetBottom,
                    )
                }
                insets
            }
        }
        root.addView(TextView(this).apply {
            text = "Unlock Linux by tapping a key on your keyboard while your phone on the desk senses the vibration and confirms the timing."
            setPixelFontSize(9f)
            typeface = pixelFont
            setTextColor(Color.parseColor("#4A4A4A"))
            setPadding(0, dp(4), 0, dp(10))
        })
        statusView = TextView(this).apply {
            setPixelFontSize(12f)
            typeface = pixelFontBold
            setPadding(dp(14), dp(8), dp(14), dp(8))
        }
        val statusCard = makeCard(
            Color.parseColor("#F1F7FF"),
            Color.parseColor("#C9DDF2"),
        )
        statusCard.addView(
            statusView,
            LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ),
        )
        infoView = TextView(this).apply {
            setPixelFontSize(9f)
            typeface = pixelFont
            setTextColor(Color.parseColor("#444444"))
            setPadding(0, dp(10), 0, 0)
            setTextIsSelectable(true)
            // Fixed-height info block so status wording never shifts the
            // action buttons vertically.
            minLines = 4
            maxLines = 4
            ellipsize = TextUtils.TruncateAt.END
        }
        statusCard.addView(
            infoView,
            LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ),
        )
        root.addView(
            statusCard,
            LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply { setMargins(0, dp(4), 0, dp(10)) },
        )

        val actionCard = makeCard(
            Color.parseColor("#FAF7FF"),
            Color.parseColor("#D9CBF2"),
        )
        actionCard.setPadding(dp(10), dp(12), dp(10), dp(12))

        buttonRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            clipChildren = false
        }
        startButton = Button(this).apply {
            text = "Start"
            setPixelFontSize(16f)
            typeface = pixelFont
            stylePixelButton(R.drawable.btn_pixel_green, latched = true)
            setOnClickListener { startListener() }
        }
        stopButton = Button(this).apply {
            text = "Stop"
            setPixelFontSize(16f)
            typeface = pixelFont
            stylePixelButton(R.drawable.btn_pixel_red, latched = true)
            setOnClickListener { stopListener() }
        }
        fun weightedWithMargins(weight: Float, marginDp: Int) =
            LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, weight).apply {
                setMargins(dp(marginDp), 0, dp(marginDp), 0)
            }
        fun wrapWithMargins(marginDp: Int) =
            LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply {
                setMargins(dp(marginDp), 0, dp(marginDp), 0)
            }
        buttonRow.addView(startButton, weightedWithMargins(1f, 6))
        buttonRow.addView(stopButton, weightedWithMargins(1f, 6))
        actionCard.addView(
            buttonRow,
            LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ),
        )

        val pairRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.BOTTOM
        }
        actionCard.addView(
            pairRow,
            LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply { setMargins(0, dp(8), 0, dp(4)) },
        )
        pairButton = Button(this).apply {
            text = "Pair with Linux"
            setPixelFontSize(9f)
            typeface = pixelFont
            stylePixelButton(R.drawable.btn_pixel_violet)
            gravity = Gravity.CENTER
            setCompoundDrawablesRelativeWithIntrinsicBounds(
                0,
                R.drawable.qrcode,
                0,
                0,
            )
            compoundDrawablePadding = dp(14)
            setPadding(dp(12), dp(22), dp(12), dp(36))
            setOnClickListener {
                startActivityForResult(
                    Intent(this@MainActivity, QrScanActivity::class.java),
                    REQ_QR_SCAN,
                )
            }
        }
        pairRow.addView(
            pairButton,
            LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ),
        )
        pairHintView = TextView(this).apply {
            text = "On Linux run:  sudo deskknock-setup pair"
            setPixelFontSize(9f)
            typeface = pixelFont
            setTextColor(Color.parseColor("#555555"))
            gravity = Gravity.CENTER_HORIZONTAL
            setPadding(0, dp(6), 0, 0)
        }
        actionCard.addView(
            pairHintView,
            LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ),
        )
        root.addView(
            actionCard,
            LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply { setMargins(0, dp(2), 0, dp(10)) },
        )

        val advancedPanel = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            visibility = View.GONE
            background = pillDrawable(
                Color.parseColor("#F7F5F0"),
                Color.parseColor("#DDD5C6"),
                14,
                2,
            )
            setPadding(dp(12), dp(12), dp(12), dp(12))
            elevation = dp(2).toFloat()
        }
        val advancedToggle = ImageButton(this).apply {
            setImageResource(R.drawable.advanced)
            setBackgroundResource(R.drawable.btn_pixel_pink)
            contentDescription = "Advanced"
            scaleType = ImageView.ScaleType.FIT_CENTER
            setPadding(0, dp(12), 0, dp(24))
            setOnClickListener {
                val show = advancedPanel.visibility != View.VISIBLE
                advancedPanel.visibility = if (show) View.VISIBLE else View.GONE
                setBackgroundResource(
                    if (show) R.drawable.btn_pixel_pink_pressed
                    else R.drawable.btn_pixel_pink,
                )
                translationY = if (show) dp(3).toFloat() else 0f
            }
        }
        pairRow.addView(
            advancedToggle,
            LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply { setMargins(dp(4), 0, 0, 0) },
        )
        infoView.setOnClickListener {
            if (advancedPanel.visibility != View.VISIBLE)
                advancedToggle.performClick()
        }
        advancedPanel.addView(TextView(this).apply {
            text = "Public key for:\n/etc/pam_deskknock.conf (public_key_b64)"
            setPixelFontSize(12f)
            typeface = pixelFontBold
            setPadding(0, dp(8), 0, dp(6))
        })
        keyView = TextView(this).apply {
            typeface = pixelFont
            setPixelFontSize(9f)
            setTextIsSelectable(true)
            setPadding(dp(14), dp(14), dp(14), dp(14))
            setBackgroundResource(R.drawable.frame_pixel_key)
            setCompoundDrawablesRelativeWithIntrinsicBounds(R.drawable.key_icon, 0, 0, 0)
            compoundDrawablePadding = dp(8)
            setTextColor(Color.BLACK)
            text = "Generating key in Android Keystore..."
        }
        advancedPanel.addView(
            keyView,
            LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply {
                bottomMargin = dp(8)
            },
        )
        fingerprintView = TextView(this).apply {
            typeface = pixelFont
            setPixelFontSize(9f)
            setTextIsSelectable(true)
            setPadding(0, 0, 0, dp(12))
            text = "Key fingerprint: ..."
        }
        advancedPanel.addView(fingerprintView)

        val keyButtons = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_HORIZONTAL
            clipChildren = false
        }
        val copyKeyButton = Button(this).apply {
            text = "Copy key"
            setPixelFontSize(9f)
            typeface = pixelFont
            stylePixelButton(R.drawable.btn_pixel_blue)
            setOnClickListener { copyKeyInfo(asConfig = false) }
        }
        val copyConfigButton = Button(this).apply {
            text = "Copy config"
            setPixelFontSize(9f)
            typeface = pixelFont
            stylePixelButton(R.drawable.btn_pixel_purple)
            setOnClickListener { copyKeyInfo(asConfig = true) }
        }
        val regenButton = Button(this).apply {
            text = "New key"
            setPixelFontSize(9f)
            typeface = pixelFont
            stylePixelButton(R.drawable.btn_pixel_yellow)
            setOnClickListener { confirmRegenerate() }
        }
        keyButtons.addView(copyKeyButton, wrapWithMargins(4))
        keyButtons.addView(copyConfigButton, wrapWithMargins(4))
        keyButtons.addView(regenButton, wrapWithMargins(4))
        advancedPanel.addView(keyButtons)

        advancedPanel.addView(TextView(this).apply {
            text = "Keep the service running while the phone is locked. Linux sends a UDP challenge to this phone's LAN IP on port ${Protocol.DEFAULT_PORT}; the phone captures Z-axis vibration for the requested window and signs the tap timing with its P-256 Keystore key."
            setPixelFontSize(9f)
            typeface = pixelFont
            setPadding(0, dp(12), 0, 0)
        })

        advancedPanel.addView(TextView(this).apply {
            text = "Paired Linux hosts:"
            setPixelFontSize(9f)
            typeface = pixelFontBold
            setPadding(0, dp(16), 0, dp(4))
        })
        hostListContainer = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        advancedPanel.addView(hostListContainer)

        val addRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        allowEdit = EditText(this).apply {
            hint = "Add host IP manually"
            setSingleLine(true)
            setPixelFontSize(9f)
            typeface = pixelFont
            setTextColor(Color.BLACK)
        }
        val addHostButton = Button(this).apply {
            text = "Add"
            setPixelFontSize(9f)
            typeface = pixelFont
            stylePixelButton(R.drawable.btn_pixel_orange)
            setOnClickListener {
                val v = allowEdit.text.toString().trim()
                if (!isIpLiteral(v)) {
                    toast("Enter a numeric IPv4 or IPv6 address")
                    return@setOnClickListener
                }
                val hosts = ChallengeServer.pairedHosts(this@MainActivity).toMutableList()
                if (hosts.none { it.equals(v, ignoreCase = true) })
                    hosts.add(v)
                allowEdit.setText("")
                savePairedHosts(hosts)
                toast("Added host: $v")
            }
        }
        addRow.addView(allowEdit, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        addRow.addView(addHostButton, LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.WRAP_CONTENT,
            LinearLayout.LayoutParams.WRAP_CONTENT,
        ))
        advancedPanel.addView(addRow)
        root.addView(
            advancedPanel,
            LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply { setMargins(0, dp(6), 0, dp(8)) },
        )

        val scroll = ScrollView(this).apply { addView(root) }
        val page = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            addView(
                bannerView,
                LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                ),
            )
            addView(
                scroll,
                LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    0,
                    1f,
                ),
            )
            setOnApplyWindowInsetsListener { _, insets ->
                val left: Int
                val top: Int
                val right: Int
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    val bars = insets.getInsets(
                        WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout(),
                    )
                    left = bars.left
                    top = bars.top
                    right = bars.right
                } else {
                    @Suppress("DEPRECATION")
                    left = insets.systemWindowInsetLeft
                    @Suppress("DEPRECATION")
                    top = insets.systemWindowInsetTop
                    @Suppress("DEPRECATION")
                    right = insets.systemWindowInsetRight
                }
                bannerView.setPadding(
                    baseLeft + left,
                    baseTop + top,
                    baseRight + right,
                    dp(8),
                )
                insets
            }
        }
        setContentView(page)
        page.requestApplyInsets()
        root.requestApplyInsets()
        renderPairedHosts()
        refreshStatus()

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
        lastImpactSeq = DeskKnockEvents.impactSeq
        handler.removeCallbacks(pulseTask)
        handler.post(pulseTask)
    }

    override fun onPause() {
        super.onPause()
        handler.removeCallbacks(refreshTask)
        handler.removeCallbacks(pulseTask)
    }

    private fun startListener() {
        if (!ChallengeServer.hasPairedHost(this)) {
            toast("Pair with Linux first")
            refreshStatus()
            return
        }
        applyListenerButtonState(true)
        val intent = Intent(this, DeskKnockService::class.java)
            .setAction(DeskKnockService.ACTION_START)
        startForegroundService(intent)
    }

    private fun stopListener() {
        applyListenerButtonState(false)
        val intent = Intent(this, DeskKnockService::class.java)
            .setAction(DeskKnockService.ACTION_STOP)
        startService(intent)
    }

    private fun refreshStatus() {
        val ips = localIpv4Addresses()
        val running = DeskKnockService.running
        val paired = ChallengeServer.hasPairedHost(this)
        val hosts = ChallengeServer.pairedHosts(this)
        updatePairButtonText()
        val phoneText = if (ips.isEmpty()) {
            "no LAN Wi-Fi address"
        } else {
            "${ips.first()}:${Protocol.DEFAULT_PORT}"
        }
        val hostsText = if (hosts.isEmpty()) {
            "none yet"
        } else {
            hosts.joinToString(", ")
        }
        val activity = DeskKnockService.lastStatus
        var infoText = "Phone: $phoneText\nPaired Linux: $hostsText\n(tap here to manage paired hosts)"
        if (running && activity.startsWith("Rate limited"))
            infoText += "\n$activity"
        infoView.text = infoText
        val status = when {
            ips.isEmpty() -> "No Wi-Fi"
            running -> "Listening"
            !paired -> "Not paired"
            else -> "Stopped"
        }
        statusView.text = status
        val ok = running && ips.isNotEmpty()
        val (fill, stroke, fg) = when {
            ok -> Triple("#E4F7E4", "#00A000", "#007A00")
            status == "Stopped" -> Triple("#FFF4D6", "#D08A00", "#8A5A00")
            else -> Triple("#FDE6E6", "#D00000", "#B00000")
        }
        statusView.background = pillDrawable(
            Color.parseColor(fill),
            Color.parseColor(stroke),
            16,
            2,
        )
        statusView.setTextColor(Color.parseColor(fg))
        applyListenerButtonState(running)
    }

    private fun savePairedHosts(hosts: List<String>) {
        val clean = hosts.map { it.trim() }.filter { it.isNotEmpty() }
            .distinctBy { it.lowercase() }
        getSharedPreferences(ChallengeServer.PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putString(ChallengeServer.KEY_ALLOWED_LINUX_IP, clean.joinToString(","))
            .apply()
        if (clean.isEmpty() && DeskKnockService.running) stopListener()
        renderPairedHosts()
        updatePairButtonText()
        refreshStatus()
    }

    private fun renderPairedHosts() {
        if (!::hostListContainer.isInitialized) return
        hostListContainer.removeAllViews()
        val hosts = ChallengeServer.pairedHosts(this)
        if (hosts.isEmpty()) {
            hostListContainer.addView(TextView(this).apply {
                text = "No paired hosts yet"
                setPixelFontSize(12f)
                typeface = pixelFontBold
            })
            return
        }
        for (host in hosts) {
            val row = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                setPadding(0, 0, 0, 9)
            }
            val label = TextView(this).apply {
                text = host
                setPixelFontSize(12f)
                typeface = pixelFontBold
                setTextIsSelectable(true)
            }
            val remove = Button(this).apply {
                text = "Remove"
                setPixelFontSize(9f)
                typeface = pixelFont
                stylePixelButton(R.drawable.btn_pixel_red)
                setOnClickListener {
                    val updated = ChallengeServer.pairedHosts(this@MainActivity)
                        .filterNot { it.equals(host, ignoreCase = true) }
                    savePairedHosts(updated)
                    toast("Removed host: $host")
                }
            }
            row.addView(label, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
            row.addView(remove, LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ))
            hostListContainer.addView(row)
        }
    }

    private fun animateBannerKnock() {
        if (!::bannerView.isInitialized) return
        bannerView.animate().cancel()
        bannerView.translationY = 0f
        bannerView.scaleX = 1f
        bannerView.scaleY = 1f
        bannerView.animate()
            .translationY(dp(6).toFloat())
            .scaleX(1.02f)
            .scaleY(0.97f)
            .setDuration(60)
            .setInterpolator(DecelerateInterpolator())
            .withEndAction {
                bannerView.animate()
                    .translationY(0f)
                    .scaleX(1f)
                    .scaleY(1f)
                    .setDuration(150)
                    .setInterpolator(DecelerateInterpolator())
                    .start()
            }
            .start()
    }

    private fun updatePairButtonText() {
        if (!::pairButton.isInitialized) return
        val paired = ChallengeServer.hasPairedHost(this)
        pairButton.text = if (paired) {
            "Pair with another machine"
        } else {
            "Pair with Linux"
        }
        if (::buttonRow.isInitialized)
            buttonRow.visibility = if (paired) View.VISIBLE else View.GONE
        if (::pairHintView.isInitialized) {
            pairHintView.text = if (paired) {
                "Add another machine:  sudo deskknock-setup pair"
            } else {
                "On Linux run:  sudo deskknock-setup pair\nthen tap Pair with Linux and scan the QR."
            }
        }
    }

    private fun showKey(info: DeskKnockCrypto.PublicKeyInfo) {
        keyInfo = info
        keyView.text = info.spkiBase64
        val label = "Key fingerprint (compare with deskknock-setup):\n"
        val fpText = label + info.fingerprint
        val spannable = SpannableString(fpText)
        val redStart = label.indexOf("(compare with deskknock-setup)")
        if (redStart >= 0) {
            spannable.setSpan(
                ForegroundColorSpan(Color.parseColor("#D00000")),
                redStart,
                redStart + "(compare with deskknock-setup)".length,
                Spanned.SPAN_EXCLUSIVE_EXCLUSIVE,
            )
        }
        spannable.setSpan(
            ForegroundColorSpan(Color.parseColor("#00A000")),
            label.length,
            fpText.length,
            Spanned.SPAN_EXCLUSIVE_EXCLUSIVE,
        )
        fingerprintView.text = spannable
    }

    private fun confirmRegenerate() {
        AlertDialog.Builder(this)
            .setTitle("Generate a new key?")
            .setMessage("The old key stops working immediately and /etc/pam_deskknock.conf must be updated with the new public key.")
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
            append("# /etc/pam_deskknock.conf\n")
            append("phone_ip = ").append(ip).append('\n')
            append("phone_port = ").append(Protocol.DEFAULT_PORT).append('\n')
            append("public_key_b64 = ").append(info.spkiBase64).append('\n')
            append("# key fingerprint: ").append(info.fingerprint).append('\n')
        }
        copyToClipboard("DeskKnock config", snippet)
    }

    private fun localIpv4Addresses(): List<String> {
        data class Found(val priority: Int, val address: String)

        val found = ArrayList<Found>()
        try {
            val interfaces = NetworkInterface.getNetworkInterfaces() ?: return emptyList()
            while (interfaces.hasMoreElements()) {
                val iface = interfaces.nextElement()
                if (!iface.isUp || iface.isLoopback) continue
                val name = iface.name.lowercase()
                // Ignore cellular, VPN, tunnel and virtual interfaces; only
                // Wi-Fi/LAN addresses are reachable from the Linux PC.
                if (name.startsWith("ccmni") || name.startsWith("v4-ccmni") ||
                    name.startsWith("rmnet") || name.startsWith("pdp") ||
                    name.startsWith("wwan") || name.startsWith("tun") ||
                    name.startsWith("ppp") || name.startsWith("dummy") ||
                    name.startsWith("sit") || name.startsWith("ip6tnl") ||
                    name.startsWith("gre")
                ) {
                    continue
                }
                val priority = when {
                    name.startsWith("wlan") || name.startsWith("swlan") -> 0
                    name.startsWith("eth") || name.startsWith("en") ||
                        name.startsWith("usb") || name.startsWith("rndis") -> 1
                    else -> 2
                }
                val addrs = iface.inetAddresses
                while (addrs.hasMoreElements()) {
                    val addr = addrs.nextElement()
                    if (addr is Inet4Address &&
                        !addr.isLoopbackAddress &&
                        !addr.isLinkLocalAddress
                    ) {
                        val host = addr.hostAddress
                        if (host != null) found.add(Found(priority, host))
                    }
                }
            }
        } catch (_: Exception) {
        }
        return found.sortedWith(compareBy<Found> { it.priority }.thenBy { it.address })
            .map { it.address }
    }

    private fun copyToClipboard(label: String, text: String) {
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        cm.setPrimaryClip(ClipData.newPlainText(label, text))
        toast("Copied $label")
    }

    private fun toast(message: String) {
        Toast.makeText(this, message, Toast.LENGTH_SHORT).show()
    }

    private fun TextView.setPixelFontSize(sp: Float) {
        // Press Start 2P is an 8x8 pixel-grid font; snap the physical pixel
        // size to a multiple of 8 so each font pixel maps to an integer
        // number of device pixels instead of being fractionally scaled.
        val scaled = sp * resources.displayMetrics.scaledDensity
        val gridUnits = (scaled / 8f).roundToInt().coerceAtLeast(1)
        setTextSize(TypedValue.COMPLEX_UNIT_PX, (gridUnits * 8).toFloat())
        // Add two design pixels of leading per line (kept integral).
        setLineSpacing((gridUnits * 2).toFloat(), 1f)
        paint.isSubpixelText = false
        paint.isAntiAlias = false
    }

    private fun Button.stylePixelButton(backgroundRes: Int, latched: Boolean = false) {
        setBackgroundResource(backgroundRes)
        setTextColor(getColorStateList(R.color.btn_pixel_text))
        stateListAnimator = null
        elevation = 0f
        isAllCaps = true
        minWidth = 0
        minimumWidth = 0
        minHeight = 0
        minimumHeight = 0
        // The 9-patch has ~9dp fixed bevel on left/right and ~21dp on the
        // bottom; pad beyond those so text stays inside the bright fill.
        setPadding(dp(12), 0, dp(12), dp(10))
        includeFontPadding = false

        // Chunky pixel press: drop by ~3dp (8px on this device).
        // Start/Stop buttons latch down while active (enabled); copy-style
        // buttons show a temporary stepped release back up.
        val pressDrop = dp(3).toFloat()
        if (latched)
            translationY = if (isEnabled) 0f else pressDrop
        setOnTouchListener { view, event ->
            if (!view.isEnabled) return@setOnTouchListener false
            when (event.actionMasked) {
                MotionEvent.ACTION_DOWN -> {
                    (view.tag as? Runnable)?.let { view.removeCallbacks(it) }
                    view.tag = null
                    view.translationY = pressDrop
                    view.performHapticFeedback(HapticFeedbackConstants.VIRTUAL_KEY)
                }
                MotionEvent.ACTION_UP, MotionEvent.ACTION_CANCEL -> {
                    (view.tag as? Runnable)?.let { view.removeCallbacks(it) }
                    view.tag = null
                    view.translationY = when {
                        latched && !view.isEnabled -> pressDrop
                        else -> 0f
                    }
                }
            }
            false
        }
    }

    private fun pressDropPx(): Float = dp(3).toFloat()

    private fun applyListenerButtonState(running: Boolean) {
        if (!::startButton.isInitialized || !::stopButton.isInitialized) return
        val paired = ChallengeServer.hasPairedHost(this)
        startButton.isEnabled = !running && paired
        stopButton.isEnabled = running
        // The active/enabled Start or Stop control stays raised (unpushed);
        // the inactive/disabled control stays pushed down (sunken).
        startButton.translationY = if (running) pressDropPx() else 0f
        stopButton.translationY = if (!running) pressDropPx() else 0f
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == REQ_QR_SCAN && resultCode == RESULT_OK) {
            val qrText = data?.getStringExtra(QrScanActivity.EXTRA_QR_TEXT) ?: return
            handlePairQr(qrText)
        }
    }

    private fun handlePairQr(qrText: String) {
        val qr = Protocol.parsePairQr(qrText)
        if (qr == null) {
            toast("Not a DeskKnock pairing QR code")
            return
        }
        Thread {
            try {
                val info = keyInfo ?: DeskKnockCrypto.getOrCreateKey()
                runOnUiThread {
                    AlertDialog.Builder(this)
                        .setTitle("Pair with Linux?")
                        .setMessage(
                            "Allow Linux machine ${qr.ip}:${qr.port} to pair with this phone?\n\n" +
                                "Key fingerprint:\n${info.fingerprint}",
                        )
                        .setPositiveButton("Pair") { _, _ -> sendPairResponse(qr, info) }
                        .setNegativeButton("Cancel", null)
                        .show()
                }
            } catch (e: Exception) {
                runOnUiThread { toast("Key unavailable: ${e.message}") }
            }
        }.start()
    }

    private fun sendPairResponse(qr: Protocol.PairQr, info: DeskKnockCrypto.PublicKeyInfo) {
        Thread {
            try {
                val payload = Protocol.buildPairPayload(qr.nonce, info.spkiDer)
                val sig = DeskKnockCrypto.sign(payload)
                val pkt = Protocol.buildPairResponse(
                    qr.nonce,
                    info.spkiDer,
                    Protocol.DEFAULT_PORT,
                    sig,
                )
                val addr = InetAddress.getByName(qr.ip)
                DatagramSocket().use { sock ->
                    sock.soTimeout = 2000
                    val dp = DatagramPacket(pkt, pkt.size, addr, qr.port)
                    sock.send(dp)
                    Thread.sleep(250)
                    sock.send(dp)
                }
                val prefs = getSharedPreferences(
                    ChallengeServer.PREFS_NAME,
                    Context.MODE_PRIVATE,
                )
                val cur = prefs.getString(ChallengeServer.KEY_ALLOWED_LINUX_IP, "")
                    ?.trim().orEmpty()
                val entries = cur.split(',', ' ', '\t')
                    .map { it.trim() }
                    .filter { it.isNotEmpty() }
                    .toMutableList()
                if (entries.none { it.equals(qr.ip, ignoreCase = true) }) {
                    entries.add(qr.ip)
                }
                val joined = entries.joinToString(",")
                prefs.edit().putString(ChallengeServer.KEY_ALLOWED_LINUX_IP, joined).apply()
                runOnUiThread {
                    renderPairedHosts()
                    updatePairButtonText()
                    val wasRunning = DeskKnockService.running
                    if (!wasRunning) startListener()
                    toast(
                        if (wasRunning) {
                            "Paired with ${qr.ip}"
                        } else {
                            "Paired with ${qr.ip}. Listener started."
                        },
                    )
                }
            } catch (e: Exception) {
                runOnUiThread { toast("Pairing failed: ${e.message}") }
            }
        }.start()
    }

    private fun isIpLiteral(s: String): Boolean {
        val noZone = s.substringBefore('%')
        if (noZone.contains(':')) {
            return noZone.all { c ->
                c.isDigit() || c.lowercaseChar() in 'a'..'f' || c == ':' || c == '.'
            } && noZone.any { it == ':' }
        }
        val parts = noZone.split('.')
        if (parts.size != 4) return false
        return parts.all { part ->
            part.isNotEmpty() && part.length <= 3 &&
                part.all { it.isDigit() } &&
                (part.toIntOrNull() ?: 256) in 0..255
        }
    }

    private fun pillDrawable(
        fillColor: Int,
        strokeColor: Int,
        radiusDp: Int = 14,
        strokeDp: Int = 2,
    ): GradientDrawable = GradientDrawable().apply {
        cornerRadius = dp(radiusDp).toFloat()
        setColor(fillColor)
        setStroke(dp(strokeDp), strokeColor)
    }

    private fun makeCard(fillColor: Int, strokeColor: Int): LinearLayout =
        LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = pillDrawable(fillColor, strokeColor, 14, 2)
            setPadding(dp(12), dp(12), dp(12), dp(12))
            elevation = dp(2).toFloat()
        }

    private fun dp(value: Int): Int =
        (value * resources.displayMetrics.density).toInt()

    companion object {
        private const val REQ_QR_SCAN = 44
    }
}
