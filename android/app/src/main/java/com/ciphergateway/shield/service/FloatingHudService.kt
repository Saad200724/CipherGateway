package com.ciphergateway.shield.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.ClipboardManager
import android.content.ClipData
import android.content.Context
import android.content.Intent
import android.graphics.Color
import android.graphics.PixelFormat
import android.graphics.drawable.GradientDrawable
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.provider.Settings
import android.util.TypedValue
import android.view.Gravity
import android.view.MotionEvent
import android.view.View
import android.view.WindowManager
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import androidx.core.app.NotificationCompat
import com.ciphergateway.shield.MainActivity
import com.ciphergateway.shield.core.CipherDetector
import com.ciphergateway.shield.core.TelemetryHub
import com.ciphergateway.shield.core.VaultManager
import kotlin.math.abs

/**
 * Foreground service hosting:
 *  1. Draggable Cyberpunk Floating HUD Overlay (works over ChatGPT/Gemini/Claude/Perplexity on Android 6.0+)
 *  2. Opt-in Mobile Clipboard Guard
 *  3. Embedded Local /v1 Proxy Server (127.0.0.1:8080 or 0.0.0.0:8080)
 */
class FloatingHudService : Service() {

    private lateinit var prefs: ShieldPreferences
    private var windowManager: WindowManager? = null
    private var hudContainer: LinearLayout? = null
    private var hudPillText: TextView? = null
    private var drawerView: LinearLayout? = null
    private var peekView: LinearLayout? = null

    private var clipboardManager: ClipboardManager? = null
    private var autoImageSentinel: AutoImageSentinel? = null
    private var lastClipboardSet: String = ""
    private val mainHandler = Handler(Looper.getMainLooper())

    private val clipListener = ClipboardManager.OnPrimaryClipChangedListener {
        if (!prefs.shieldEnabled || !prefs.clipboardGuardEnabled) return@OnPrimaryClipChangedListener
        val cm = clipboardManager ?: return@OnPrimaryClipChangedListener
        val clip = cm.primaryClip ?: return@OnPrimaryClipChangedListener
        if (clip.itemCount == 0) return@OnPrimaryClipChangedListener
        val raw = clip.getItemAt(0).coerceToText(this)?.toString() ?: return@OnPrimaryClipChangedListener
        if (raw.isBlank() || raw == lastClipboardSet || raw.contains("{{CIPHER_")) return@OnPrimaryClipChangedListener

        val t0 = System.nanoTime()
        val threats = CipherDetector.detectAllThreats(raw)
        if (threats.isEmpty()) return@OnPrimaryClipChangedListener

        val sid = VaultManager.instance.createSession()
        val (sanitized, applied) = VaultManager.instance.maskText(raw, threats, sid)
        val dtMs = (System.nanoTime() - t0) / 1_000_000.0
        if (applied.isNotEmpty() && sanitized != raw) {
            lastClipboardSet = sanitized
            cm.setPrimaryClip(ClipData.newPlainText("CipherGateway Masked", sanitized))
            TelemetryHub.instance.recordWiretap("MOBILE_CLIPBOARD_GUARD", sanitized, applied.size)
            TelemetryHub.instance.recordEvent(
                "PII_MASKED",
                mapOf("mask_count" to applied.size, "channel" to "MOBILE_CLIPBOARD"),
                dtMs
            )
            flash("Clipboard Masked (${applied.size})", isAlert = false)
        }
    }

    private val telemetryRefresh = {
        mainHandler.post { updatePillBadgeText() }
        Unit
    }

    override fun onCreate() {
        super.onCreate()
        instance = this
        prefs = ShieldPreferences(this)
        WarRoomSyncClient.targetHost = prefs.warRoomHost
        ensureNotificationChannel()
        startForeground(NOTIF_ID, buildNotification())

        clipboardManager = getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
        clipboardManager?.addPrimaryClipChangedListener(clipListener)
        autoImageSentinel = AutoImageSentinel(this, prefs).also {
            if (prefs.shieldEnabled && prefs.autoImageGuard) it.start()
        }
        TelemetryHub.instance.addListener(telemetryRefresh)

        syncProxyState()
        if (canDrawOverlaysCompat() && prefs.hudVisible) {
            attachFloatingHud()
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_SYNC_CONFIG -> {
                WarRoomSyncClient.targetHost = prefs.warRoomHost
                syncProxyState()
                if (prefs.shieldEnabled && prefs.autoImageGuard) autoImageSentinel?.refreshObservers() else autoImageSentinel?.stop()
                if (prefs.hudVisible && canDrawOverlaysCompat() && hudContainer == null) {
                    attachFloatingHud()
                } else if (!prefs.hudVisible && hudContainer != null) {
                    detachFloatingHud()
                }
                updatePillBadgeText()
            }
            ACTION_SHOW_HUD -> {
                prefs.hudVisible = true
                if (canDrawOverlaysCompat() && hudContainer == null) {
                    attachFloatingHud()
                }
            }
            ACTION_HIDE_HUD -> {
                prefs.hudVisible = false
                detachFloatingHud()
            }
        }
        return START_STICKY
    }

    override fun onDestroy() {
        TelemetryHub.instance.removeListener(telemetryRefresh)
        autoImageSentinel?.stop()
        try {
            clipboardManager?.removePrimaryClipChangedListener(clipListener)
        } catch (_: Throwable) {
        }
        detachFloatingHud()
        isHudVisible = false
        proxyServer?.stop()
        proxyServer = null
        if (instance === this) instance = null
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    fun syncProxyState() {
        val enabled = prefs.shieldEnabled && prefs.proxyEnabled
        val lan = prefs.proxyLanBind
        val current = proxyServer
        if (!enabled) {
            current?.stop()
            proxyServer = null
            return
        }
        if (current != null && current.isRunning && current.bindAllInterfaces == lan) {
            return
        }
        current?.stop()
        val srv = LocalProxyServer(port = 8080, bindAllInterfaces = lan)
        if (!srv.start()) {
            srv.port = 0
            srv.start()
        }
        proxyServer = srv
    }

    private fun canDrawOverlaysCompat(): Boolean {
        return Build.VERSION.SDK_INT < Build.VERSION_CODES.M || Settings.canDrawOverlays(this)
    }

    private fun overlayWindowType(): Int {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY
        } else {
            @Suppress("DEPRECATION")
            WindowManager.LayoutParams.TYPE_PHONE
        }
    }

    private fun dp(v: Int): Int {
        return TypedValue.applyDimension(
            TypedValue.COMPLEX_UNIT_DIP,
            v.toFloat(),
            resources.displayMetrics
        ).toInt()
    }

    private fun roundedBg(fillHex: String, strokeHex: String, radiusDp: Int): GradientDrawable {
        return GradientDrawable().apply {
            setColor(Color.parseColor(fillHex))
            setStroke(dp(1), Color.parseColor(strokeHex))
            cornerRadius = dp(radiusDp).toFloat()
        }
    }

    private fun attachFloatingHud() {
        if (hudContainer != null) return
        val wm = getSystemService(Context.WINDOW_SERVICE) as? WindowManager ?: return
        windowManager = wm

        val container = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.END
        }

        val pill = TextView(this).apply {
            setPadding(dp(12), dp(7), dp(12), dp(7))
            textSize = 12f
            setTextColor(Color.parseColor("#DAF1DE"))
            background = roundedBg("#CC051F20", "#10B981", 20)
            text = "SHIELD · ${TelemetryHub.instance.totalLeaksPrevented}"
        }

        val drawer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            visibility = View.GONE
            setPadding(dp(10), dp(10), dp(10), dp(10))
            background = roundedBg("#F20B2B26", "#10B981", 14)
        }

        fun makeActionButton(label: String, bgHex: String, onClick: () -> Unit): TextView {
            return TextView(this).apply {
                text = label
                textSize = 12f
                setTextColor(Color.parseColor("#ECFDF5"))
                background = roundedBg(bgHex, "#235347", 10)
                setPadding(dp(10), dp(7), dp(10), dp(7))
                val lp = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT
                ).apply { topMargin = dp(6) }
                layoutParams = lp
                setOnClickListener {
                    drawer.visibility = View.GONE
                    onClick()
                }
            }
        }

        drawer.addView(TextView(this).apply {
            text = "CipherGateway HUD"
            textSize = 12f
            setTextColor(Color.parseColor("#34D399"))
        })
        drawer.addView(makeActionButton("Shield Focused Input", "#10B981") {
            val svc = CipherAccessibilityService.instance
            if (svc == null) {
                Toast.makeText(this, "Enable Accessibility Sentinel first", Toast.LENGTH_SHORT).show()
            } else {
                val res = svc.forceShieldFocusedInputNow()
                val msg = when {
                    res < 0 -> "Blocked Prompt Injection!"
                    res > 0 -> "Masked $res secrets in RAM!"
                    else -> "Active input verified clean"
                }
                Toast.makeText(this, msg, Toast.LENGTH_SHORT).show()
            }
        })
        drawer.addView(makeActionButton("Peek De-Masked Reply", "#163832") {
            showSecurePeekOverlay()
        })
        drawer.addView(makeActionButton("Wipe RAM Vault", "#7F1D1D") {
            val cleared = VaultManager.instance.panicFlushAll()
            Toast.makeText(this, "Purged $cleared secrets from RAM", Toast.LENGTH_SHORT).show()
            updatePillBadgeText()
        })
        drawer.addView(makeActionButton("Open Dashboard", "#051F20") {
            val i = Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            startActivity(i)
        })
        drawer.addView(makeActionButton("Hide HUD", "#1F2937") {
            prefs.hudVisible = false
            detachFloatingHud()
        })

        container.addView(pill)
        val drawerLp = LinearLayout.LayoutParams(dp(180), LinearLayout.LayoutParams.WRAP_CONTENT).apply {
            topMargin = dp(6)
        }
        container.addView(drawer, drawerLp)

        val params = WindowManager.LayoutParams(
            WindowManager.LayoutParams.WRAP_CONTENT,
            WindowManager.LayoutParams.WRAP_CONTENT,
            overlayWindowType(),
            WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE,
            PixelFormat.TRANSLUCENT
        ).apply {
            gravity = Gravity.TOP or Gravity.START
            x = dp(12)
            y = dp(110)
        }

        pill.setOnTouchListener(object : View.OnTouchListener {
            private var startX = 0
            private var startY = 0
            private var touchX = 0f
            private var touchY = 0f
            private var moved = false

            override fun onTouch(v: View?, event: MotionEvent): Boolean {
                when (event.action) {
                    MotionEvent.ACTION_DOWN -> {
                        startX = params.x
                        startY = params.y
                        touchX = event.rawX
                        touchY = event.rawY
                        moved = false
                        return true
                    }
                    MotionEvent.ACTION_MOVE -> {
                        val dx = (event.rawX - touchX).toInt()
                        val dy = (event.rawY - touchY).toInt()
                        if (abs(dx) > 6 || abs(dy) > 6) moved = true
                        params.x = startX + dx
                        params.y = startY + dy
                        wm.updateViewLayout(container, params)
                        return true
                    }
                    MotionEvent.ACTION_UP -> {
                        if (!moved) {
                            drawer.visibility = if (drawer.visibility == View.VISIBLE) View.GONE else View.VISIBLE
                        }
                        return true
                    }
                }
                return false
            }
        })

        try {
            wm.addView(container, params)
            hudContainer = container
            hudPillText = pill
            drawerView = drawer
            isHudVisible = true
            updatePillBadgeText()
        } catch (_: Throwable) {
        }
    }

    private fun showSecurePeekOverlay() {
        val wm = windowManager ?: return
        peekView?.let {
            try { wm.removeView(it) } catch (_: Throwable) {}
            peekView = null
        }

        val svc = CipherAccessibilityService.instance
        val (restoredText, count) = svc?.extractAndDemaskVisibleReplies()
            ?: ("Enable CipherGateway Accessibility Service to inspect screen tokens." to 0)

        val panel = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(14), dp(14), dp(14), dp(14))
            background = roundedBg("#F7051F20", "#10B981", 16)
        }
        panel.addView(TextView(this).apply {
            text = "RAM-ONLY DE-MASKED VIEW ($count tokens restored)"
            textSize = 13f
            setTextColor(Color.parseColor("#34D399"))
        })
        val scroll = ScrollView(this).apply {
            val lp = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                dp(220)
            ).apply { topMargin = dp(8) }
            layoutParams = lp
        }
        scroll.addView(TextView(this).apply {
            text = restoredText
            textSize = 12f
            setTextColor(Color.parseColor("#ECFDF5"))
        })
        panel.addView(scroll)
        panel.addView(TextView(this).apply {
            text = "Close (FLAG_SECURE · Zero Disk)"
            textSize = 12f
            gravity = Gravity.CENTER
            setTextColor(Color.parseColor("#ECFDF5"))
            background = roundedBg("#235347", "#10B981", 10)
            setPadding(dp(10), dp(8), dp(10), dp(8))
            val lp = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = dp(10) }
            layoutParams = lp
            setOnClickListener {
                try { wm.removeView(panel) } catch (_: Throwable) {}
                if (peekView === panel) peekView = null
            }
        })

        val params = WindowManager.LayoutParams(
            dp(300),
            WindowManager.LayoutParams.WRAP_CONTENT,
            overlayWindowType(),
            WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE or WindowManager.LayoutParams.FLAG_SECURE,
            PixelFormat.TRANSLUCENT
        ).apply {
            gravity = Gravity.CENTER
        }
        try {
            wm.addView(panel, params)
            peekView = panel
        } catch (_: Throwable) {
        }
    }

    private fun detachFloatingHud() {
        val wm = windowManager ?: return
        hudContainer?.let {
            try { wm.removeView(it) } catch (_: Throwable) {}
        }
        peekView?.let {
            try { wm.removeView(it) } catch (_: Throwable) {}
        }
        hudContainer = null
        hudPillText = null
        drawerView = null
        peekView = null
        isHudVisible = false
    }

    private fun updatePillBadgeText() {
        val pill = hudPillText ?: return
        if (!prefs.shieldEnabled) {
            pill.text = "SHIELD · OFF"
            pill.background = roundedBg("#CC1F2937", "#6B7280", 20)
            return
        }
        val leaks = TelemetryHub.instance.totalLeaksPrevented
        val blocks = TelemetryHub.instance.totalInjectionsBlocked
        pill.text = "SHIELD · $leaks/${blocks}"
        pill.background = roundedBg("#CC051F20", "#10B981", 20)
    }

    private fun flash(message: String, isAlert: Boolean) {
        mainHandler.post {
            val pill = hudPillText ?: return@post
            pill.text = message
            pill.background = if (isAlert) {
                roundedBg("#E67F1D1D", "#F43F5E", 20)
            } else {
                roundedBg("#E6064E3B", "#34D399", 20)
            }
            mainHandler.postDelayed({ updatePillBadgeText() }, 2400L)
        }
    }

    private fun ensureNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
            val channel = NotificationChannel(
                CHANNEL_ID,
                "CipherGateway Sentinel",
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = "Persistent on-device Zero-Trust AI Firewall"
            }
            nm.createNotificationChannel(channel)
        }
    }

    private fun buildNotification(): Notification {
        val openIntent = Intent(this, MainActivity::class.java)
        val pendingFlags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        } else {
            PendingIntent.FLAG_UPDATE_CURRENT
        }
        val pi = PendingIntent.getActivity(this, 0, openIntent, pendingFlags)
        val proxyPort = proxyServer?.boundPort ?: 8080
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle("CipherGateway Shield Active")
            .setContentText("Guarding AI apps in RAM · Local /v1 proxy :$proxyPort")
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentIntent(pi)
            .setOngoing(true)
            .build()
    }

    companion object {
        const val CHANNEL_ID = "ciphergateway_sentinel_channel"
        const val NOTIF_ID = 4097
        const val ACTION_SYNC_CONFIG = "com.ciphergateway.shield.SYNC_CONFIG"
        const val ACTION_SHOW_HUD = "com.ciphergateway.shield.SHOW_HUD"
        const val ACTION_HIDE_HUD = "com.ciphergateway.shield.HIDE_HUD"

        @Volatile
        var instance: FloatingHudService? = null
            private set

        @Volatile
        var isHudVisible: Boolean = false
            private set

        @Volatile
        var proxyServer: LocalProxyServer? = null
            private set

        @Volatile
        var activeAiAppLabel: String = "Standby"
            private set

        fun updateActiveApp(appName: String) {
            activeAiAppLabel = appName
        }

        fun flashStatus(message: String, isAlert: Boolean) {
            instance?.flash(message, isAlert)
        }
    }
}
