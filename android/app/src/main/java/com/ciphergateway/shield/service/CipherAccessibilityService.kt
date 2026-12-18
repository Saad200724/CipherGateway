package com.ciphergateway.shield.service

import android.accessibilityservice.AccessibilityService
import android.accessibilityservice.AccessibilityServiceInfo
import android.content.Context
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.VibrationEffect
import android.os.Vibrator
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo
import com.ciphergateway.shield.core.CipherDetector
import com.ciphergateway.shield.core.InjectionShield
import com.ciphergateway.shield.core.TelemetryHub
import com.ciphergateway.shield.core.VaultManager
import kotlin.math.abs

/**
 * System-wide Zero-Root Accessibility Sentinel guarding ChatGPT, Gemini, Claude,
 * Grok, Perplexity, DeepSeek, Copilot, and mobile browsers in real time.
 */
class CipherAccessibilityService : AccessibilityService() {

    private lateinit var prefs: ShieldPreferences
    private val mainHandler = Handler(Looper.getMainLooper())
    private var pendingScanRunnable: Runnable? = null

    @Volatile
    private var lastObservedPackage: String? = null

    @Volatile
    private var lastTextLen: Int = 0

    @Volatile
    private var lastInjectedText: String = ""

    @Volatile
    private var lastInjectedAtMs: Long = 0L

    override fun onServiceConnected() {
        super.onServiceConnected()
        instance = this
        prefs = ShieldPreferences(this)
        val info = AccessibilityServiceInfo().apply {
            eventTypes = AccessibilityEvent.TYPE_VIEW_TEXT_CHANGED or
                AccessibilityEvent.TYPE_VIEW_FOCUSED or
                AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED
            feedbackType = AccessibilityServiceInfo.FEEDBACK_GENERIC
            flags = AccessibilityServiceInfo.FLAG_RETRIEVE_INTERACTIVE_WINDOWS or
                AccessibilityServiceInfo.FLAG_REPORT_VIEW_IDS
            notificationTimeout = 80
        }
        serviceInfo = info
    }

    override fun onDestroy() {
        pendingScanRunnable?.let { mainHandler.removeCallbacks(it) }
        if (instance === this) instance = null
        super.onDestroy()
    }

    override fun onInterrupt() {
        pendingScanRunnable?.let { mainHandler.removeCallbacks(it) }
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        if (event == null || !::prefs.isInitialized || !prefs.shieldEnabled) return
        val pkg = event.packageName?.toString() ?: return
        lastObservedPackage = pkg

        if (!TargetAiApps.isGuardedPackage(pkg, prefs.guardAllApps)) return

        if (event.eventType == AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED) {
            FloatingHudService.updateActiveApp(TargetAiApps.displayNameFor(pkg))
            return
        }

        if (!prefs.autoMaskTyping) return

        if (event.eventType == AccessibilityEvent.TYPE_VIEW_TEXT_CHANGED) {
            val joined = event.text?.joinToString("") ?: return
            if (joined.isBlank()) {
                lastTextLen = 0
                return
            }
            val now = System.currentTimeMillis()
            if (joined == lastInjectedText && (now - lastInjectedAtMs) < 1600L) {
                lastTextLen = joined.length
                return
            }
            val delta = abs(joined.length - lastTextLen)
            lastTextLen = joined.length

            pendingScanRunnable?.let { mainHandler.removeCallbacks(it) }
            val trailingMidDigits = Regex("[0-9\\u09E6-\\u09EF]{10,16}$").containsMatchIn(joined)
            val delayMs = when {
                delta >= 8 -> 0L
                trailingMidDigits -> 1300L
                else -> 450L
            }
            val runnable = Runnable {
                inspectFocusedInput(pkg)
            }
            pendingScanRunnable = runnable
            mainHandler.postDelayed(runnable, delayMs)
        }
    }

    private fun findFocusedEditableNode(): AccessibilityNodeInfo? {
        val root = rootInActiveWindow ?: return null
        val focused = root.findFocus(AccessibilityNodeInfo.FOCUS_INPUT)
        if (focused != null && focused.isEditable) return focused
        return findEditableDfs(root)
    }

    private fun findEditableDfs(node: AccessibilityNodeInfo?): AccessibilityNodeInfo? {
        if (node == null) return null
        if (node.isEditable && node.isFocused) return node
        for (i in 0 until node.childCount) {
            val hit = findEditableDfs(node.getChild(i))
            if (hit != null) return hit
        }
        return null
    }

    private fun setNodeTextAndCursorEnd(node: AccessibilityNodeInfo, newText: String): Boolean {
        lastInjectedText = newText
        lastInjectedAtMs = System.currentTimeMillis()
        val args = Bundle().apply {
            putCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE, newText)
        }
        val ok = node.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, args)
        if (ok) {
            val selArgs = Bundle().apply {
                putInt(AccessibilityNodeInfo.ACTION_ARGUMENT_SELECTION_START_INT, newText.length)
                putInt(AccessibilityNodeInfo.ACTION_ARGUMENT_SELECTION_END_INT, newText.length)
            }
            node.performAction(AccessibilityNodeInfo.ACTION_SET_SELECTION, selArgs)
        }
        return ok
    }

    private fun inspectFocusedInput(pkg: String): Int {
        val node = findFocusedEditableNode() ?: return 0
        val resId = node.viewIdResourceName?.lowercase() ?: ""
        if (
            resId.contains("url_bar") ||
            resId.contains("location_bar") ||
            resId.contains("omnibox") ||
            resId.contains("address_bar") ||
            resId.contains("edit_url_view")
        ) {
            return 0
        }
        val rawText = node.text?.toString() ?: return 0
        if (rawText.isBlank()) return 0
        val appLabel = TargetAiApps.displayNameFor(pkg)

        val t0 = System.nanoTime()
        val inj = InjectionShield.analyzePromptInjection(rawText)
        if (inj.isBlocked) {
            val dtMs = (System.nanoTime() - t0) / 1_000_000.0
            val blockedMsg = "[BLOCKED BY CIPHERGATEWAY: Adversarial Prompt Injection Quarantined]"
            setNodeTextAndCursorEnd(node, blockedMsg)
            TelemetryHub.instance.recordWiretap("AI_APP ($appLabel)", "[HTTP 403 QUARANTINED] ${inj.reasons.firstOrNull() ?: "Jailbreak Blocked"}", 0)
            TelemetryHub.instance.recordEvent(
                "INJECTION_BLOCKED",
                mapOf("risk_score" to inj.riskScore, "channel" to "AI_APP:$appLabel", "action" to "QUARANTINED"),
                dtMs
            )
            triggerHaptic(isAlert = true)
            FloatingHudService.flashStatus("BLOCKED ($appLabel)", isAlert = true)
            return -1
        }

        val threats = CipherDetector.detectAllThreats(rawText)
            .filter { !VaultManager.instance.isActiveToken(it.value) }
        if (threats.isEmpty()) return 0

        val sid = VaultManager.instance.createSession()
        val synthetic = prefs.ghostTwinMode
        val (sanitized, applied) = VaultManager.instance.maskText(rawText, threats, sid, syntheticMode = synthetic)
        val dtMs = (System.nanoTime() - t0) / 1_000_000.0
        if (applied.isNotEmpty() && sanitized != rawText) {
            setNodeTextAndCursorEnd(node, sanitized)
            TelemetryHub.instance.recordWiretap("AI_APP ($appLabel)", sanitized, applied.size)
            TelemetryHub.instance.recordEvent(
                if (applied.any { it.category == "HIGH_ENTROPY_SECRET" }) "HIGH_ENTROPY_INTERCEPTED" else "PII_MASKED",
                mapOf(
                    "mask_count" to applied.size,
                    "channel" to "AI_APP:$appLabel",
                    "tokens" to applied.map { it.token },
                    "threats" to applied.map { it.description }
                ),
                dtMs
            )
            triggerHaptic(isAlert = false)
            FloatingHudService.flashStatus("Shielded ${applied.size} ($appLabel)", isAlert = false)
            return applied.size
        }
        return 0
    }

    fun forceShieldFocusedInputNow(): Int {
        val pkg = lastObservedPackage ?: rootInActiveWindow?.packageName?.toString() ?: "active.app"
        return inspectFocusedInput(pkg)
    }

    fun extractAndDemaskVisibleReplies(): Pair<String, Int> {
        val root = rootInActiveWindow ?: return "No active screen window accessible." to 0
        val tokenSnippets = LinkedHashSet<String>()
        collectTokenTextDfs(root, tokenSnippets)
        if (tokenSnippets.isEmpty()) {
            return "No active tokens or Ghost Twins visible on the current screen." to 0
        }
        var totalRestored = 0
        val lines = mutableListOf<String>()
        for (snippet in tokenSnippets) {
            val (demasked, count) = VaultManager.instance.demaskAnySession(snippet)
            totalRestored += count
            lines.add(demasked)
        }
        return lines.joinToString("\n\n---\n\n") to totalRestored
    }

    private fun collectTokenTextDfs(node: AccessibilityNodeInfo?, out: MutableSet<String>) {
        if (node == null) return
        val txt = node.text?.toString()
        if (!txt.isNullOrBlank() && !node.isEditable &&
            (txt.contains("{{CIPHER_") || VaultManager.instance.containsAnyActiveToken(txt))
        ) {
            out.add(txt)
        }
        for (i in 0 until node.childCount) {
            collectTokenTextDfs(node.getChild(i), out)
        }
    }

    private fun triggerHaptic(isAlert: Boolean) {
        try {
            @Suppress("DEPRECATION")
            val vibrator = getSystemService(Context.VIBRATOR_SERVICE) as? Vibrator ?: return
            if (!vibrator.hasVibrator()) return
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                if (isAlert) {
                    vibrator.vibrate(VibrationEffect.createWaveform(longArrayOf(0, 120, 60, 140), -1))
                } else {
                    vibrator.vibrate(VibrationEffect.createOneShot(45, VibrationEffect.DEFAULT_AMPLITUDE))
                }
            } else {
                @Suppress("DEPRECATION")
                vibrator.vibrate(if (isAlert) 180L else 45L)
            }
        } catch (_: Throwable) {
        }
    }

    companion object {
        @Volatile
        var instance: CipherAccessibilityService? = null
            private set
    }
}
