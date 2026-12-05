package com.ciphergateway.shield.vision

import com.ciphergateway.shield.core.AppliedMasking
import com.ciphergateway.shield.core.CipherDetector
import com.ciphergateway.shield.core.DetectedThreat
import com.ciphergateway.shield.core.InjectionShield
import com.ciphergateway.shield.core.TelemetryHub
import com.ciphergateway.shield.core.VaultManager

data class FileSanitizeResult(
    val filename: String,
    val isBlocked: Boolean,
    val blockReasons: List<String>,
    val sanitizedContent: String,
    val appliedMaskings: List<AppliedMasking>,
    val detectedThreats: List<DetectedThreat>,
    val latencyMs: Double
)

object FileSanitizer {
    const val MAX_FILE_BYTES = 2 * 1024 * 1024

    fun sanitizeTextFile(filename: String, rawText: String, syntheticMode: Boolean = false): FileSanitizeResult {
        val t0 = System.nanoTime()
        val inj = InjectionShield.analyzePromptInjection(rawText)
        if (inj.isBlocked) {
            val dtMs = (System.nanoTime() - t0) / 1_000_000.0
            TelemetryHub.instance.recordWiretap(
                "FILE_DLP ($filename)",
                "[HTTP 403 QUARANTINED] Indirect injection blocked in $filename",
                0
            )
            TelemetryHub.instance.recordEvent(
                "INJECTION_BLOCKED",
                mapOf("filename" to filename, "risk_score" to inj.riskScore, "action" to "FILE_QUARANTINED"),
                dtMs
            )
            return FileSanitizeResult(
                filename = filename,
                isBlocked = true,
                blockReasons = inj.reasons,
                sanitizedContent = "",
                appliedMaskings = emptyList(),
                detectedThreats = emptyList(),
                latencyMs = dtMs
            )
        }

        val sid = VaultManager.instance.createSession()
        val threats = CipherDetector.detectAllThreats(rawText)
        val (sanitized, applied) = VaultManager.instance.maskText(rawText, threats, sid, syntheticMode = syntheticMode)
        val dtMs = (System.nanoTime() - t0) / 1_000_000.0

        TelemetryHub.instance.recordWiretap("FILE_DLP ($filename)", sanitized, applied.size)
        TelemetryHub.instance.recordEvent(
            if (applied.isNotEmpty()) "FILE_DLP_SANITIZED" else "FILE_SCANNED_CLEAN",
            mapOf(
                "filename" to filename,
                "mask_count" to applied.size,
                "tokens" to applied.map { it.token },
                "threats" to applied.map { it.description }
            ),
            dtMs
        )
        return FileSanitizeResult(
            filename = filename,
            isBlocked = false,
            blockReasons = emptyList(),
            sanitizedContent = sanitized,
            appliedMaskings = applied,
            detectedThreats = threats,
            latencyMs = dtMs
        )
    }
}
