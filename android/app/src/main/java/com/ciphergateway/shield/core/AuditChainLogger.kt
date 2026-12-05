package com.ciphergateway.shield.core

import java.security.MessageDigest
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import java.util.concurrent.CopyOnWriteArrayList
import kotlin.math.round

class AuditChainLogger {
    private val allowedAuditKeys = setOf(
        "mask_count", "tokens", "threats", "status", "redaction_count",
        "filename", "model", "shielded", "total_cases", "precision",
        "recall", "clean_fpr", "p50_ms", "risk_score", "action", "channel"
    )

    @Volatile
    var totalRequests: Long = 0L
        private set

    @Volatile
    var totalLeaksPrevented: Long = 0L
        private set

    @Volatile
    var totalInjectionsBlocked: Long = 0L
        private set

    @Volatile
    var highEntropySpikes: Long = 0L
        private set

    @Volatile
    var averageLatencyMs: Double = 0.0
        private set

    private var totalProcessingMs: Double = 0.0
    private var lastHash: String = "0".repeat(64)
    private val auditChain = mutableListOf<AuditEntry>()
    private val wiretapLog = mutableListOf<WiretapEntry>()
    private val listeners = CopyOnWriteArrayList<() -> Unit>()

    fun addListener(listener: () -> Unit) {
        listeners.addIfAbsent(listener)
    }

    fun removeListener(listener: () -> Unit) {
        listeners.remove(listener)
    }

    private fun notifyListeners() {
        for (l in listeners) {
            try {
                l.invoke()
            } catch (_: Throwable) {
            }
        }
    }

    private fun sha256Hex(input: String): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(input.toByteArray(Charsets.UTF_8))
        val sb = StringBuilder(digest.size * 2)
        for (b in digest) {
            val v = b.toInt() and 0xFF
            sb.append("0123456789abcdef"[v ushr 4])
            sb.append("0123456789abcdef"[v and 0x0F])
        }
        return sb.toString()
    }

    private fun utcIsoNow(): String {
        val df = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'", Locale.US)
        df.timeZone = TimeZone.getTimeZone("UTC")
        return df.format(Date())
    }

    private fun localHmsNow(): String {
        val df = SimpleDateFormat("HH:mm:ss", Locale.US)
        return df.format(Date())
    }

    private fun sanitizeMeta(details: Map<String, Any>): Map<String, Any> {
        val safe = LinkedHashMap<String, Any>()
        for (k in details.keys.sorted()) {
            if (k in allowedAuditKeys) {
                details[k]?.let { safe[k] = it }
            }
        }
        return safe
    }

    private fun jsonEscape(raw: String): String {
        val sb = StringBuilder(raw.length + 8)
        sb.append('"')
        for (ch in raw) {
            when (ch) {
                '\\' -> sb.append("\\\\")
                '"' -> sb.append("\\\"")
                '\n' -> sb.append("\\n")
                '\r' -> sb.append("\\r")
                '\t' -> sb.append("\\t")
                else -> if (ch.code < 32) sb.append(String.format(Locale.US, "\\u%04x", ch.code)) else sb.append(ch)
            }
        }
        sb.append('"')
        return sb.toString()
    }

    private fun canonicalMapJson(map: Map<String, Any>): String {
        val sortedKeys = map.keys.sorted()
        return sortedKeys.joinToString(",", "{", "}") { k ->
            val v = map[k]
            val valJson = when (v) {
                is Number, is Boolean -> v.toString()
                is Iterable<*> -> v.joinToString(",", "[", "]") { item -> jsonEscape(item.toString()) }
                else -> jsonEscape(v.toString())
            }
            "${jsonEscape(k)}:$valJson"
        }
    }

    private fun escapeHtml(raw: String): String {
        val sb = StringBuilder(raw.length)
        for (ch in raw) {
            when (ch) {
                '&' -> sb.append("&amp;")
                '<' -> sb.append("&lt;")
                '>' -> sb.append("&gt;")
                '"' -> sb.append("&quot;")
                '\'' -> sb.append("&#39;")
                else -> sb.append(ch)
            }
        }
        return sb.toString()
    }

    @Synchronized
    fun recordWiretap(channel: String, sanitizedPayload: String, maskCount: Int = 0): WiretapEntry {
        val entry = WiretapEntry(
            id = "WIRE-${System.currentTimeMillis()}",
            timestamp = localHmsNow(),
            channel = channel,
            sanitizedPayload = sanitizedPayload.take(1200),
            maskCount = maskCount
        )
        wiretapLog.add(entry)
        if (wiretapLog.size > 40) {
            wiretapLog.removeAt(0)
        }
        com.ciphergateway.shield.service.WarRoomSyncClient.pushWiretapAsync(
            channel = channel,
            sanitizedPayload = sanitizedPayload,
            maskCount = maskCount
        )
        notifyListeners()
        return entry
    }

    @Synchronized
    fun recordEvent(eventType: String, details: Map<String, Any>, latencyMs: Double): AuditEntry {
        totalRequests++
        totalProcessingMs += latencyMs
        averageLatencyMs = round((totalProcessingMs / totalRequests) * 100.0) / 100.0

        val maskCount = (details["mask_count"] as? Number)?.toLong() ?: 0L
        val redCount = (details["redaction_count"] as? Number)?.toLong() ?: 0L
        when (eventType) {
            "PII_MASKED", "FILE_DLP_SANITIZED" -> totalLeaksPrevented += maskCount
            "HIGH_ENTROPY_INTERCEPTED" -> {
                highEntropySpikes++
                totalLeaksPrevented += maskCount
            }
            "INJECTION_BLOCKED", "NCII_EXPLICIT_BLOCKED" -> totalInjectionsBlocked++
            "IMAGE_OPTICAL_PII_REDACTED" -> totalLeaksPrevented += maxOf(1L, redCount)
        }

        val tsIso = utcIsoNow()
        val safeMeta = sanitizeMeta(details)
        val roundedLat = round(latencyMs * 100.0) / 100.0
        val canonical = "$lastHash|$tsIso|$eventType|${canonicalMapJson(safeMeta)}"
        val entryHash = sha256Hex(canonical)

        val entry = AuditEntry(
            seq = auditChain.size + 1,
            timestamp = tsIso,
            eventType = eventType,
            latencyMs = roundedLat,
            metadata = safeMeta,
            prevHash = lastHash,
            sha256 = entryHash
        )
        lastHash = entryHash
        auditChain.add(entry)
        if (auditChain.size > 500) {
            auditChain.removeAt(0)
        }
        notifyListeners()
        return entry
    }

    @Synchronized
    fun verifyChain(): Boolean {
        if (auditChain.isEmpty()) return true
        var prev = auditChain[0].prevHash
        for (e in auditChain) {
            if (e.prevHash != prev) return false
            val canonical = "$prev|${e.timestamp}|${e.eventType}|${canonicalMapJson(e.metadata)}"
            val expected = sha256Hex(canonical)
            if (e.sha256 != expected) return false
            prev = expected
        }
        return true
    }

    @Synchronized
    fun getWiretapSnapshot(limit: Int = 25): List<WiretapEntry> {
        return wiretapLog.asReversed().take(limit)
    }

    @Synchronized
    fun getAuditSnapshot(): List<AuditEntry> = auditChain.toList()

    @Synchronized
    fun clearAllTelemetry() {
        wiretapLog.clear()
        auditChain.clear()
        lastHash = "0".repeat(64)
        totalRequests = 0L
        totalLeaksPrevented = 0L
        totalInjectionsBlocked = 0L
        highEntropySpikes = 0L
        totalProcessingMs = 0.0
        averageLatencyMs = 0.0
        notifyListeners()
    }

    @Synchronized
    fun exportAuditReport(fmt: String = "json"): String {
        val valid = verifyChain()
        val generatedAt = utcIsoNow()
        if (fmt.lowercase(Locale.US) == "html") {
            val rowsHtml = if (auditChain.isEmpty()) {
                "<tr><td colspan='6'>No security events recorded in active RAM session yet.</td></tr>"
            } else {
                auditChain.takeLast(80).joinToString("\n") { e ->
                    "<tr><td>${e.seq}</td><td>${escapeHtml(e.timestamp)}</td>" +
                        "<td><b>${escapeHtml(e.eventType)}</b></td><td>${e.latencyMs} ms</td>" +
                        "<td><code>${escapeHtml(canonicalMapJson(e.metadata))}</code></td>" +
                        "<td><code>${e.sha256.take(16)}...</code></td></tr>"
                }
            }
            return """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>CipherGateway Mobile Compliance Audit Certificate</title>
  <style>
    body { font-family: system-ui, sans-serif; background: #051F20; color: #DAF1DE; margin: 24px; }
    .card { background: #0B2B26; border: 1px solid #235347; border-radius: 16px; padding: 20px; max-width: 1000px; margin: auto; }
    h1 { margin-top: 0; color: #10B981; font-size: 20px; }
    .meta { display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; margin: 16px 0; }
    .stat { background: #051F20; padding: 10px; border-radius: 10px; border: 1px solid #163832; }
    table { width: 100%; border-collapse: collapse; margin-top: 14px; font-size: 12px; }
    th, td { border-bottom: 1px solid #163832; padding: 8px; text-align: left; }
    th { color: #8EB69B; }
    code { color: #DAF1DE; background: #051F20; padding: 2px 6px; border-radius: 4px; }
  </style>
</head>
<body>
  <div class="card">
    <h1>CipherGateway Android // Zero-Knowledge Audit Certificate</h1>
    <p>Generated: <b>${escapeHtml(generatedAt)}</b> &middot; Zero Disk Retention: <b>TRUE</b> &middot; SHA-256 Chain: <b>${if (valid) "VERIFIED" else "INVALID"}</b></p>
    <div class="meta">
      <div class="stat"><div>Total Shielded</div><h2>$totalRequests</h2></div>
      <div class="stat"><div>Leaks Prevented</div><h2>$totalLeaksPrevented</h2></div>
      <div class="stat"><div>Attacks Blocked</div><h2>$totalInjectionsBlocked</h2></div>
      <div class="stat"><div>SHA-256 Links</div><h2>${auditChain.size}</h2></div>
    </div>
    <table>
      <thead><tr><th>#</th><th>UTC Timestamp</th><th>Event</th><th>Latency</th><th>Metadata (Raw Secrets Omitted)</th><th>SHA-256 Link</th></tr></thead>
      <tbody>$rowsHtml</tbody>
    </table>
  </div>
</body>
</html>"""
        }

        val entriesJson = auditChain.joinToString(",") { e ->
            """{"seq":${e.seq},"timestamp":${jsonEscape(e.timestamp)},"event_type":${jsonEscape(e.eventType)},"latency_ms":${e.latencyMs},"metadata":${canonicalMapJson(e.metadata)},"prev_hash":${jsonEscape(e.prevHash)},"sha256":${jsonEscape(e.sha256)}}"""
        }
        return """{"service":"CipherGateway Android Zero-Trust DLP","generated_at":${jsonEscape(generatedAt)},"zero_disk_retention":true,"chain_valid":$valid,"total_entries":${auditChain.size},"metrics":{"total_requests":$totalRequests,"total_leaks_prevented":$totalLeaksPrevented,"total_injections_blocked":$totalInjectionsBlocked,"average_latency_ms":$averageLatencyMs},"audit_chain":[$entriesJson]}"""
    }
}

object TelemetryHub {
    val instance = AuditChainLogger()
}
