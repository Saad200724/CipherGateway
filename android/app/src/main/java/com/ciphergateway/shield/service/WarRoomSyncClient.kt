package com.ciphergateway.shield.service

import org.json.JSONArray
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import java.util.concurrent.Executors

/**
 * Pure JVM HTTP War-Room Sync client: forwards sanitized-only events from Android Shield
 * to the Windows Desktop / Web SOC War-Room over local Wi-Fi/Hotspot without touching disk.
 */
object WarRoomSyncClient {
    @Volatile
    var targetHost: String = ""

    @Volatile
    var deviceLabel: String = "Android-CipherShield"

    private val executor = Executors.newSingleThreadExecutor { r ->
        Thread(r, "CipherWarRoomSync").apply { isDaemon = true }
    }

    private fun normalizeBaseUrl(rawHost: String): String {
        val h = rawHost.trim().removeSuffix("/")
        if (h.isBlank()) return ""
        val withProto = if (h.startsWith("http://") || h.startsWith("https://")) h else "http://$h"
        val hostPart = withProto.substringAfter("://")
        return if (':' in hostPart) withProto else "$withProto:8000"
    }

    fun pingWarRoom(rawHost: String): Boolean {
        val base = normalizeBaseUrl(rawHost)
        if (base.isBlank()) return false
        return try {
            val conn = (URL("$base/health").openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                connectTimeout = 1500
                readTimeout = 1500
            }
            val code = conn.responseCode
            conn.disconnect()
            code == 200
        } catch (_: Throwable) {
            false
        }
    }

    fun pushWiretapAsync(channel: String, sanitizedPayload: String, maskCount: Int) {
        val base = normalizeBaseUrl(targetHost)
        if (base.isBlank()) return
        executor.submit {
            postIngest(
                base = base,
                eventType = if (maskCount > 0) "PII_MASKED" else "CLEAN_PASSTHROUGH",
                channel = channel,
                sanitizedPayload = sanitizedPayload,
                maskCount = maskCount,
                redactionCount = 0,
                riskScore = 0.0,
                threats = emptyList(),
                latencyMs = 0.3
            )
        }
    }

    fun pushEventAsync(
        eventType: String,
        channel: String,
        sanitizedPayload: String,
        maskCount: Int,
        redactionCount: Int,
        riskScore: Double,
        threats: List<String>,
        latencyMs: Double
    ) {
        val base = normalizeBaseUrl(targetHost)
        if (base.isBlank()) return
        executor.submit {
            postIngest(base, eventType, channel, sanitizedPayload, maskCount, redactionCount, riskScore, threats, latencyMs)
        }
    }

    private fun postIngest(
        base: String,
        eventType: String,
        channel: String,
        sanitizedPayload: String,
        maskCount: Int,
        redactionCount: Int,
        riskScore: Double,
        threats: List<String>,
        latencyMs: Double
    ) {
        try {
            val payload = JSONObject().apply {
                put("device_name", deviceLabel)
                put("event_type", eventType)
                put("channel", channel)
                put("sanitized_payload", sanitizedPayload.take(900))
                put("mask_count", maskCount)
                put("redaction_count", redactionCount)
                put("risk_score", riskScore)
                put("threats", JSONArray(threats))
                put("latency_ms", latencyMs)
            }.toString().toByteArray(Charsets.UTF_8)

            val conn = (URL("$base/api/warroom/ingest").openConnection() as HttpURLConnection).apply {
                requestMethod = "POST"
                doOutput = true
                connectTimeout = 1500
                readTimeout = 1500
                setRequestProperty("Content-Type", "application/json")
            }
            conn.outputStream.use { it.write(payload) }
            conn.responseCode
            conn.disconnect()
        } catch (_: Throwable) {
        }
    }
}
