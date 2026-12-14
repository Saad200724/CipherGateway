package com.ciphergateway.shield.service

import com.ciphergateway.shield.core.CipherDetector
import com.ciphergateway.shield.core.InjectionShield
import com.ciphergateway.shield.core.TelemetryHub
import com.ciphergateway.shield.core.VaultManager
import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.URL
import java.util.Locale
import java.util.concurrent.Callable
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/**
 * Embedded Zero-Dependency Local HTTP/1.1 Security Gateway (default 127.0.0.1:8080,
 * or 0.0.0.0:8080 when LAN hotspot demo mode is toggled on).
 * Supports /health, /api/status, /api/process, /api/demask,
 * 1-line OpenAI/Ollama reverse proxy /v1/chat/completions, /api/gateway/wiretap,
 * and /api/gateway/audit-export.
 */
class LocalProxyServer(
    var port: Int = 8080,
    @Volatile var bindAllInterfaces: Boolean = false
) {
    @Volatile
    var isRunning: Boolean = false
        private set

    var boundPort: Int = port
        private set

    private var serverSocket: ServerSocket? = null
    private var acceptThread: Thread? = null
    private var pool: ExecutorService? = null
    private var sanitizePool: ExecutorService = Executors.newCachedThreadPool()

    private fun <T> runFailClosed(timeoutMs: Long = 4000L, block: () -> T): T {
        if (sanitizePool.isShutdown) {
            sanitizePool = Executors.newCachedThreadPool()
        }
        val future = sanitizePool.submit(Callable { block() })
        return try {
            future.get(timeoutMs, TimeUnit.MILLISECONDS)
        } catch (t: Throwable) {
            future.cancel(true)
            throw IllegalStateException("HTTP 403 Blocked by CipherGateway: ${t.message ?: t.javaClass.simpleName}", t)
        }
    }

    @Synchronized
    fun start(): Boolean {
        if (isRunning) return true
        return try {
            val addr = if (bindAllInterfaces) {
                InetAddress.getByName("0.0.0.0")
            } else {
                InetAddress.getByName("127.0.0.1")
            }
            val ss = ServerSocket()
            ss.reuseAddress = true
            ss.bind(InetSocketAddress(addr, port), 50)
            serverSocket = ss
            boundPort = ss.localPort
            isRunning = true
            val executor = Executors.newFixedThreadPool(6)
            pool = executor
            acceptThread = Thread({
                while (isRunning && !ss.isClosed) {
                    try {
                        val client = ss.accept()
                        executor.submit { handleClient(client) }
                    } catch (_: Throwable) {
                        if (!isRunning) break
                    }
                }
            }, "CipherLocalProxyAccept").apply {
                isDaemon = true
                start()
            }
            true
        } catch (_: Throwable) {
            stop()
            false
        }
    }

    @Synchronized
    fun stop() {
        isRunning = false
        try {
            serverSocket?.close()
        } catch (_: Throwable) {
        }
        serverSocket = null
        try {
            pool?.shutdownNow()
        } catch (_: Throwable) {
        }
        pool = null
        try {
            sanitizePool.shutdownNow()
        } catch (_: Throwable) {
        }
    }

    private fun readHttpRequest(input: InputStream): Triple<String, Map<String, String>, ByteArray>? {
        val bis = BufferedInputStream(input)
        val headerBuf = ByteArrayOutputStream()
        var state = 0
        var b: Int
        while (bis.read().also { b = it } != -1) {
            headerBuf.write(b)
            state = when (state) {
                0 -> if (b == '\r'.code) 1 else 0
                1 -> if (b == '\n'.code) 2 else if (b == '\r'.code) 1 else 0
                2 -> if (b == '\r'.code) 3 else 0
                3 -> if (b == '\n'.code) 4 else if (b == '\r'.code) 1 else 0
                else -> 0
            }
            if (state == 4 || headerBuf.size() > 65536) break
        }
        if (headerBuf.size() == 0) return null
        val headerStr = headerBuf.toString("UTF-8")
        val lines = headerStr.split("\r\n")
        if (lines.isEmpty()) return null
        val requestLine = lines[0]
        val headers = HashMap<String, String>()
        for (i in 1 until lines.size) {
            val line = lines[i]
            if (line.isBlank()) break
            val idx = line.indexOf(':')
            if (idx > 0) {
                headers[line.substring(0, idx).trim().lowercase(Locale.US)] =
                    line.substring(idx + 1).trim()
            }
        }
        val contentLen = headers["content-length"]?.toIntOrNull()?.coerceIn(0, 2 * 1024 * 1024) ?: 0
        val body = ByteArray(contentLen)
        var readTotal = 0
        while (readTotal < contentLen) {
            val n = bis.read(body, readTotal, contentLen - readTotal)
            if (n <= 0) break
            readTotal += n
        }
        val actualBody = if (readTotal == contentLen) body else body.copyOf(readTotal)
        return Triple(requestLine, headers, actualBody)
    }

    private fun writeHttpResponse(
        out: OutputStream,
        statusCode: Int,
        statusText: String,
        contentType: String,
        bodyBytes: ByteArray,
        extraHeaders: Map<String, String> = emptyMap()
    ) {
        val sb = StringBuilder()
        sb.append("HTTP/1.1 ").append(statusCode).append(' ').append(statusText).append("\r\n")
        sb.append("Content-Type: ").append(contentType).append("\r\n")
        sb.append("Content-Length: ").append(bodyBytes.size).append("\r\n")
        sb.append("Access-Control-Allow-Origin: *\r\n")
        sb.append("Access-Control-Allow-Headers: *\r\n")
        sb.append("Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n")
        sb.append("Connection: close\r\n")
        for ((k, v) in extraHeaders) {
            sb.append(k).append(": ").append(v).append("\r\n")
        }
        sb.append("\r\n")
        out.write(sb.toString().toByteArray(Charsets.UTF_8))
        out.write(bodyBytes)
        out.flush()
    }

    private fun handleClient(socket: Socket) {
        try {
            socket.soTimeout = 15000
            val req = readHttpRequest(socket.getInputStream()) ?: return
            val (requestLine, headers, bodyBytes) = req
            val parts = requestLine.split(' ')
            if (parts.size < 2) return
            val method = parts[0].uppercase(Locale.US)
            val fullTarget = parts[1]
            val qIdx = fullTarget.indexOf('?')
            val path = if (qIdx >= 0) fullTarget.substring(0, qIdx) else fullTarget
            val query = if (qIdx >= 0) fullTarget.substring(qIdx + 1) else ""
            val out = socket.getOutputStream()

            if (method == "OPTIONS") {
                writeHttpResponse(out, 204, "No Content", "text/plain", ByteArray(0))
                return
            }

            when {
                method == "GET" && (path == "/health" || path == "/") -> {
                    val json = JSONObject().apply {
                        put("status", "healthy")
                        put("platform", "Android On-Device Kotlin Core")
                        put("port", boundPort)
                        put("lan_exposed", bindAllInterfaces)
                        put("total_requests_shielded", TelemetryHub.instance.totalRequests)
                        put("leaks_prevented", TelemetryHub.instance.totalLeaksPrevented)
                        put("injections_blocked", TelemetryHub.instance.totalInjectionsBlocked)
                    }.toString().toByteArray(Charsets.UTF_8)
                    writeHttpResponse(out, 200, "OK", "application/json", json)
                }

                method == "GET" && path == "/api/status" -> {
                    val json = JSONObject().apply {
                        put("service", "CipherGateway Android Mobile Firewall")
                        put("status", "ONLINE")
                        put("port", boundPort)
                        put("active_ram_tokens", VaultManager.instance.getActiveTokenCount())
                        put("audit_chain_valid", TelemetryHub.instance.verifyChain())
                    }.toString().toByteArray(Charsets.UTF_8)
                    writeHttpResponse(out, 200, "OK", "application/json", json)
                }

                method == "GET" && path == "/api/gateway/wiretap" -> {
                    val arr = JSONArray()
                    for (w in TelemetryHub.instance.getWiretapSnapshot(25)) {
                        arr.put(JSONObject().apply {
                            put("id", w.id)
                            put("timestamp", w.timestamp)
                            put("channel", w.channel)
                            put("sanitized_payload", w.sanitizedPayload)
                            put("mask_count", w.maskCount)
                        })
                    }
                    val resp = JSONObject().put("wiretap_log", arr).toString().toByteArray(Charsets.UTF_8)
                    writeHttpResponse(out, 200, "OK", "application/json", resp)
                }

                method == "GET" && path == "/api/gateway/audit-export" -> {
                    val fmt = if (query.contains("html", ignoreCase = true)) "html" else "json"
                    val report = TelemetryHub.instance.exportAuditReport(fmt)
                    val mime = if (fmt == "html") "text/html; charset=utf-8" else "application/json"
                    writeHttpResponse(out, 200, "OK", mime, report.toByteArray(Charsets.UTF_8))
                }

                method == "POST" && (path == "/api/process" || path == "/api/gateway/inspect") -> {
                    val bodyStr = bodyBytes.toString(Charsets.UTF_8)
                    val obj = if (bodyStr.isNotBlank()) JSONObject(bodyStr) else JSONObject()
                    val prompt = obj.optString("prompt", obj.optString("text", ""))
                    val t0 = System.nanoTime()
                    val inj = InjectionShield.analyzePromptInjection(prompt)
                    if (inj.isBlocked) {
                        val dtMs = (System.nanoTime() - t0) / 1_000_000.0
                        TelemetryHub.instance.recordWiretap("ANDROID_PROXY -> /api/process", "[HTTP 403 QUARANTINED] Adversarial Injection Blocked", 0)
                        TelemetryHub.instance.recordEvent(
                            "INJECTION_BLOCKED",
                            mapOf("risk_score" to inj.riskScore, "channel" to "ANDROID_LOCAL_PROXY", "action" to "BLOCKED"),
                            dtMs
                        )
                        val err = JSONObject().apply {
                            put("error", "CIPHERGATEWAY_INJECTION_SHIELD_TRIGGERED")
                            put("risk_score", inj.riskScore)
                            put("reasons", JSONArray(inj.reasons))
                        }.toString().toByteArray(Charsets.UTF_8)
                        writeHttpResponse(out, 403, "Forbidden", "application/json", err)
                        return
                    }
                    val sid = VaultManager.instance.createSession()
                    val useSynthetic = obj.optString("mask_mode", "token").equals("synthetic", ignoreCase = true) ||
                        headers["x-cipher-mask-mode"]?.equals("synthetic", ignoreCase = true) == true
                    val threats = CipherDetector.detectAllThreats(prompt)
                    val (sanitized, applied) = VaultManager.instance.maskText(prompt, threats, sid, syntheticMode = useSynthetic)
                    val dtMs = (System.nanoTime() - t0) / 1_000_000.0
                    TelemetryHub.instance.recordWiretap("ANDROID_PROXY -> /api/process", sanitized, applied.size)
                    TelemetryHub.instance.recordEvent(
                        if (applied.isNotEmpty()) "PII_MASKED" else "CLEAN_PASSTHROUGH",
                        mapOf("mask_count" to applied.size, "channel" to "ANDROID_LOCAL_PROXY", "tokens" to applied.map { it.token }),
                        dtMs
                    )
                    val tokenMapObj = JSONObject(VaultManager.instance.getTokenMap(sid))
                    val threatsArr = JSONArray()
                    for (t in threats) {
                        threatsArr.put(JSONObject().apply {
                            put("category", t.category)
                            put("description", t.description)
                            put("confidence", t.confidence)
                        })
                    }
                    val resp = JSONObject().apply {
                        put("status", if (applied.isNotEmpty()) "MASKED" else "CLEAN")
                        put("session_id", sid)
                        put("sanitized_prompt", sanitized)
                        put("masked_text", sanitized)
                        put("masking_count", applied.size)
                        put("detected_threats", threatsArr)
                        put("token_map", tokenMapObj)
                        put("latency_ms", dtMs)
                    }.toString().toByteArray(Charsets.UTF_8)
                    writeHttpResponse(out, 200, "OK", "application/json", resp)
                }

                method == "POST" && path == "/api/demask" -> {
                    val obj = JSONObject(bodyBytes.toString(Charsets.UTF_8))
                    val text = obj.optString("text", "")
                    val sid = obj.optString("session_id", "")
                    val restored = if (sid.isNotBlank()) {
                        VaultManager.instance.demaskText(text, sid)
                    } else {
                        VaultManager.instance.demaskAnySession(text).first
                    }
                    val resp = JSONObject().put("demasked_text", restored).toString().toByteArray(Charsets.UTF_8)
                    writeHttpResponse(out, 200, "OK", "application/json", resp)
                }

                method == "POST" && path == "/v1/chat/completions" -> {
                    handleOpenAiCompletions(headers, bodyBytes, out)
                }

                else -> {
                    val err = JSONObject().put("error", "Not Found: $path").toString().toByteArray(Charsets.UTF_8)
                    writeHttpResponse(out, 404, "Not Found", "application/json", err)
                }
            }
        } catch (t: Throwable) {
            try {
                val err = JSONObject().apply {
                    put("error", "CIPHERGATEWAY_FAIL_CLOSED_BLOCK")
                    put("message", "HTTP 403 Blocked by CipherGateway: ${t.message ?: t.javaClass.simpleName}")
                }.toString().toByteArray(Charsets.UTF_8)
                writeHttpResponse(socket.getOutputStream(), 403, "Forbidden", "application/json", err)
            } catch (_: Throwable) {
            }
        } finally {
            try {
                socket.close()
            } catch (_: Throwable) {
            }
        }
    }

    private fun handleOpenAiCompletions(
        headers: Map<String, String>,
        bodyBytes: ByteArray,
        out: OutputStream
    ) {
        val t0 = System.nanoTime()
        val reqJson: JSONObject
        val sid = VaultManager.instance.createSession()
        var totalMasked = 0
        val sanitizedSummaries = mutableListOf<String>()

        try {
            val sanitizedPair = runFailClosed(4000L) {
                val parsed = JSONObject(bodyBytes.toString(Charsets.UTF_8))
                val messages = parsed.optJSONArray("messages") ?: JSONArray()
                val useSynthetic = parsed.optString("mask_mode", "token").equals("synthetic", ignoreCase = true) ||
                    headers["x-cipher-mask-mode"]?.equals("synthetic", ignoreCase = true) == true

                for (i in 0 until messages.length()) {
                    val msg = messages.getJSONObject(i)
                    val rawContent = msg.opt("content")
                    if (rawContent is String) {
                        val inj = InjectionShield.analyzePromptInjection(rawContent)
                        if (inj.isBlocked) {
                            return@runFailClosed Pair(inj, parsed)
                        }
                        val threats = CipherDetector.detectAllThreats(rawContent)
                        val (sanitized, applied) = VaultManager.instance.maskText(rawContent, threats, sid, syntheticMode = useSynthetic)
                        msg.put("content", sanitized)
                        totalMasked += applied.size
                        sanitizedSummaries.add(sanitized)
                    } else if (rawContent is JSONArray) {
                        for (pIdx in 0 until rawContent.length()) {
                            val part = rawContent.optJSONObject(pIdx) ?: continue
                            if (part.optString("type") == "text") {
                                val txt = part.optString("text", "")
                                val inj = InjectionShield.analyzePromptInjection(txt)
                                if (inj.isBlocked) {
                                    return@runFailClosed Pair(inj, parsed)
                                }
                                val threats = CipherDetector.detectAllThreats(txt)
                                val (sanitized, applied) = VaultManager.instance.maskText(txt, threats, sid, syntheticMode = useSynthetic)
                                part.put("text", sanitized)
                                totalMasked += applied.size
                                sanitizedSummaries.add(sanitized)
                            }
                        }
                    }
                }
                Pair(null, parsed)
            }

            val blockedInj = sanitizedPair.first
            if (blockedInj != null) {
                val dtMs = (System.nanoTime() - t0) / 1_000_000.0
                TelemetryHub.instance.recordWiretap("OPENAI_PROXY -> /v1/chat/completions", "[HTTP 403 QUARANTINED] ${blockedInj.reasons.firstOrNull() ?: "Blocked"}", 0)
                TelemetryHub.instance.recordEvent("INJECTION_BLOCKED", mapOf("risk_score" to blockedInj.riskScore, "channel" to "ANDROID_OPENAI_PROXY"), dtMs)
                val err = JSONObject().apply {
                    put("error", "CIPHERGATEWAY_INJECTION_SHIELD_TRIGGERED")
                    put("risk_score", blockedInj.riskScore)
                    put("reasons", JSONArray(blockedInj.reasons))
                }.toString().toByteArray(Charsets.UTF_8)
                writeHttpResponse(out, 403, "Forbidden", "application/json", err)
                return
            }
            reqJson = sanitizedPair.second
        } catch (t: Throwable) {
            val err = JSONObject().apply {
                put("error", "CIPHERGATEWAY_FAIL_CLOSED_BLOCK")
                put("message", t.message ?: "HTTP 403 Blocked by CipherGateway")
            }.toString().toByteArray(Charsets.UTF_8)
            writeHttpResponse(out, 403, "Forbidden", "application/json", err)
            return
        }

        val upstreamHeader = headers["x-cipher-upstream"] ?: "mock"
        val shouldDemask = headers["x-cipher-demask"]?.equals("false", ignoreCase = true) != true
        val outboundSummary = sanitizedSummaries.joinToString(" | ")
        TelemetryHub.instance.recordWiretap("ANDROID_OPENAI_PROXY -> $upstreamHeader", outboundSummary, totalMasked)

        val dtMs = (System.nanoTime() - t0) / 1_000_000.0
        if (totalMasked > 0) {
            TelemetryHub.instance.recordEvent(
                "PII_MASKED",
                mapOf("mask_count" to totalMasked, "model" to reqJson.optString("model", "auto"), "channel" to "ANDROID_OPENAI_PROXY"),
                dtMs
            )
        }

        if (upstreamHeader.equals("mock", ignoreCase = true)) {
            val tokensSeen = VaultManager.instance.getTokenMap(sid).keys
            val rawReply = "Mobile Zero-Trust KYC Compliance Verified. Cloud observed only sanitized tokens " +
                "[${if (tokensSeen.isNotEmpty()) tokensSeen.joinToString(", ") else "none"}]. Zero raw PII leaked."
            val finalReply = if (shouldDemask) VaultManager.instance.demaskText(rawReply, sid) else rawReply
            val resp = JSONObject().apply {
                put("id", "chatcmpl-android-${sid.take(8)}")
                put("object", "chat.completion")
                put("model", reqJson.optString("model", "cipher-mobile-mock"))
                put("choices", JSONArray().put(JSONObject().apply {
                    put("index", 0)
                    put("message", JSONObject().apply {
                        put("role", "assistant")
                        put("content", finalReply)
                    })
                    put("finish_reason", "stop")
                }))
                put("cipher_audit", JSONObject().apply {
                    put("upstream", "mock")
                    put("masked_count", totalMasked)
                    put("upstream_received_prompt", outboundSummary)
                    put("raw_upstream_reply", rawReply)
                })
            }.toString().toByteArray(Charsets.UTF_8)
            writeHttpResponse(
                out, 200, "OK", "application/json", resp,
                mapOf("X-Cipher-Session" to sid, "X-Cipher-Masked-Count" to totalMasked.toString())
            )
            return
        }

        val upstreamBase = when (upstreamHeader.lowercase(Locale.US)) {
            "openai" -> "https://api.openai.com/v1"
            "ollama" -> "http://127.0.0.1:11434/v1"
            else -> upstreamHeader.trimEnd('/')
        }
        val sanitizedBytes = reqJson.toString().toByteArray(Charsets.UTF_8)
        val conn = (URL("$upstreamBase/chat/completions").openConnection() as HttpURLConnection).apply {
            requestMethod = "POST"
            doOutput = true
            connectTimeout = 10000
            readTimeout = 30000
            setFixedLengthStreamingMode(sanitizedBytes.size)
            setRequestProperty("Content-Type", "application/json")
            setRequestProperty("Content-Length", sanitizedBytes.size.toString())
            headers["authorization"]?.let { setRequestProperty("Authorization", it) }
        }
        conn.outputStream.use { it.write(sanitizedBytes) }
        val status = conn.responseCode
        val stream = if (status in 200..299) conn.inputStream else conn.errorStream
        val rawUpstream = stream?.readBytes()?.toString(Charsets.UTF_8) ?: "{}"
        val upstreamObj = try {
            JSONObject(rawUpstream)
        } catch (_: Throwable) {
            null
        }
        if (upstreamObj != null && shouldDemask && upstreamObj.has("choices")) {
            val choices = upstreamObj.getJSONArray("choices")
            for (i in 0 until choices.length()) {
                val c = choices.getJSONObject(i)
                val msg = c.optJSONObject("message")
                val content = msg?.optString("content", null)
                if (msg != null && content != null) {
                    msg.put("content", VaultManager.instance.demaskText(content, sid))
                }
            }
        }
        val finalBytes = (upstreamObj?.toString() ?: rawUpstream).toByteArray(Charsets.UTF_8)
        writeHttpResponse(out, status, "OK", "application/json", finalBytes)
    }
}
