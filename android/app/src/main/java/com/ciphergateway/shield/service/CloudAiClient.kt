package com.ciphergateway.shield.service

import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedReader
import java.io.InputStreamReader
import java.io.OutputStreamWriter
import java.net.HttpURLConnection
import java.net.URL

object CloudAiClient {
    data class ProviderResult(
        val ok: Boolean,
        val replyText: String,
        val model: String,
        val latencyMs: Long,
        val error: String = ""
    )

    fun chatCompletion(
        provider: String,
        apiKey: String,
        sanitizedPrompt: String
    ): ProviderResult {
        val start = System.currentTimeMillis()
        val key = apiKey.trim()
        if (key.isEmpty()) {
            return ProviderResult(
                ok = false,
                replyText = "",
                model = provider,
                latencyMs = System.currentTimeMillis() - start,
                error = "API key is empty (held in RAM only)."
            )
        }
        return try {
            when (provider.lowercase()) {
                "gemini" -> callGemini(key, sanitizedPrompt, start)
                "openai" -> callOpenAiCompatible(
                    endpoint = "https://api.openai.com/v1/chat/completions",
                    model = "gpt-4o-mini",
                    apiKey = key,
                    prompt = sanitizedPrompt,
                    start = start
                )
                "groq" -> callOpenAiCompatible(
                    endpoint = "https://api.groq.com/openai/v1/chat/completions",
                    model = "llama-3.3-70b-versatile",
                    apiKey = key,
                    prompt = sanitizedPrompt,
                    start = start
                )
                else -> ProviderResult(
                    ok = false,
                    replyText = "",
                    model = provider,
                    latencyMs = System.currentTimeMillis() - start,
                    error = "Unsupported provider: $provider"
                )
            }
        } catch (e: Exception) {
            ProviderResult(
                ok = false,
                replyText = "",
                model = provider,
                latencyMs = System.currentTimeMillis() - start,
                error = e.message ?: e.javaClass.simpleName
            )
        }
    }

    private fun callGemini(apiKey: String, prompt: String, start: Long): ProviderResult {
        val model = "gemini-2.5-flash"
        val url = URL("https://generativelanguage.googleapis.com/v1beta/models/$model:generateContent")
        val payload = JSONObject().apply {
            put("systemInstruction", JSONObject().put("parts", JSONArray().put(JSONObject().put(
                "text",
                "Preserve any placeholder tokens like {{CIPHER_...}} or synthetic twin values verbatim in your answer so the local device vault can restore them."
            ))))
            put("contents", JSONArray().put(JSONObject().put("parts", JSONArray().put(JSONObject().put("text", prompt)))))
        }
        val conn = (url.openConnection() as HttpURLConnection).apply {
            requestMethod = "POST"
            connectTimeout = 15000
            readTimeout = 30000
            doOutput = true
            setRequestProperty("Content-Type", "application/json; charset=UTF-8")
            setRequestProperty("x-goog-api-key", apiKey)
        }
        OutputStreamWriter(conn.outputStream, Charsets.UTF_8).use { it.write(payload.toString()) }
        val code = conn.responseCode
        val body = readBody(conn, code)
        val latency = System.currentTimeMillis() - start
        if (code !in 200..299) {
            return ProviderResult(false, "", model, latency, "Gemini HTTP $code: ${body.take(220)}")
        }
        val json = JSONObject(body)
        val text = json.optJSONArray("candidates")
            ?.optJSONObject(0)
            ?.optJSONObject("content")
            ?.optJSONArray("parts")
            ?.optJSONObject(0)
            ?.optString("text", "")
            ?: ""
        if (text.isBlank()) {
            return ProviderResult(false, "", model, latency, "Empty response from Gemini.")
        }
        return ProviderResult(true, text, model, latency)
    }

    private fun callOpenAiCompatible(
        endpoint: String,
        model: String,
        apiKey: String,
        prompt: String,
        start: Long
    ): ProviderResult {
        val payload = JSONObject().apply {
            put("model", model)
            put("messages", JSONArray().apply {
                put(JSONObject().put("role", "system").put(
                    "content",
                    "Preserve any placeholder tokens like {{CIPHER_...}} or synthetic twin values verbatim in your answer so the local device vault can restore them."
                ))
                put(JSONObject().put("role", "user").put("content", prompt))
            })
        }
        val conn = (URL(endpoint).openConnection() as HttpURLConnection).apply {
            requestMethod = "POST"
            connectTimeout = 15000
            readTimeout = 30000
            doOutput = true
            setRequestProperty("Content-Type", "application/json; charset=UTF-8")
            setRequestProperty("Authorization", "Bearer $apiKey")
        }
        OutputStreamWriter(conn.outputStream, Charsets.UTF_8).use { it.write(payload.toString()) }
        val code = conn.responseCode
        val body = readBody(conn, code)
        val latency = System.currentTimeMillis() - start
        if (code !in 200..299) {
            return ProviderResult(false, "", model, latency, "$model HTTP $code: ${body.take(220)}")
        }
        val json = JSONObject(body)
        val text = json.optJSONArray("choices")
            ?.optJSONObject(0)
            ?.optJSONObject("message")
            ?.optString("content", "")
            ?: ""
        if (text.isBlank()) {
            return ProviderResult(false, "", model, latency, "Empty response from $model.")
        }
        return ProviderResult(true, text, model, latency)
    }

    private fun readBody(conn: HttpURLConnection, code: Int): String {
        val stream = if (code in 200..299) conn.inputStream else (conn.errorStream ?: conn.inputStream)
        return BufferedReader(InputStreamReader(stream, Charsets.UTF_8)).use { it.readText() }
    }
}
