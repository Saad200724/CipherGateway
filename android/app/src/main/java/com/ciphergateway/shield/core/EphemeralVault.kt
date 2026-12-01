package com.ciphergateway.shield.core

import java.util.UUID
import java.util.concurrent.ConcurrentHashMap

class EphemeralVault(private val defaultTtlSeconds: Long = 600L) {
    private data class VaultSession(
        val tokenToReal: LinkedHashMap<String, String> = LinkedHashMap(),
        val realToToken: HashMap<String, String> = HashMap(),
        var createdAtMs: Long = System.currentTimeMillis()
    )

    private val vault = ConcurrentHashMap<String, VaultSession>()
    private var latestSessionId: String? = null

    @Synchronized
    fun createSession(sessionId: String? = null): String {
        val sid = sessionId ?: UUID.randomUUID().toString()
        vault[sid] = VaultSession()
        latestSessionId = sid
        return sid
    }

    @Synchronized
    fun cleanupExpired() {
        val now = System.currentTimeMillis()
        val ttlMs = defaultTtlSeconds * 1000L
        val it = vault.entries.iterator()
        while (it.hasNext()) {
            val entry = it.next()
            if (now - entry.value.createdAtMs > ttlMs) {
                it.remove()
            }
        }
    }

    @Synchronized
    fun maskText(
        text: String,
        entities: List<DetectedThreat>,
        sessionId: String
    ): Pair<String, List<AppliedMasking>> {
        cleanupExpired()
        val sessionData = vault.getOrPut(sessionId) { VaultSession() }
        latestSessionId = sessionId

        val valid = entities.filter { it.value.isNotEmpty() && it.start >= 0 && it.end > it.start }
            .sortedWith(compareBy<DetectedThreat>({ it.start }, { -it.end }))

        val nonOverlapping = mutableListOf<DetectedThreat>()
        var lastEnd = -1
        for (e in valid) {
            if (e.start >= lastEnd) {
                nonOverlapping.add(e)
                lastEnd = e.end
            }
        }

        var counter = sessionData.tokenToReal.size + 1
        val assignedTokens = mutableListOf<Pair<DetectedThreat, String>>()
        for (e in nonOverlapping) {
            val existing = sessionData.realToToken[e.value]
            val token = if (existing != null) {
                existing
            } else {
                val created = "{{CIPHER_${e.category}_$counter}}"
                sessionData.realToToken[e.value] = created
                sessionData.tokenToReal[created] = e.value
                counter++
                created
            }
            assignedTokens.add(e to token)
        }

        var sanitized = text
        val applied = mutableListOf<AppliedMasking>()
        for (i in assignedTokens.size - 1 downTo 0) {
            val (e, token) = assignedTokens[i]
            sanitized = sanitized.substring(0, e.start) + token + sanitized.substring(e.end)
            val preview = if (e.value.length > 6) {
                "${e.value.take(3)}...${e.value.takeLast(2)}"
            } else {
                "***"
            }
            applied.add(
                AppliedMasking(
                    token = token,
                    originalPreview = preview,
                    category = e.category,
                    description = e.description
                )
            )
        }
        applied.reverse()
        return sanitized to applied
    }

    @Synchronized
    fun demaskText(text: String, sessionId: String): String {
        val sessionData = vault[sessionId] ?: return text
        var out = text
        for ((token, realVal) in sessionData.tokenToReal) {
            out = out.replace(token, realVal)
        }
        return out
    }

    @Synchronized
    fun demaskAnySession(text: String): Pair<String, Int> {
        cleanupExpired()
        var out = text
        var restoredCount = 0
        // Apply latest session first, then all remaining active sessions
        val ordered = mutableListOf<VaultSession>()
        latestSessionId?.let { sid -> vault[sid]?.let { ordered.add(it) } }
        for ((sid, session) in vault) {
            if (sid != latestSessionId) ordered.add(session)
        }
        for (session in ordered) {
            for ((token, realVal) in session.tokenToReal) {
                if (out.contains(token)) {
                    out = out.replace(token, realVal)
                    restoredCount++
                }
            }
        }
        return out to restoredCount
    }

    @Synchronized
    fun getTokenMap(sessionId: String): Map<String, String> {
        return vault[sessionId]?.tokenToReal?.toMap() ?: emptyMap()
    }

    @Synchronized
    fun getActiveTokenCount(): Int {
        cleanupExpired()
        return vault.values.sumOf { it.tokenToReal.size }
    }

    @Synchronized
    fun flushSession(sessionId: String) {
        vault.remove(sessionId)
    }

    @Synchronized
    fun panicFlushAll(): Int {
        val count = getActiveTokenCount()
        vault.clear()
        latestSessionId = null
        return count
    }
}

object VaultManager {
    val instance = EphemeralVault()
}
