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

    private val bnDigits = "০১২৩৪৫৬৭৮৯"
    private val synthNamesEn = listOf(
        "Arif Chowdhury", "Nadia Rahman", "Tariq Mahmud",
        "Farhana Karim", "Samiul Haque", "Mehnaz Akter"
    )
    private val synthNamesBn = listOf("আরিফ চৌধুরী", "নাদিয়া রহমান", "তারিক মাহমুদ", "ফারহানা করিম")
    private val hasBnDigitRe = Regex("[\\u09E6-\\u09EF]")
    private val hasBnLetterRe = Regex("[\\u0980-\\u09FF]")
    private val nonDigitRe = Regex("\\D")

    private fun toBnDigits(ascii: String): String {
        val sb = StringBuilder(ascii.length)
        for (ch in ascii) {
            if (ch in '0'..'9') sb.append(bnDigits[ch - '0']) else sb.append(ch)
        }
        return sb.toString()
    }

    private fun luhnComplete16(prefix15: String): String {
        var total = 0
        for (i in prefix15.indices) {
            val d = prefix15[prefix15.length - 1 - i] - '0'
            if (i % 2 == 0) {
                val d2 = d * 2
                total += if (d2 > 9) d2 - 9 else d2
            } else {
                total += d
            }
        }
        val check = (10 - (total % 10)) % 10
        return "$prefix15$check"
    }

    private fun generateSyntheticTwin(valText: String, category: String, index: Int): String {
        val hasBn = hasBnDigitRe.containsMatchIn(valText)
        val pad4 = index.toString().padStart(4, '0')
        val pad6 = index.toString().padStart(6, '0')
        return when (category) {
            "PII_BD_PHONE" -> when {
                valText.startsWith("+") -> "+880190000$pad4"
                hasBn -> "০১৯০০০০${toBnDigits(pad4)}"
                else -> "0190000$pad4"
            }
            "PII_BD_NID" -> {
                val digitLen = nonDigitRe.replace(BanglaDlp.normalizeBengaliDigits(valText), "").length
                val base = when (digitLen) {
                    10 -> "590000$pad4"
                    17 -> "1980261000000$pad4"
                    else -> "198000000$pad4"
                }
                if (hasBn) toBnDigits(base) else base
            }
            "FINANCIAL_CARD" -> {
                val pan = luhnComplete16("40000000000$pad4")
                when {
                    '-' in valText -> "${pan.substring(0, 4)}-${pan.substring(4, 8)}-${pan.substring(8, 12)}-${pan.substring(12)}"
                    ' ' in valText -> "${pan.substring(0, 4)} ${pan.substring(4, 8)} ${pan.substring(8, 12)} ${pan.substring(12)}"
                    else -> pan
                }
            }
            "PII_EMAIL" -> "user.twin$index@example.org"
            "CREDENTIAL_OPENAI" -> "sk-proj-ciphertwin${index.toString().padStart(20, '0')}"
            "CREDENTIAL_AWS" -> "AKIACIPHERTWIN$pad6"
            "CREDENTIAL_DB_URI" -> "postgresql://synth_user:synth_pass_$index@127.0.0.1:5432/sandbox_db"
            "INFRA_INTERNAL_IP" -> "198.51.100.${(index % 250) + 1}"
            "PII_PERSON_NAME" -> {
                if (hasBnLetterRe.containsMatchIn(valText)) {
                    val base = synthNamesBn[(index - 1) % synthNamesBn.size]
                    if (index > synthNamesBn.size) "$base $index" else base
                } else {
                    val base = synthNamesEn[(index - 1) % synthNamesEn.size]
                    if (index > synthNamesEn.size) "$base $index" else base
                }
            }
            "KYC_IBAN" -> "DE89370400440532$pad6"
            else -> "SYNTH_SEC_${pad4}X9"
        }
    }

    @Synchronized
    fun maskText(
        text: String,
        entities: List<DetectedThreat>,
        sessionId: String,
        syntheticMode: Boolean = false
    ): Pair<String, List<AppliedMasking>> {
        cleanupExpired()
        val sessionData = vault.getOrPut(sessionId) { VaultSession() }
        latestSessionId = sessionId

        val protectedSpans = activeTokenSpans(text)
        val valid = entities.filter { e ->
            e.value.isNotEmpty() &&
                e.start >= 0 &&
                e.end > e.start &&
                !isActiveToken(e.value) &&
                protectedSpans.none { (ps, pe) -> e.start < pe && e.end > ps }
        }.sortedWith(compareBy<DetectedThreat>({ it.start }, { -it.end }))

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
                val created = if (syntheticMode) {
                    generateSyntheticTwin(e.value, e.category, counter)
                } else {
                    "{{CIPHER_${e.category}_$counter}}"
                }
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
        val sortedEntries = sessionData.tokenToReal.entries.sortedByDescending { it.key.length }
        for ((token, realVal) in sortedEntries) {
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
            for ((token, realVal) in session.tokenToReal.entries.sortedByDescending { it.key.length }) {
                if (out.contains(token)) {
                    out = out.replace(token, realVal)
                    restoredCount++
                }
            }
        }
        return out to restoredCount
    }

    private val cipherTokRe = Regex("\\{\\{CIPHER_[A-Z0-9_]+\\}\\}")

    @Synchronized
    fun isActiveToken(candidate: String): Boolean {
        if (candidate.isEmpty()) return false
        if (candidate.startsWith("{{CIPHER_") && candidate.endsWith("}}")) return true
        cleanupExpired()
        return vault.values.any { session -> session.tokenToReal.containsKey(candidate) }
    }

    private fun activeTokenSpans(text: String): List<Pair<Int, Int>> {
        if (text.isEmpty()) return emptyList()
        val spans = mutableListOf<Pair<Int, Int>>()
        for (m in cipherTokRe.findAll(text)) {
            spans.add(m.range.first to (m.range.last + 1))
        }
        val tokens = linkedSetOf<String>()
        for (session in vault.values) {
            for (tok in session.tokenToReal.keys) {
                if (tok.isNotEmpty() && !tok.startsWith("{{CIPHER_")) tokens.add(tok)
            }
        }
        for (tok in tokens.sortedByDescending { it.length }) {
            var idx = text.indexOf(tok)
            while (idx != -1) {
                spans.add(idx to (idx + tok.length))
                idx = text.indexOf(tok, idx + tok.length)
            }
        }
        return spans
    }

    @Synchronized
    fun containsAnyActiveToken(text: String): Boolean {
        if (text.isBlank()) return false
        cleanupExpired()
        for (session in vault.values) {
            for (token in session.tokenToReal.keys) {
                if (text.contains(token)) return true
            }
        }
        return false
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
