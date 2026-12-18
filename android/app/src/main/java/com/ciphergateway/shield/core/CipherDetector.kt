package com.ciphergateway.shield.core

object CipherDetector {
    private val OCR_BULLET_RE = Regex("^\\d+\\.[A-Za-z]")
    private val OCR_CAMEL_WORD_RE = Regex("[A-Z][a-z]{3,}")
    private val CIPHER_TOKEN_RE = Regex("\\{\\{CIPHER_[A-Z0-9_]+\\}\\}")
    private val URL_SPAN_RE = Regex("(?:https?://|www\\.)[^\\s<>\"')\\]}]+", RegexOption.IGNORE_CASE)
    private val SECRET_QUERY_MARKERS = listOf(
        "token=", "key=", "secret=", "password=", "passwd=", "apikey=", "api_key=", "access_token=", "auth=", "jwt="
    )
    private val ALWAYS_MASK_IN_URL_CATS = setOf(
        "CREDENTIAL_OPENAI", "CREDENTIAL_AWS", "CREDENTIAL_GITHUB",
        "CREDENTIAL_HUGGINGFACE", "CREDENTIAL_GOOGLE", "CREDENTIAL_DB_URI", "CREDENTIAL_JWT"
    )

    private fun findSafeUrlSpans(text: String): List<IntRange> {
        val spans = mutableListOf<IntRange>()
        for (m in URL_SPAN_RE.findAll(text)) {
            val low = m.value.lowercase()
            if (low.contains("://") && low.substringAfter("://").substringBefore("/").contains("@")) continue
            if (SECRET_QUERY_MARKERS.any { low.contains(it) }) continue
            spans.add(m.range)
        }
        return spans
    }

    fun detectAllThreats(text: String, ocrMode: Boolean = false): List<DetectedThreat> {
        if (text.isBlank()) return emptyList()

        val candidates = mutableListOf<DetectedThreat>()
        candidates.addAll(RegexRules.scanRegexEntities(text))
        candidates.addAll(BanglaDlp.scanBanglaEntities(text))
        candidates.addAll(ContextNlp.scanContextualNlpEntities(text))

        val entropyMatches = ShannonEntropy.scanHighEntropyTokens(text, entropyThreshold = 4.3)
        for (em in entropyMatches) {
            val token = em.token
            if (token.startsWith("{{CIPHER_")) continue
            if (ocrMode) {
                if (OCR_BULLET_RE.containsMatchIn(token)) continue
                if (OCR_CAMEL_WORD_RE.findAll(token).count() >= 3) continue
                if (token.length < 16 || !token.any { it.isDigit() }) continue
            }
            var searchFrom = 0
            while (true) {
                val idx = text.indexOf(token, searchFrom)
                if (idx == -1) break
                val endIdx = idx + token.length
                val overlapsCipher = CIPHER_TOKEN_RE.findAll(text).any { m ->
                    idx < m.range.last + 1 && endIdx > m.range.first
                }
                if (!overlapsCipher) {
                    candidates.add(
                        DetectedThreat(
                            value = token,
                            start = idx,
                            end = endIdx,
                            category = "HIGH_ENTROPY_SECRET",
                            description = "Shannon Entropy: ${em.entropy} bits/char",
                            confidence = 0.92
                        )
                    )
                }
                searchFrom = idx + token.length
            }
        }

        val safeUrlSpans = findSafeUrlSpans(text)
        val prioritized = candidates
            .filter {
                it.value.isNotEmpty() &&
                    it.start >= 0 &&
                    it.end > it.start &&
                    (ALWAYS_MASK_IN_URL_CATS.contains(it.category) ||
                        safeUrlSpans.none { u -> it.start < u.last + 1 && it.end > u.first })
            }
            .sortedWith(
                compareBy<DetectedThreat>(
                    { -it.confidence },
                    { -(it.end - it.start) },
                    { it.start }
                )
            )

        val selected = mutableListOf<DetectedThreat>()
        val occupied = mutableListOf<Pair<Int, Int>>()
        for (c in prioritized) {
            if (occupied.any { (os, oe) -> c.start < oe && c.end > os }) continue
            occupied.add(c.start to c.end)
            selected.add(c)
        }
        selected.sortBy { it.start }
        return selected
    }
}
