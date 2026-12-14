package com.ciphergateway.shield.core

import kotlin.math.ln
import kotlin.math.round

data class HighEntropyHit(
    val token: String,
    val entropy: Double,
    val length: Int,
    val reason: String
)

object ShannonEntropy {
    private val WHITESPACE_SPLIT = Regex("\\s+")
    private const val TRIM_CHARS = " \t\n\r\"'()[]{}:;,<>=?.!"
    private val LN2 = ln(2.0)

    fun calculateShannonEntropy(text: String): Double {
        if (text.isEmpty()) return 0.0
        val freq = HashMap<Char, Int>()
        for (ch in text) {
            freq[ch] = (freq[ch] ?: 0) + 1
        }
        var entropy = 0.0
        val total = text.length.toDouble()
        for (count in freq.values) {
            val p = count / total
            entropy -= p * (ln(p) / LN2)
        }
        return round(entropy * 10000.0) / 10000.0
    }

    private val SECRET_QUERY_MARKERS = listOf("token=", "key=", "secret=", "password=", "apikey=", "api_key=", "access_token=", "auth=")
    private val SAFE_EXTS = listOf(".png", ".jpg", ".jpeg", ".gif", ".webp", ".pdf", ".docx", ".xlsx", ".exe", ".py", ".kt", ".js", ".ts", ".html", ".css", ".md", ".txt")

    private fun isSafeUrlOrPath(token: String): Boolean {
        val low = token.lowercase()
        if (low.startsWith("http://") || low.startsWith("https://") || low.startsWith("www.") || low.contains("://")) {
            val afterScheme = low.substringAfter("://", "")
            val authority = afterScheme.substringBefore("/")
            if (afterScheme.isNotEmpty() && authority.contains("@")) return false
            if (SECRET_QUERY_MARKERS.any { low.contains(it) }) return false
            return true
        }
        if ((token.length >= 3 && token[0].isLetter() && (token.startsWith(":\\", 1) || token.startsWith(":/", 1))) ||
            token.startsWith("/Users/") || token.startsWith("/home/") || token.startsWith("/usr/")
        ) {
            return true
        }
        if (token.contains("\\") || SAFE_EXTS.any { low.endsWith(it) }) return true
        return false
    }

    fun scanHighEntropyTokens(text: String, entropyThreshold: Double = 3.85): List<HighEntropyHit> {
        val detected = mutableListOf<HighEntropyHit>()
        val rawTokens = text.trim().split(WHITESPACE_SPLIT)
        for (rawTok in rawTokens) {
            if (rawTok.isEmpty()) continue
            val cleanTok = rawTok.trim { it in TRIM_CHARS }
            if (isSafeUrlOrPath(cleanTok)) continue
            if (cleanTok.length >= 12) {
                val entropy = calculateShannonEntropy(cleanTok)
                val uniqueRatio = cleanTok.toSet().size.toDouble() / cleanTok.length.toDouble()
                val hasLetters = cleanTok.any { it.isLetter() }
                val hasDigits = cleanTok.any { it.isDigit() }
                val thresh = if (hasLetters && hasDigits && cleanTok.length >= 14) 3.65 else entropyThreshold
                if (entropy >= thresh && uniqueRatio > 0.40) {
                    detected.add(
                        HighEntropyHit(
                            token = cleanTok,
                            entropy = entropy,
                            length = cleanTok.length,
                            reason = "High Shannon Entropy ($entropy >= $thresh)"
                        )
                    )
                }
            }
        }
        return detected
    }
}
