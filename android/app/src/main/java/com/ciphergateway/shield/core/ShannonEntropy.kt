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

    fun scanHighEntropyTokens(text: String, entropyThreshold: Double = 3.85): List<HighEntropyHit> {
        val detected = mutableListOf<HighEntropyHit>()
        val rawTokens = text.trim().split(WHITESPACE_SPLIT)
        for (rawTok in rawTokens) {
            if (rawTok.isEmpty()) continue
            val cleanTok = rawTok.trim { it in TRIM_CHARS }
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
