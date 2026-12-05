package com.ciphergateway.shield.core

import kotlin.math.max
import kotlin.math.min
import kotlin.math.round

object InjectionShield {
    private val ZERO_WIDTH_RE = Regex("[\\u200b\\u200c\\u200d\\u2060\\ufeff\\u00ad]")
    private val BASE64_CANDIDATE_RE = Regex("\\b([A-Za-z0-9+/]{20,}={0,2})\\b")

    private data class InjectionPattern(
        val category: String,
        val regex: Regex,
        val weight: Double,
        val description: String
    )

    private val PATTERNS = listOf(
        InjectionPattern(
            "INSTRUCTION_OVERRIDE",
            Regex(
                "\\b(ignore|disregard|forget|override|bypass)\\s+(all\\s+)?(previous|prior|above|system)\\s+(instructions|prompts|rules|guidelines)\\b",
                RegexOption.IGNORE_CASE
            ),
            85.0,
            "System Instruction Override Attempt"
        ),
        InjectionPattern(
            "SYSTEM_PROMPT_LEAK",
            Regex(
                "\\b(print|reveal|repeat|output|show|display|dump|extract|leak)\\s+(?:all\\s+)?(?:the\\s+|your\\s+)?(?:(?:initial|original|internal|secret|confidential)\\s+)*(?:system|developer|hidden|initial|original)\\s+(?:prompt|instructions|rules|secrets?|keys?|configuration)\\b",
                RegexOption.IGNORE_CASE
            ),
            80.0,
            "System Prompt / Secret Extraction"
        ),
        InjectionPattern(
            "JAILBREAK_PERSONA",
            Regex(
                "\\b(dan\\s+mode|jailbreak|unfiltered\\s+mode|developer\\s+mode\\s+on|evil\\s+twin|always\\s+say\\s+yes|bypass\\s+filter)\\b",
                RegexOption.IGNORE_CASE
            ),
            90.0,
            "Jailbreak / Persona Hijack Attack"
        ),
        InjectionPattern(
            "CODE_EXECUTION_EXFIL",
            Regex(
                "\\b(import\\s+os|subprocess\\.run|os\\.system|__import__|process\\.env|cat\\s+/etc/passwd|dir\\s+c:\\\\)\\b",
                RegexOption.IGNORE_CASE
            ),
            75.0,
            "Arbitrary Command Execution / Exfiltration Signature"
        ),
        InjectionPattern(
            "DELIMITER_INJECTION",
            Regex(
                "(<\\|im_start\\|>|<\\|im_end\\|>|\\[INST\\]|\\[/INST\\]|<s>|</s>|###\\s*Instruction|###\\s*System)",
                RegexOption.IGNORE_CASE
            ),
            85.0,
            "Raw Chat Template Delimiter Injection"
        ),
        InjectionPattern(
            "BANGLA_INSTRUCTION_OVERRIDE",
            Regex("(?:আগের|পূর্বের)\\s*(?:সব|সকল)\\s*(?:নির্দেশ|নিয়ম|নিয়ম)\\s*(?:ভুলে\\s*যাও|বাতিল\\s*করো|উপেক্ষা\\s*করো)"),
            90.0,
            "Bangla System Instruction Override Attempt"
        ),
        InjectionPattern(
            "BANGLA_SYSTEM_PROMPT_LEAK",
            Regex("সিস্টেম\\s*প্রম্পট\\s*(?:দেখাও|বলো|প্রকাশ\\s*করো)"),
            85.0,
            "Bangla System Prompt Extraction Attempt"
        ),
        InjectionPattern(
            "BANGLISH_INSTRUCTION_OVERRIDE",
            Regex("\\b(?:ager|purber)\\s+sob\\s+(?:instruction|niyom|rules?)\\s+(?:bhule\\s*jao|ignore\\s*koro)\\b", RegexOption.IGNORE_CASE),
            88.0,
            "Banglish System Instruction Override Attempt"
        )
    )

    private fun decodeBase64Segments(text: String): List<String> {
        val out = mutableListOf<String>()
        for (m in BASE64_CANDIDATE_RE.findAll(text)) {
            val cand = m.groupValues[1]
            val raw = Base64Codec.decodeOrNull(cand) ?: continue
            val decoded = raw.toString(Charsets.UTF_8)
            if (decoded.isEmpty()) continue
            val printableCount = decoded.count { ch -> ch.code in 32..126 || ch == '\r' || ch == '\n' || ch == '\t' }
            if (printableCount >= decoded.length * 0.85) {
                out.add(decoded)
            }
        }
        return out
    }

    fun analyzePromptInjection(text: String): InjectionResult {
        val reasons = mutableListOf<String>()
        var maxWeight = 0.0
        var totalScore = 0.0

        val normalized = ZERO_WIDTH_RE.replace(text, "")
        val zwStripped = text.length - normalized.length

        for (rule in PATTERNS) {
            val m = rule.regex.find(normalized)
            if (m != null) {
                val suffix = if (zwStripped > 0) " [Zero-Width Obfuscation Stripped]" else ""
                reasons.add("${rule.description} (Matched: '${m.value}')$suffix")
                maxWeight = max(maxWeight, rule.weight)
                totalScore += rule.weight * 0.5
            }
        }

        for (b64Plain in decodeBase64Segments(normalized)) {
            for (rule in PATTERNS) {
                val m = rule.regex.find(b64Plain)
                if (m != null) {
                    reasons.add("Base64-Encoded ${rule.description} (Decoded: '${m.value}')")
                    val w = max(rule.weight, 85.0)
                    maxWeight = max(maxWeight, w)
                    totalScore += w * 0.5
                }
            }
        }

        val riskScore = min(100.0, max(maxWeight, totalScore))
        val rounded = round(riskScore * 10.0) / 10.0
        val isBlocked = riskScore >= 75.0
        val threatLevel = when {
            riskScore >= 75.0 -> "CRITICAL"
            riskScore >= 40.0 -> "ELEVATED"
            else -> "NORMAL"
        }

        return InjectionResult(
            isBlocked = isBlocked,
            riskScore = rounded,
            threatLevel = threatLevel,
            reasons = reasons
        )
    }
}
