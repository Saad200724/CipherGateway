package com.ciphergateway.shield.core

object ContextNlp {
    private val NON_NAME_WORDS = setOf(
        "a", "an", "the", "and", "or", "but", "for", "with", "without", "from", "to", "in", "on", "at",
        "by", "of", "as", "is", "was", "are", "were", "has", "have", "had", "will", "would", "can",
        "could", "should", "may", "might", "that", "this", "these", "those", "who", "whom", "whose",
        "which", "what", "when", "where", "why", "how", "records", "record", "data", "details", "info",
        "information", "profile", "account", "accounts", "subscription", "billing", "payment", "card",
        "credit", "debit", "visa", "mastercard", "amex", "number", "numbers", "phone", "mobile", "email",
        "address", "nid", "id", "passport", "ssn", "portal", "system", "verification", "status", "report",
        "history", "notes", "file", "files", "document", "documents", "upload", "request", "ticket",
        "issue", "support", "service", "team", "onboarding", "privacy", "security", "access", "token",
        "key", "password", "secret", "confidential", "internal", "production", "staging", "server"
    )

    private val STOP_CLAUSE_WORDS = setOf(
        "on", "for", "in", "at", "to", "from", "with", "and", "or", "before", "after", "please", "because"
    )

    private val CIPHER_TOKEN_RE = Regex("\\{\\{CIPHER_[A-Z0-9_]+\\}\\}")

    private val PEM_KEY_RE = Regex(
        "-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\\s\\S]+?-----END [A-Z0-9 ]*PRIVATE KEY-----"
    )

    private val QUOTED_SECRET_RE = Regex(
        "\\b(?:password|passphrase|passcode|secret\\s+phrase|master\\s+key|pin\\s+code|wifi\\s+password)\\s*(?:is|was|:|=)\\s*[\"']([^\"'\\n]{3,80})[\"']",
        RegexOption.IGNORE_CASE
    )

    private val NL_PASSPHRASE_RE = Regex(
        "\\b(?:password|passphrase|passcode|secret\\s+phrase|wifi\\s+password)\\s*(?:is|was|:|=)\\s*([^\\s,;.\\n\"']+(?:\\s+[^\\s,;.\\n\"']+){0,4})",
        RegexOption.IGNORE_CASE
    )

    private val CVV_PIN_RE = Regex(
        "\\b(?:cvv2?|cvc2?|security\\s+code|pin(?:\\s+code)?)\\s*(?:is|:|=|#)?\\s*(\\d{3,6})\\b",
        RegexOption.IGNORE_CASE
    )

    private val TITLE_NAME_RE = Regex(
        "\\b(?:Mr\\.|Mrs\\.|Ms\\.|Dr\\.|Prof\\.|Md\\.)\\s+([A-Z][a-zA-Z'\\-]+(?:\\s+[A-Z][a-zA-Z'\\-]+){0,2})(?![A-Za-z])"
    )

    private val ROLE_NAME_RE = Regex(
        "\\b(?:patient|customer|employee|cardholder|applicant|client|recipient|user|member|student|beneficiary|name)\\s*(?::|\\bis\\b)?\\s+([A-Z][a-zA-Z'\\-]+(?:\\s+(?:[A-Z][a-zA-Z'\\-]+|[A-Z]))?(?:\\s+[A-Z][a-zA-Z'\\-]+)?)(?![a-zA-Z0-9_])",
        RegexOption.IGNORE_CASE
    )

    private val MRN_PHI_RE = Regex(
        "\\b(?:MRN|Medical\\s+Record(?:\\s+Number|\\s+No)?|Patient\\s+ID|Chart\\s+ID)\\s*(?::|=|#|\\bis\\b)?\\s*([A-Z]{0,4}-?\\d{4,12})\\b",
        RegexOption.IGNORE_CASE
    )

    private val DIAGNOSIS_PHI_RE = Regex(
        "\\b(?:diagnosed\\s+with|diagnosis(?:\\s+is|\\s*:)|suffering\\s+from|tested\\s+positive\\s+for|prescribed)\\s+([A-Za-z][A-Za-z0-9\\s\\-]{2,45}?)(?=(?:[.,;\\n]|(?:\\s+(?:and|with|for|at|on|in|by|since|from)\\b)))",
        RegexOption.IGNORE_CASE
    )

    private val SSN_RE = Regex(
        "\\b((?!000|666|9\\d{2})\\d{3}-(?!00)\\d{2}-(?!0000)\\d{4})\\b"
    )

    private val PASSPORT_RE = Regex(
        "\\b(?:passport(?:\\s+(?:no|num|number|id|#))?)\\s*(?:is|:|=|#)?\\s*([A-Z]{1,2}\\d{6,9}|\\d{9})\\b",
        RegexOption.IGNORE_CASE
    )

    private val INTERNAL_IP_RE = Regex(
        "(?<![\\d.])((?:192\\.168\\.\\d{1,3}\\.\\d{1,3}|10\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}|172\\.(?:1[6-9]|2\\d|3[01])\\.\\d{1,3}\\.\\d{1,3})(?::\\d{1,5})?)(?![\\d.])"
    )

    private val WHITESPACE_RE = Regex("\\s+")

    private fun overlapsCipherToken(text: String, start: Int, end: Int): Boolean {
        for (m in CIPHER_TOKEN_RE.findAll(text)) {
            if (start < m.range.last + 1 && end > m.range.first) return true
        }
        return false
    }

    private fun trimNaturalPassphrase(rawPhrase: String): String {
        val words = rawPhrase.trim().split(WHITESPACE_RE)
        val kept = mutableListOf<String>()
        for (i in words.indices) {
            val w = words[i]
            if (i > 0 && w.lowercase() in STOP_CLAUSE_WORDS) break
            kept.add(w)
        }
        return kept.joinToString(" ")
    }

    private fun filterPersonName(candidate: String): String {
        val words = candidate.trim().split(WHITESPACE_RE)
        val kept = mutableListOf<String>()
        for (w in words) {
            val cleanW = w.trim('.', ',').lowercase()
            if (cleanW.isEmpty() || cleanW in NON_NAME_WORDS) break
            if (!w[0].isUpperCase()) break
            kept.add(w)
        }
        if (kept.isEmpty()) return ""
        if (kept.size == 1 && kept[0].trim('.').length <= 1) return ""
        return kept.joinToString(" ")
    }

    private fun addMatch(
        matches: MutableList<DetectedThreat>,
        occupied: MutableList<Pair<Int, Int>>,
        text: String,
        valText: String,
        start: Int,
        end: Int,
        category: String,
        description: String,
        confidence: Double
    ) {
        if (valText.isEmpty() || start < 0 || end <= start) return
        if (overlapsCipherToken(text, start, end)) return
        if (occupied.any { (os, oe) -> start < oe && end > os }) return
        occupied.add(start to end)
        matches.add(
            DetectedThreat(
                value = valText,
                start = start,
                end = end,
                category = category,
                description = description,
                confidence = confidence
            )
        )
    }

    fun scanContextualNlpEntities(text: String): List<DetectedThreat> {
        if (text.isBlank()) return emptyList()
        val matches = mutableListOf<DetectedThreat>()
        val occupied = mutableListOf<Pair<Int, Int>>()

        for (m in PEM_KEY_RE.findAll(text)) {
            addMatch(
                matches, occupied, text,
                m.value, m.range.first, m.range.last + 1,
                "CREDENTIAL_PASSPHRASE", "PEM Private Key Block", 0.99
            )
        }

        for (m in QUOTED_SECRET_RE.findAll(text)) {
            val grp = m.groups[1] ?: continue
            val trimmed = grp.value.trim()
            if (trimmed.length >= 3) {
                addMatch(
                    matches, occupied, text,
                    trimmed, grp.range.first, grp.range.first + trimmed.length,
                    "CREDENTIAL_PASSPHRASE", "Natural-Language Quoted Password / Passphrase", 0.94
                )
            }
        }

        for (m in NL_PASSPHRASE_RE.findAll(text)) {
            val grp = m.groups[1] ?: continue
            val trimmed = trimNaturalPassphrase(grp.value)
            if (trimmed.length >= 3 && !trimmed.startsWith("{{CIPHER_")) {
                addMatch(
                    matches, occupied, text,
                    trimmed, grp.range.first, grp.range.first + trimmed.length,
                    "CREDENTIAL_PASSPHRASE", "Contextual Password / Passphrase Disclosure", 0.91
                )
            }
        }

        for (m in CVV_PIN_RE.findAll(text)) {
            val grp = m.groups[1] ?: continue
            addMatch(
                matches, occupied, text,
                grp.value, grp.range.first, grp.range.last + 1,
                "CREDENTIAL_PASSPHRASE", "Card Security Code (CVV/CVC) or PIN", 0.96
            )
        }

        for (m in SSN_RE.findAll(text)) {
            val grp = m.groups[1] ?: continue
            addMatch(
                matches, occupied, text,
                grp.value, grp.range.first, grp.range.last + 1,
                "PII_SSN", "US Social Security Number (SSN)", 0.97
            )
        }

        for (m in PASSPORT_RE.findAll(text)) {
            val grp = m.groups[1] ?: continue
            if (grp.value.any { it.isDigit() }) {
                addMatch(
                    matches, occupied, text,
                    grp.value, grp.range.first, grp.range.last + 1,
                    "PII_PASSPORT", "Contextual Passport Identifier", 0.93
                )
            }
        }

        for (m in MRN_PHI_RE.findAll(text)) {
            val grp = m.groups[1] ?: continue
            addMatch(
                matches, occupied, text,
                grp.value, grp.range.first, grp.range.last + 1,
                "PII_MEDICAL_PHI", "Medical Record / Patient ID (HIPAA PHI)", 0.95
            )
        }

        for (m in DIAGNOSIS_PHI_RE.findAll(text)) {
            val grp = m.groups[1] ?: continue
            val trimmed = grp.value.trim()
            if (trimmed.length >= 3) {
                addMatch(
                    matches, occupied, text,
                    trimmed, grp.range.first, grp.range.first + trimmed.length,
                    "PII_MEDICAL_PHI", "Clinical Diagnosis Disclosure (HIPAA PHI)", 0.88
                )
            }
        }

        for (m in INTERNAL_IP_RE.findAll(text)) {
            val grp = m.groups[1] ?: continue
            if (Validators.isValidIpv4Endpoint(grp.value)) {
                addMatch(
                    matches, occupied, text,
                    grp.value, grp.range.first, grp.range.last + 1,
                    "INFRA_INTERNAL_IP", "Internal RFC1918 IPv4 Endpoint", 0.95
                )
            }
        }

        for (m in TITLE_NAME_RE.findAll(text)) {
            val grp = m.groups[1] ?: continue
            val cleaned = filterPersonName(grp.value)
            if (cleaned.isNotEmpty()) {
                addMatch(
                    matches, occupied, text,
                    cleaned, grp.range.first, grp.range.first + cleaned.length,
                    "PII_PERSON_NAME", "Titled Person Name (Contextual NER)", 0.90
                )
            }
        }

        for (m in ROLE_NAME_RE.findAll(text)) {
            val grp = m.groups[1] ?: continue
            val cleaned = filterPersonName(grp.value)
            if (cleaned.isNotEmpty()) {
                addMatch(
                    matches, occupied, text,
                    cleaned, grp.range.first, grp.range.first + cleaned.length,
                    "PII_PERSON_NAME", "Contextual Role-Linked Person Name (NER)", 0.88
                )
            }
        }

        matches.sortBy { it.start }
        return matches
    }
}
