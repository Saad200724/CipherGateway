package com.ciphergateway.shield.core

object RegexRules {
    private data class PatternRule(
        val category: String,
        val description: String,
        val regex: Regex,
        val confidence: Double,
        val useGroup1: Boolean = false,
        val validator: ((String) -> Boolean)? = null
    )

    private val NON_DIGIT = Regex("\\D")

    private val RULES = listOf(
        PatternRule(
            category = "CREDENTIAL_OPENAI",
            description = "OpenAI / Anthropic API Key",
            regex = Regex("\\b(sk-(?:proj-|ant-|admin-|test-)?[a-zA-Z0-9_\\-]{16,})\\b"),
            confidence = 0.99,
            useGroup1 = true
        ),
        PatternRule(
            category = "CREDENTIAL_AWS",
            description = "AWS Access Key",
            regex = Regex("\\b(AKIA[0-9A-Z]{16})\\b"),
            confidence = 0.98,
            useGroup1 = true
        ),
        PatternRule(
            category = "CREDENTIAL_GITHUB",
            description = "GitHub Access Token",
            regex = Regex("\\b((?:ghp|gho|ghu|ghs|ghr|github_pat)_[a-zA-Z0-9_]{16,})\\b"),
            confidence = 0.99,
            useGroup1 = true
        ),
        PatternRule(
            category = "CREDENTIAL_HUGGINGFACE",
            description = "HuggingFace Access Token",
            regex = Regex("\\b(hf_[a-zA-Z0-9]{20,})\\b"),
            confidence = 0.99,
            useGroup1 = true
        ),
        PatternRule(
            category = "CREDENTIAL_GOOGLE",
            description = "Google Cloud/Gemini API Key",
            regex = Regex("\\b(AIza[0-9A-Za-z\\-_]{20,60})\\b"),
            confidence = 0.98,
            useGroup1 = true
        ),
        PatternRule(
            category = "CREDENTIAL_GENERIC_KEY",
            description = "API Key / Auth Secret Assignment",
            regex = Regex(
                "\\b(?:api[_-]?key|access[_-]?token|auth[_-]?token|secret[_-]?key|app[_-]?secret|private[_-]?key)\\s*[:=]\\s*[\"']?([a-zA-Z0-9_\\-\\.]{12,})[\"']?",
                RegexOption.IGNORE_CASE
            ),
            confidence = 0.96,
            useGroup1 = true
        ),
        PatternRule(
            category = "CREDENTIAL_BEARER",
            description = "Bearer Authentication Token",
            regex = Regex("\\b(?:Bearer|token)\\s+([a-zA-Z0-9_\\-\\.]{16,})\\b", RegexOption.IGNORE_CASE),
            confidence = 0.95,
            useGroup1 = true
        ),
        PatternRule(
            category = "CREDENTIAL_JWT",
            description = "JSON Web Token (JWT)",
            regex = Regex("\\b(eyJ[a-zA-Z0-9_-]{10,}\\.eyJ[a-zA-Z0-9_-]{10,}\\.[a-zA-Z0-9_-]{10,})\\b"),
            confidence = 0.95,
            useGroup1 = true
        ),
        PatternRule(
            category = "CREDENTIAL_DB_URI",
            description = "Database Connection String with Credentials",
            regex = Regex("\\b((?:postgres|postgresql|mongodb|mysql|redis)://[a-zA-Z0-9_\\-]+:[^@\\s]+@[a-zA-Z0-9_\\-\\.]+:\\d+/[^\\s]+)"),
            confidence = 0.99,
            useGroup1 = true
        ),
        PatternRule(
            category = "FINANCIAL_CARD",
            description = "Credit / Debit Card Number",
            regex = Regex("\\b(?:\\d{4}[-\\s.]{1,3}){3}\\d{4}\\b|\\b(?:\\d{4}[-\\s]?){3}\\d{4}\\b|\\b\\d{15,16}\\b"),
            confidence = 0.99,
            validator = { valText ->
                if ('.' in valText) {
                    Validators.verifyLuhn(valText)
                } else {
                    val digits = NON_DIGIT.replace(valText, "")
                    Validators.verifyLuhn(valText) || digits.startsWith("4") || digits.startsWith("5") ||
                        digits.startsWith("3") || digits.startsWith("6")
                }
            }
        ),
        PatternRule(
            category = "PII_BD_NID",
            description = "Bangladeshi National ID (10, 13, or 17 digits)",
            regex = Regex("\\b((?:19\\d{2}|20\\d{2})\\d{13}|\\d{13}|\\d{10})\\b"),
            confidence = 0.95,
            useGroup1 = true,
            validator = { Validators.validateBdNid(it) }
        ),
        PatternRule(
            category = "PII_BD_PHONE",
            description = "Bangladeshi Mobile Number (+8801 / 01)",
            regex = Regex("(?<!\\d)((?:\\+?88[-\\s]?)?01[3-9](?:[-\\s]?\\d){8})(?!\\d)"),
            confidence = 0.98,
            useGroup1 = true,
            validator = { Validators.validateBdPhone(it) }
        ),
        PatternRule(
            category = "PII_EMAIL",
            description = "Corporate / Personal Email Address",
            regex = Regex("\\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}\\b"),
            confidence = 0.98,
            validator = { email ->
                val parts = email.trim().lowercase().split("@")
                if (parts.size != 2) false
                else {
                    val genericLocals = setOf("noreply", "no-reply", "donotreply", "support", "info", "contact", "hello", "admin", "help", "sales", "billing", "security", "privacy", "feedback", "newsletter", "team", "office")
                    val genericDomains = setOf("example.com", "example.org", "example.net", "localhost", "test.com", "openai.com", "anthropic.com", "google.com", "github.com")
                    parts[0] !in genericLocals && parts[1] !in genericDomains
                }
            }
        ),
        PatternRule(
            category = "KYC_IBAN",
            description = "International Bank Account Number (IBAN)",
            regex = Regex("\\b([A-Z]{2}\\d{2}(?:\\s?[A-Z0-9]{4}){2,7}(?:\\s?[A-Z0-9]{1,3})?)\\b"),
            confidence = 0.97,
            useGroup1 = true,
            validator = { Validators.verifyIban(it) }
        ),
        PatternRule(
            category = "KYC_SWIFT_BIC",
            description = "SWIFT / BIC Banking Code",
            regex = Regex("\\b(?:SWIFT|BIC)(?:\\s*Code|\\s*/\\s*BIC)?\\s*(?::|=|\\bis\\b)?\\s*([A-Z]{4}[A-Z]{2}[A-Z0-9]{2}(?:[A-Z0-9]{3})?)\\b", RegexOption.IGNORE_CASE),
            confidence = 0.94,
            useGroup1 = true
        ),
        PatternRule(
            category = "KYC_BD_ETIN",
            description = "Bangladesh Tax Identification Number (e-TIN)",
            regex = Regex("\\b(?:e-?TIN|TIN|Tax\\s*ID)\\s*(?::|=|#|\\bis\\b)?\\s*(\\d{4}(?:[-\\s]?\\d{4}){2})\\b", RegexOption.IGNORE_CASE),
            confidence = 0.96,
            useGroup1 = true
        ),
        PatternRule(
            category = "KYC_BANK_ACCOUNT",
            description = "Bank Account / Routing Number",
            regex = Regex("\\b(?:account\\s*(?:no|num|number|#)|a/c\\s*(?:no)?|routing\\s*(?:no|number|#))\\s*(?::|=|\\bis\\b)?\\s*(\\d{8,18})\\b", RegexOption.IGNORE_CASE),
            confidence = 0.95,
            useGroup1 = true
        )
    )

    fun scanRegexEntities(text: String): List<DetectedThreat> {
        val matches = mutableListOf<DetectedThreat>()
        for (rule in RULES) {
            for (m in rule.regex.findAll(text)) {
                val grp = if (rule.useGroup1) m.groups[1] else null
                val valText = grp?.value ?: m.value
                val start = grp?.range?.first ?: m.range.first
                val end = (grp?.range?.last ?: m.range.last) + 1
                if (rule.validator != null && !rule.validator.invoke(valText)) continue
                matches.add(
                    DetectedThreat(
                        value = valText,
                        start = start,
                        end = end,
                        category = rule.category,
                        description = rule.description,
                        confidence = rule.confidence
                    )
                )
            }
        }
        matches.sortBy { it.start }
        return matches
    }
}
