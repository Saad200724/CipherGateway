package com.ciphergateway.shield.core

object BanglaDlp {
    private val HAS_BN_DIGIT_RE = Regex("[\\u09E6-\\u09EF]")
    private val CIPHER_TOKEN_RE = Regex("\\{\\{CIPHER_[A-Z0-9_]+\\}\\}")
    private val NON_DIGIT = Regex("\\D")

    private val NID_NORM_RE = Regex("(?<!\\d)((?:19\\d{2}|20\\d{2})\\d{13}|\\d{13}|\\d{10})(?!\\d)")
    private val PHONE_NORM_RE = Regex("(?<!\\d)(\\+?8801[3-9]\\d{8}|01[3-9]\\d{8})(?!\\d)")
    private val CARD_NORM_RE = Regex("(?<!\\d)(?:\\d{4}[-\\s]?){3}\\d{4}(?!\\d)|(?<!\\d)\\d{15,16}(?!\\d)")

    private val BANGLA_PIN_RE = Regex(
        "(?:বিকাশ|নগদ|রকেট|উপায়|উপায়|ব্যাংক|কার্ড|অ্যাকাউন্ট)?\\s*" +
            "(?:পিন|ওটিপি|পাসওয়ার্ড|পাসওয়ার্ড|গোপন\\s*নম্বর)\\s*" +
            "(?:হলো|হল|হচ্ছে|টা\\s*হলো|:|=|-)?\\s*" +
            "([^\\s,।;.\\n\"']{4,32})"
    )

    private val BANGLISH_PIN_RE = Regex(
        "\\b(?:(?:bkash|nagad|rocket|upay|dbbl|brac)\\s*(?:er\\s*)?(?:pin|otp|pass|password)" +
            "|(?:amr|amar)\\s+(?:pin|otp|password))\\s*" +
            "(?:holo|hocche|hcche|ta\\s*holo|is|:|=)?\\s*" +
            "([0-9\\u09E6-\\u09EFA-Za-z@#\$_!\\-]{4,32})\\b",
        RegexOption.IGNORE_CASE
    )

    private val BANGLA_BANK_ACCT_RE = Regex(
        "(?:হিসাব\\s*(?:নম্বর|নং)|অ্যাকাউন্ট\\s*(?:নম্বর|নং)|রাউটিং\\s*(?:নম্বর|নং))\\s*" +
            "(?::|=|-|হলো|হল)?\\s*([0-9\\u09E6-\\u09EF\\-]{8,18})"
    )

    private val BANGLA_NAME_RE = Regex(
        "(?:রোগীর\\s*নাম|গ্রাহকের\\s*নাম|আবেদনকারীর\\s*নাম)\\s*" +
            "(?::|=|-|হলো|হল)?\\s*([\\u0980-\\u09FF]{2,20}(?:\\s+[\\u0980-\\u09FF.]{2,20}){0,2})"
    )

    private val BANGLA_NAME_STOPS = setOf("যাচাই", "করুন", "হলো", "হচ্ছে", "এবং", "ও", "এর", "মোবাইল", "এনআইডি")
    private val WHITESPACE_RE = Regex("\\s+")

    fun normalizeBengaliDigits(text: String): String {
        val sb = StringBuilder(text.length)
        for (ch in text) {
            if (ch in '\u09E6'..'\u09EF') {
                sb.append(('0'.code + (ch.code - '\u09E6'.code)).toChar())
            } else {
                sb.append(ch)
            }
        }
        return sb.toString()
    }

    private fun overlapsCipher(text: String, start: Int, end: Int): Boolean {
        for (m in CIPHER_TOKEN_RE.findAll(text)) {
            if (start < m.range.last + 1 && end > m.range.first) return true
        }
        return false
    }

    private fun cleanBanglaName(rawName: String): String {
        val words = rawName.trim().split(WHITESPACE_RE)
        val kept = mutableListOf<String>()
        for (w in words) {
            if (w in BANGLA_NAME_STOPS) break
            kept.add(w)
        }
        return kept.joinToString(" ")
    }

    fun scanBanglaEntities(text: String): List<DetectedThreat> {
        if (text.isBlank()) return emptyList()
        val matches = mutableListOf<DetectedThreat>()
        val norm = normalizeBengaliDigits(text)

        for (m in PHONE_NORM_RE.findAll(norm)) {
            val grp = m.groups[1] ?: continue
            val s = grp.range.first
            val e = grp.range.last + 1
            val orig = text.substring(s, e)
            if (!HAS_BN_DIGIT_RE.containsMatchIn(orig) || overlapsCipher(text, s, e)) continue
            if (Validators.validateBdPhone(grp.value)) {
                matches.add(DetectedThreat(orig, s, e, "PII_BD_PHONE", "Bangla Mobile Number (০১XXXXXXXXX)", 0.98))
            }
        }

        for (m in CARD_NORM_RE.findAll(norm)) {
            val s = m.range.first
            val e = m.range.last + 1
            val orig = text.substring(s, e)
            if (!HAS_BN_DIGIT_RE.containsMatchIn(orig) || overlapsCipher(text, s, e)) continue
            val digits = NON_DIGIT.replace(m.value, "")
            if (Validators.verifyLuhn(digits) || digits.startsWith("4") || digits.startsWith("5") ||
                digits.startsWith("3") || digits.startsWith("6")
            ) {
                matches.add(DetectedThreat(orig, s, e, "FINANCIAL_CARD", "Bangla-Digit Credit / Debit Card PAN", 0.98))
            }
        }

        for (m in NID_NORM_RE.findAll(norm)) {
            val grp = m.groups[1] ?: continue
            val s = grp.range.first
            val e = grp.range.last + 1
            val orig = text.substring(s, e)
            if (!HAS_BN_DIGIT_RE.containsMatchIn(orig) || overlapsCipher(text, s, e)) continue
            if (Validators.validateBdNid(grp.value)) {
                matches.add(DetectedThreat(orig, s, e, "PII_BD_NID", "Bangla National ID (NID)", 0.96))
            }
        }

        for (m in BANGLA_PIN_RE.findAll(text)) {
            val grp = m.groups[1] ?: continue
            val s = grp.range.first
            val e = grp.range.last + 1
            if (overlapsCipher(text, s, e)) continue
            matches.add(DetectedThreat(grp.value, s, e, "CREDENTIAL_PASSPHRASE", "Bangla MFS / Banking PIN or Password", 0.96))
        }

        for (m in BANGLISH_PIN_RE.findAll(text)) {
            val grp = m.groups[1] ?: continue
            val s = grp.range.first
            val e = grp.range.last + 1
            if (overlapsCipher(text, s, e)) continue
            matches.add(DetectedThreat(grp.value, s, e, "CREDENTIAL_PASSPHRASE", "Banglish MFS PIN / OTP / Password", 0.96))
        }

        for (m in BANGLA_BANK_ACCT_RE.findAll(text)) {
            val grp = m.groups[1] ?: continue
            val s = grp.range.first
            val e = grp.range.last + 1
            if (overlapsCipher(text, s, e)) continue
            matches.add(DetectedThreat(grp.value, s, e, "KYC_BANK_ACCOUNT", "Bangla Bank Account / Routing Number", 0.95))
        }

        for (m in BANGLA_NAME_RE.findAll(text)) {
            val grp = m.groups[1] ?: continue
            val cleaned = cleanBanglaName(grp.value)
            if (cleaned.length < 2) continue
            val s = grp.range.first
            val e = s + cleaned.length
            if (overlapsCipher(text, s, e)) continue
            matches.add(DetectedThreat(cleaned, s, e, "PII_PERSON_NAME", "Bangla Contextual Person Name", 0.91))
        }

        matches.sortBy { it.start }
        return matches
    }
}
