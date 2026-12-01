package com.ciphergateway.shield.core

object Validators {
    private val NON_DIGIT = Regex("\\D")
    private val WHITESPACE = Regex("\\s+")
    private val IBAN_SHAPE = Regex("^[A-Z]{2}\\d{2}[A-Z0-9]{11,30}$")

    fun verifyLuhn(cardNumberStr: String): Boolean {
        val digits = NON_DIGIT.replace(cardNumberStr, "")
        if (digits.length < 13 || digits.length > 19) return false
        var checksum = 0
        var pos = 0
        for (i in digits.length - 1 downTo 0) {
            var d = digits[i].digitToInt()
            if (pos % 2 == 1) {
                d *= 2
                if (d > 9) d -= 9
            }
            checksum += d
            pos++
        }
        return checksum % 10 == 0
    }

    fun validateBdNid(nidStr: String): Boolean {
        val digits = NON_DIGIT.replace(nidStr, "")
        return when (digits.length) {
            10 -> digits[0] != '0'
            13 -> true
            17 -> {
                val birthYear = digits.substring(0, 4).toIntOrNull() ?: return false
                birthYear in 1900..2030
            }
            else -> false
        }
    }

    fun validateBdPhone(phoneStr: String): Boolean {
        var digits = NON_DIGIT.replace(phoneStr, "")
        if (digits.startsWith("880")) {
            digits = digits.substring(2)
        }
        if (digits.length == 11 && digits.startsWith("01")) {
            val op = digits[2]
            return op in '3'..'9'
        }
        return false
    }

    fun verifyIban(ibanStr: String): Boolean {
        val cleaned = WHITESPACE.replace(ibanStr, "").uppercase()
        if (!IBAN_SHAPE.matches(cleaned)) return false
        val rearranged = cleaned.substring(4) + cleaned.substring(0, 4)
        var rem = 0
        for (ch in rearranged) {
            if (ch in 'A'..'Z') {
                val expanded = ch.code - 55 // 10..35
                rem = (rem * 10 + (expanded / 10)) % 97
                rem = (rem * 10 + (expanded % 10)) % 97
            } else if (ch in '0'..'9') {
                rem = (rem * 10 + (ch.code - 48)) % 97
            } else {
                return false
            }
        }
        return rem == 1
    }

    fun isValidIpv4Endpoint(endpoint: String): Boolean {
        val colonIdx = endpoint.indexOf(':')
        val host = if (colonIdx >= 0) endpoint.substring(0, colonIdx) else endpoint
        val portStr = if (colonIdx >= 0) endpoint.substring(colonIdx + 1) else ""
        val octets = host.split('.')
        if (octets.size != 4) return false
        for (o in octets) {
            val n = o.toIntOrNull() ?: return false
            if (n !in 0..255) return false
        }
        if (portStr.isNotEmpty()) {
            val p = portStr.toIntOrNull() ?: return false
            if (p !in 1..65535) return false
        }
        return true
    }
}
