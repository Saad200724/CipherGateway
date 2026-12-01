package com.ciphergateway.shield.core

/**
 * Pure Kotlin RFC 4648 Base64 codec compatible with Android API 23+ (no java.util.Base64 required).
 */
object Base64Codec {
    private const val ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    private val DECODE_TABLE = IntArray(256) { -1 }.apply {
        for (i in ALPHABET.indices) {
            this[ALPHABET[i].code] = i
        }
        this['='.code] = -2
    }

    fun encodeToString(bytes: ByteArray): String {
        if (bytes.isEmpty()) return ""
        val sb = StringBuilder(((bytes.size + 2) / 3) * 4)
        var i = 0
        while (i < bytes.size) {
            val b0 = bytes[i++].toInt() and 0xFF
            val hasB1 = i < bytes.size
            val b1 = if (hasB1) bytes[i++].toInt() and 0xFF else 0
            val hasB2 = i < bytes.size
            val b2 = if (hasB2) bytes[i++].toInt() and 0xFF else 0

            val triple = (b0 shl 16) or (b1 shl 8) or b2
            sb.append(ALPHABET[(triple shr 18) and 0x3F])
            sb.append(ALPHABET[(triple shr 12) and 0x3F])
            sb.append(if (hasB1) ALPHABET[(triple shr 6) and 0x3F] else '=')
            sb.append(if (hasB2) ALPHABET[triple and 0x3F] else '=')
        }
        return sb.toString()
    }

    fun decodeOrNull(input: String): ByteArray? {
        if (input.isEmpty() || input.length % 4 != 0) return null
        val len = input.length
        var padCount = 0
        if (input[len - 1] == '=') padCount++
        if (input[len - 2] == '=') padCount++
        val outLen = (len / 4) * 3 - padCount
        if (outLen <= 0) return ByteArray(0)

        val out = ByteArray(outLen)
        var outIdx = 0
        var i = 0
        while (i < len) {
            val c0 = charCode(input[i++])
            val c1 = charCode(input[i++])
            val c2 = charCode(input[i++])
            val c3 = charCode(input[i++])
            if (c0 < 0 || c1 < 0) return null
            val isLastGroup = (i == len)
            if (!isLastGroup && (c2 < 0 || c3 < 0)) return null
            if (c2 == -2 && c3 != -2) return null
            if (c2 == -1 || c3 == -1) return null

            val v2 = if (c2 == -2) 0 else c2
            val v3 = if (c3 == -2) 0 else c3
            val triple = (c0 shl 18) or (c1 shl 12) or (v2 shl 6) or v3

            out[outIdx++] = ((triple shr 16) and 0xFF).toByte()
            if (c2 != -2 && outIdx < outLen) {
                out[outIdx++] = ((triple shr 8) and 0xFF).toByte()
            }
            if (c3 != -2 && outIdx < outLen) {
                out[outIdx++] = (triple and 0xFF).toByte()
            }
        }
        return out
    }

    private fun charCode(ch: Char): Int {
        val code = ch.code
        return if (code < 256) DECODE_TABLE[code] else -1
    }
}
