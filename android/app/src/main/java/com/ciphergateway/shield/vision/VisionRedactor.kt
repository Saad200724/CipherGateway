package com.ciphergateway.shield.vision

import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.Rect
import com.ciphergateway.shield.core.CipherDetector
import com.ciphergateway.shield.core.DetectedThreat
import com.ciphergateway.shield.core.TelemetryHub
import com.ciphergateway.shield.core.Validators
import com.google.mlkit.vision.common.InputImage
import com.google.mlkit.vision.text.Text
import com.google.mlkit.vision.text.TextRecognition
import com.google.mlkit.vision.text.latin.TextRecognizerOptions
import kotlinx.coroutines.tasks.await
import java.util.Locale
import kotlin.math.min

data class VisionRedactionResult(
    val isBlocked: Boolean,
    val blockReason: String,
    val isRedacted: Boolean,
    val redactionCount: Int,
    val redactedBitmap: Bitmap,
    val detectedThreats: List<DetectedThreat>,
    val ocrTextPreview: String,
    val latencyMs: Double
)

/**
 * 100% On-Device Offline Vision DLP using bundled Google ML Kit Latin OCR +
 * Canvas Black-Box Redaction in RAM (zero disk writes, Android 6.0+ API 23+).
 */
object VisionRedactor {
    private val EXPLICIT_KEYWORDS = setOf(
        "nude", "naked", "nsfw", "xxx", "porn", "explicit",
        "erotic", "onlyfans", "boobs", "vagina", "penis"
    )
    private val NON_DIGIT = Regex("\\D")
    private val NUMERIC_TOK = Regex("^[\\d\\s\\-:.]{2,}$")
    private val EXP_DATE = Regex("^(0[1-9]|1[0-2])/(2\\d|202\\d)$")

    private val blackPaint = Paint().apply {
        color = Color.BLACK
        style = Paint.Style.FILL
    }

    suspend fun redactBitmapInMemory(
        sourceBitmap: Bitmap,
        filename: String = "capture.png"
    ): VisionRedactionResult {
        val t0 = System.nanoTime()
        val recognizer = TextRecognition.getClient(TextRecognizerOptions.DEFAULT_OPTIONS)
        val inputImage = InputImage.fromBitmap(sourceBitmap, 0)
        val visionText: Text = recognizer.process(inputImage).await()

        val fullText = visionText.text ?: ""
        val combinedNorm = Regex("[_\\-.]+").replace("$filename $fullText".lowercase(Locale.US), " ")
        for (kw in EXPLICIT_KEYWORDS) {
            if (Regex("\\b${Regex.escape(kw)}\\b").containsMatchIn(combinedNorm)) {
                val dtMs = (System.nanoTime() - t0) / 1_000_000.0
                val blank = Bitmap.createBitmap(sourceBitmap.width, sourceBitmap.height, Bitmap.Config.ARGB_8888)
                val c = Canvas(blank)
                c.drawColor(Color.parseColor("#111827"))
                val warnPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
                    color = Color.parseColor("#F43F5E")
                    textSize = 36f
                }
                c.drawText("QUARANTINED: $kw POLICY BLOCK", 40f, blank.height / 2f, warnPaint)

                TelemetryHub.instance.recordWiretap(
                    "VISION_GATEWAY ($filename)",
                    "[HTTP 403 QUARANTINED] Explicit keyword '$kw' blocked in RAM",
                    0
                )
                TelemetryHub.instance.recordEvent(
                    "NCII_EXPLICIT_BLOCKED",
                    mapOf("filename" to filename, "status" to "BLOCKED", "action" to "TRANSMISSION_TERMINATED"),
                    dtMs
                )
                return VisionRedactionResult(
                    isBlocked = true,
                    blockReason = "Explicit Keyword Quarantined ('$kw')",
                    isRedacted = false,
                    redactionCount = 0,
                    redactedBitmap = blank,
                    detectedThreats = emptyList(),
                    ocrTextPreview = fullText.take(300),
                    latencyMs = dtMs
                )
            }
        }

        val mutableBmp = sourceBitmap.copy(Bitmap.Config.ARGB_8888, true)
        val canvas = Canvas(mutableBmp)
        val allThreats = mutableListOf<DetectedThreat>()
        val lowerFull = fullText.lowercase(Locale.US)
        val isCardScene = listOf("visa", "mastercard", "rupay", "amex", "valid thru", "credit card", "debit card", "cardholder", "cvv", "cvc")
            .any { lowerFull.contains(it) }

        for (block in visionText.textBlocks) {
            for (line in block.lines) {
                val lineText = line.text
                if (lineText.isBlank()) continue

                val threats = CipherDetector.detectAllThreats(lineText, ocrMode = true)
                val elements = line.elements

                if (elements.isEmpty()) {
                    if (threats.isNotEmpty()) {
                        line.boundingBox?.let { drawPaddedBox(canvas, it, mutableBmp.width, mutableBmp.height) }
                        allThreats.addAll(threats)
                    }
                    continue
                }

                // Build exact character span offsets for each ML Kit element inside line.text
                val elemSpans = mutableListOf<Triple<Int, Int, Text.Element>>()
                var cursor = 0
                for (el in elements) {
                    val idx = lineText.indexOf(el.text, cursor).let { if (it >= 0) it else cursor }
                    val endIdx = idx + el.text.length
                    elemSpans.add(Triple(idx, endIdx, el))
                    cursor = endIdx
                }

                // 1. Redact unified text DLP threats (API keys, DB URIs, Emails, IBAN, IPs, NIDs, etc.)
                for (threat in threats) {
                    var paintedAny = false
                    for ((eStart, eEnd, el) in elemSpans) {
                        if (threat.start >= eEnd || threat.end <= eStart) continue
                        val box = el.boundingBox ?: continue
                        val totalLen = maxOf(1, eEnd - eStart)
                        val ovStart = maxOf(threat.start, eStart)
                        val ovEnd = minOf(threat.end, eEnd)
                        val f0 = (ovStart - eStart).toFloat() / totalLen.toFloat()
                        val f1 = (ovEnd - eStart).toFloat() / totalLen.toFloat()
                        val subRect = Rect(
                            box.left + ((box.width() * f0).toInt()),
                            box.top,
                            box.left + ((box.width() * f1).toInt()),
                            box.bottom
                        )
                        drawPaddedBox(canvas, subRect, mutableBmp.width, mutableBmp.height)
                        paintedAny = true
                    }
                    if (!paintedAny) {
                        line.boundingBox?.let { drawPaddedBox(canvas, it, mutableBmp.width, mutableBmp.height) }
                    }
                    allThreats.add(threat)
                }

                // 2. Numeric group scanning across segmented elements (split PANs, expiry, NID, BD phone)
                var i = 0
                val n = elements.size
                while (i < n) {
                    var matched = false
                    for (j in min(n, i + 4) downTo i + 1) {
                        val chunk = elements.subList(i, j)
                        if (!chunk.all { NUMERIC_TOK.matches(it.text) }) continue
                        val joinedDigits = NON_DIGIT.replace(chunk.joinToString("") { it.text }, "")
                        if ((joinedDigits.length in 15..16 && (Validators.verifyLuhn(joinedDigits) || joinedDigits.firstOrNull() in listOf('3', '4', '5', '6'))) ||
                            (isCardScene && chunk.size <= 4 && joinedDigits.length in 15..18)
                        ) {
                            chunk.forEach { el ->
                                el.boundingBox?.let { drawPaddedBox(canvas, it, mutableBmp.width, mutableBmp.height) }
                            }
                            allThreats.add(
                                DetectedThreat(
                                    value = "${joinedDigits.take(4)}****${joinedDigits.takeLast(4)}",
                                    start = 0,
                                    end = joinedDigits.length,
                                    category = "FINANCIAL_CARD",
                                    description = "Optical Credit/Debit Card PAN Redacted",
                                    confidence = 0.99
                                )
                            )
                            i = j
                            matched = true
                            break
                        }
                        if (joinedDigits.length in listOf(10, 13, 17) && Validators.validateBdNid(joinedDigits)) {
                            chunk.forEach { el ->
                                el.boundingBox?.let { drawPaddedBox(canvas, it, mutableBmp.width, mutableBmp.height) }
                            }
                            allThreats.add(
                                DetectedThreat(
                                    value = joinedDigits,
                                    start = 0,
                                    end = joinedDigits.length,
                                    category = "PII_BD_NID",
                                    description = "Optical BD NID Redacted",
                                    confidence = 0.95
                                )
                            )
                            i = j
                            matched = true
                            break
                        }
                        if (joinedDigits.length == 11 && Validators.validateBdPhone(joinedDigits)) {
                            chunk.forEach { el ->
                                el.boundingBox?.let { drawPaddedBox(canvas, it, mutableBmp.width, mutableBmp.height) }
                            }
                            allThreats.add(
                                DetectedThreat(
                                    value = joinedDigits,
                                    start = 0,
                                    end = joinedDigits.length,
                                    category = "PII_BD_PHONE",
                                    description = "Optical BD Phone Redacted",
                                    confidence = 0.96
                                )
                            )
                            i = j
                            matched = true
                            break
                        }
                    }
                    if (!matched) {
                        val el = elements[i]
                        if (isCardScene && EXP_DATE.matches(el.text.trim())) {
                            el.boundingBox?.let { drawPaddedBox(canvas, it, mutableBmp.width, mutableBmp.height) }
                            allThreats.add(
                                DetectedThreat(
                                    value = el.text,
                                    start = 0,
                                    end = el.text.length,
                                    category = "CARD_EXPIRATION",
                                    description = "Card Expiration Date Masked",
                                    confidence = 0.95
                                )
                            )
                        }
                        i++
                    }
                }
            }
        }

        val dtMs = (System.nanoTime() - t0) / 1_000_000.0
        val distinctCats = allThreats.map { it.category }.distinct()
        if (allThreats.isNotEmpty()) {
            TelemetryHub.instance.recordWiretap(
                "VISION_GATEWAY ($filename)",
                "[PNG REDACTED IN RAM] ${allThreats.size} regions black-boxed (${distinctCats.joinToString(", ")})",
                allThreats.size
            )
            TelemetryHub.instance.recordEvent(
                "IMAGE_OPTICAL_PII_REDACTED",
                mapOf(
                    "filename" to filename,
                    "status" to "REDACTED",
                    "redaction_count" to allThreats.size,
                    "threats" to allThreats.map { it.description }.distinct()
                ),
                dtMs
            )
        } else {
            TelemetryHub.instance.recordWiretap(
                "VISION_GATEWAY ($filename)",
                "[PNG VERIFIED CLEAN] Zero secrets or cards found in $filename",
                0
            )
            TelemetryHub.instance.recordEvent(
                "IMAGE_SCANNED_CLEAN",
                mapOf("filename" to filename, "status" to "CLEAN", "redaction_count" to 0),
                dtMs
            )
        }

        return VisionRedactionResult(
            isBlocked = false,
            blockReason = "",
            isRedacted = allThreats.isNotEmpty(),
            redactionCount = allThreats.size,
            redactedBitmap = mutableBmp,
            detectedThreats = allThreats,
            ocrTextPreview = fullText.take(300),
            latencyMs = dtMs
        )
    }

    private fun drawPaddedBox(canvas: Canvas, rect: Rect, maxW: Int, maxH: Int, pad: Int = 6) {
        val left = maxOf(0, rect.left - pad).toFloat()
        val top = maxOf(0, rect.top - pad).toFloat()
        val right = minOf(maxW, rect.right + pad).toFloat()
        val bottom = minOf(maxH, rect.bottom + pad).toFloat()
        canvas.drawRect(left, top, right, bottom, blackPaint)
    }
}
