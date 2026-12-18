package com.ciphergateway.shield.vision

import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.ColorMatrix
import android.graphics.ColorMatrixColorFilter
import android.graphics.Matrix
import android.graphics.Paint
import android.graphics.Rect
import android.media.ExifInterface
import android.os.Build
import com.ciphergateway.shield.core.CipherDetector
import com.ciphergateway.shield.core.DetectedThreat
import com.ciphergateway.shield.core.TelemetryHub
import com.ciphergateway.shield.core.Validators
import com.google.mlkit.vision.common.InputImage
import com.google.mlkit.vision.text.Text
import com.google.mlkit.vision.text.TextRecognition
import com.google.mlkit.vision.text.latin.TextRecognizerOptions
import kotlinx.coroutines.tasks.await
import java.io.ByteArrayInputStream
import java.io.File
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
 * high-contrast 2nd pass for dark/silver embossed cards + Canvas Black-Box Redaction in RAM.
 */
object VisionRedactor {
    private val EXPLICIT_KEYWORDS = setOf(
        "nude", "naked", "nsfw", "xxx", "porn", "explicit",
        "erotic", "onlyfans", "boobs", "vagina", "penis"
    )
    private val NON_DIGIT = Regex("\\D")
    private val NUMERIC_TOK = Regex("^[\\d\\s\\-:.]{2,}$")
    private val EXP_DATE = Regex("^(0[1-9]|1[0-2])/(2\\d|20\\d{2}|[01]\\d)$")
    private val CARD_STOP_WORDS = setOf(
        "VISA", "MASTERCARD", "PLATINUM", "TITANIUM", "DEBIT", "CREDIT",
        "VALID", "THRU", "EXPIRES", "EXPIRY", "END", "BANK", "COMMUNITY",
        "CORPORATE", "CARD", "BOBCARD", "RUPAY", "AMEX"
    )

    private val blackPaint = Paint().apply {
        color = Color.BLACK
        style = Paint.Style.FILL
    }

    private fun applyExifRotation(bmp: Bitmap, orientation: Int): Bitmap {
        val degrees = when (orientation) {
            ExifInterface.ORIENTATION_ROTATE_90 -> 90f
            ExifInterface.ORIENTATION_ROTATE_180 -> 180f
            ExifInterface.ORIENTATION_ROTATE_270 -> 270f
            else -> 0f
        }
        if (degrees == 0f) return bmp
        val matrix = Matrix().apply { postRotate(degrees) }
        val rotated = Bitmap.createBitmap(bmp, 0, 0, bmp.width, bmp.height, matrix, true)
        if (rotated !== bmp) bmp.recycle()
        return rotated
    }

    fun decodeUprightBitmap(bytes: ByteArray, maxDim: Int = 2200): Bitmap? {
        if (bytes.isEmpty()) return null
        return try {
            val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
            BitmapFactory.decodeByteArray(bytes, 0, bytes.size, bounds)
            var sample = 1
            val rawMax = maxOf(bounds.outWidth, bounds.outHeight)
            while (rawMax / sample > maxDim) sample *= 2
            val decodeOpts = BitmapFactory.Options().apply { inSampleSize = sample }
            val bmp = BitmapFactory.decodeByteArray(bytes, 0, bytes.size, decodeOpts) ?: return null
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                val orientation = try {
                    ExifInterface(ByteArrayInputStream(bytes)).getAttributeInt(
                        ExifInterface.TAG_ORIENTATION,
                        ExifInterface.ORIENTATION_NORMAL
                    )
                } catch (_: Throwable) {
                    ExifInterface.ORIENTATION_NORMAL
                }
                applyExifRotation(bmp, orientation)
            } else {
                bmp
            }
        } catch (_: Throwable) {
            null
        }
    }

    fun decodeUprightBitmapFromFile(file: File, maxDim: Int = 2200): Bitmap? {
        if (!file.exists() || !file.isFile) return null
        return try {
            val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
            BitmapFactory.decodeFile(file.absolutePath, bounds)
            var sample = 1
            val rawMax = maxOf(bounds.outWidth, bounds.outHeight)
            while (rawMax / sample > maxDim) sample *= 2
            val decodeOpts = BitmapFactory.Options().apply { inSampleSize = sample }
            val bmp = BitmapFactory.decodeFile(file.absolutePath, decodeOpts) ?: return null
            val orientation = try {
                ExifInterface(file.absolutePath).getAttributeInt(
                    ExifInterface.TAG_ORIENTATION,
                    ExifInterface.ORIENTATION_NORMAL
                )
            } catch (_: Throwable) {
                ExifInterface.ORIENTATION_NORMAL
            }
            applyExifRotation(bmp, orientation)
        } catch (_: Throwable) {
            null
        }
    }

    private fun createHighContrastUpscaled(src: Bitmap, scale: Float = 1.75f): Bitmap {
        val nw = maxOf(1, (src.width * scale).toInt())
        val nh = maxOf(1, (src.height * scale).toInt())
        val out = Bitmap.createBitmap(nw, nh, Bitmap.Config.ARGB_8888)
        val c = Canvas(out)
        val cm = ColorMatrix().apply {
            setSaturation(0f)
            val contrast = 1.95f
            val translate = (-0.5f * contrast + 0.5f) * 255f
            postConcat(
                ColorMatrix(
                    floatArrayOf(
                        contrast, 0f, 0f, 0f, translate,
                        0f, contrast, 0f, 0f, translate,
                        0f, 0f, contrast, 0f, translate,
                        0f, 0f, 0f, 1f, 0f
                    )
                )
            )
        }
        val p = Paint(Paint.ANTI_ALIAS_FLAG or Paint.FILTER_BITMAP_FLAG).apply {
            colorFilter = ColorMatrixColorFilter(cm)
        }
        c.drawBitmap(src, null, Rect(0, 0, nw, nh), p)
        return out
    }

    private fun scaleRect(r: Rect, invScale: Float): Rect {
        return Rect(
            (r.left * invScale).toInt(),
            (r.top * invScale).toInt(),
            (r.right * invScale).toInt(),
            (r.bottom * invScale).toInt()
        )
    }

    private fun normalizeOcrDigitToken(raw: String): String? {
        val trimmed = raw.trim()
        if (trimmed.length < 2) return null
        var digitCount = 0
        var nonSepCount = 0
        val sb = StringBuilder(trimmed.length)
        for (ch in trimmed) {
            when {
                ch in '0'..'9' -> {
                    digitCount++
                    nonSepCount++
                    sb.append(ch)
                }
                ch == 'O' || ch == 'o' || ch == 'Q' || ch == 'D' -> {
                    nonSepCount++
                    sb.append('0')
                }
                ch == 'I' || ch == 'l' || ch == '|' || ch == '!' -> {
                    nonSepCount++
                    sb.append('1')
                }
                ch == 'Z' || ch == 'z' -> {
                    nonSepCount++
                    sb.append('2')
                }
                ch == 'S' || ch == 's' -> {
                    nonSepCount++
                    sb.append('5')
                }
                ch == 'G' -> {
                    nonSepCount++
                    sb.append('6')
                }
                ch == 'B' -> {
                    nonSepCount++
                    sb.append('8')
                }
                ch.isWhitespace() || ch == '-' || ch == ':' || ch == '.' -> {
                    // ignore separator
                }
                else -> return null
            }
        }
        if (digitCount < 1 || nonSepCount < 2 || digitCount * 2 < nonSepCount) return null
        return sb.toString()
    }

    private fun scanOcrPass(
        visionText: Text,
        invScale: Float,
        canvas: Canvas,
        maxW: Int,
        maxH: Int,
        allThreats: MutableList<DetectedThreat>,
        seenKeys: MutableSet<String>
    ) {
        val fullText = visionText.text ?: ""
        val lowerFull = fullText.lowercase(Locale.US)
        val isCardScene = listOf(
            "visa", "mastercard", "rupay", "amex", "valid thru", "valid",
            "expires", "expiry", "corporate", "card",
            "credit", "debit", "cardholder", "platinum", "titanium", "cvv", "cvc"
        ).any { lowerFull.contains(it) }
        val isIdCardScene = listOf(
            "national id", "smart card", "id no", "nid", "date of birth",
            "government of", "passport", "driving licence", "voter",
            "birth registration", "card no"
        ).any { lowerFull.contains(it) }

        for (block in visionText.textBlocks) {
            for (line in block.lines) {
                val lineText = line.text
                if (lineText.isBlank()) continue

                val threats = CipherDetector.detectAllThreats(lineText, ocrMode = true)
                val elements = line.elements

                if (elements.isEmpty()) {
                    for (t in threats) {
                        line.boundingBox?.let { drawPaddedBox(canvas, scaleRect(it, invScale), maxW, maxH) }
                        if (seenKeys.add("${t.category}:${t.value}")) allThreats.add(t)
                    }
                    continue
                }

                val elemSpans = mutableListOf<Triple<Int, Int, Text.Element>>()
                var cursor = 0
                for (el in elements) {
                    val idx = lineText.indexOf(el.text, cursor).let { if (it >= 0) it else cursor }
                    val endIdx = idx + el.text.length
                    elemSpans.add(Triple(idx, endIdx, el))
                    cursor = endIdx
                }

                for (threat in threats) {
                    var paintedAny = false
                    for ((eStart, eEnd, el) in elemSpans) {
                        if (threat.start >= eEnd || threat.end <= eStart) continue
                        val box = el.boundingBox?.let { scaleRect(it, invScale) } ?: continue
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
                        drawPaddedBox(canvas, subRect, maxW, maxH)
                        paintedAny = true
                    }
                    if (!paintedAny) {
                        line.boundingBox?.let { drawPaddedBox(canvas, scaleRect(it, invScale), maxW, maxH) }
                    }
                    if (seenKeys.add("${threat.category}:${threat.value}")) allThreats.add(threat)
                }

                // Multi-element numeric scanning (split PANs, NID, BD phone, Expiry)
                var i = 0
                val n = elements.size
                while (i < n) {
                    var matched = false
                    for (j in min(n, i + 4) downTo i + 1) {
                        val chunk = elements.subList(i, j)
                        val normalizedParts = chunk.mapNotNull { normalizeOcrDigitToken(it.text) }
                        if (normalizedParts.size != chunk.size) continue
                        val joinedDigits = normalizedParts.joinToString("")
                        val isFourByFourPan = chunk.size == 4 && normalizedParts.all { it.length == 4 }
                        if ((joinedDigits.length in 15..16 && (Validators.verifyLuhn(joinedDigits) || joinedDigits.firstOrNull() in listOf('3', '4', '5', '6'))) ||
                            isFourByFourPan ||
                            (isCardScene && chunk.size <= 4 && joinedDigits.length in 15..18)
                        ) {
                            chunk.forEach { el ->
                                el.boundingBox?.let { drawPaddedBox(canvas, scaleRect(it, invScale), maxW, maxH) }
                            }
                            val maskedVal = "${joinedDigits.take(4)}****${joinedDigits.takeLast(4)}"
                            if (seenKeys.add("FINANCIAL_CARD:$maskedVal")) {
                                allThreats.add(
                                    DetectedThreat(
                                        value = maskedVal,
                                        start = 0,
                                        end = joinedDigits.length,
                                        category = "FINANCIAL_CARD",
                                        description = "Optical Credit/Debit Card PAN Redacted",
                                        confidence = 0.99
                                    )
                                )
                            }
                            i = j
                            matched = true
                            break
                        }
                        if (joinedDigits.length in listOf(10, 13, 17) && Validators.validateBdNid(joinedDigits)) {
                            chunk.forEach { el ->
                                el.boundingBox?.let { drawPaddedBox(canvas, scaleRect(it, invScale), maxW, maxH) }
                            }
                            if (seenKeys.add("PII_BD_NID:$joinedDigits")) {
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
                            }
                            i = j
                            matched = true
                            break
                        }
                        if (isIdCardScene && joinedDigits.length in 8..17) {
                            chunk.forEach { el ->
                                el.boundingBox?.let { drawPaddedBox(canvas, scaleRect(it, invScale), maxW, maxH) }
                            }
                            if (seenKeys.add("PII_ID_NUMBER:$joinedDigits")) {
                                allThreats.add(
                                    DetectedThreat(
                                        value = joinedDigits,
                                        start = 0,
                                        end = joinedDigits.length,
                                        category = "PII_ID_NUMBER",
                                        description = "Optical ID Card Number Redacted",
                                        confidence = 0.92
                                    )
                                )
                            }
                            i = j
                            matched = true
                            break
                        }
                        if (joinedDigits.length == 11 && Validators.validateBdPhone(joinedDigits)) {
                            chunk.forEach { el ->
                                el.boundingBox?.let { drawPaddedBox(canvas, scaleRect(it, invScale), maxW, maxH) }
                            }
                            if (seenKeys.add("PII_BD_PHONE:$joinedDigits")) {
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
                            }
                            i = j
                            matched = true
                            break
                        }
                    }
                    if (!matched) {
                        val elText = elements[i].text.trim()
                        if (isCardScene && EXP_DATE.matches(elText)) {
                            elements[i].boundingBox?.let { drawPaddedBox(canvas, scaleRect(it, invScale), maxW, maxH) }
                            if (seenKeys.add("CARD_EXPIRATION:$elText")) {
                                allThreats.add(
                                    DetectedThreat(
                                        value = elText,
                                        start = 0,
                                        end = elText.length,
                                        category = "CARD_EXPIRATION",
                                        description = "Card Expiration Date Masked",
                                        confidence = 0.95
                                    )
                                )
                            }
                        }
                        i++
                    }
                }

                // Redact embossed cardholder name line (2-3 uppercase words without bank keywords)
                if (isCardScene && elements.size in 2..4) {
                    val cleanUpper = elements.map { it.text.trim().uppercase(Locale.US) }
                    val allAlpha = cleanUpper.all { it.matches(Regex("^[A-Z]{1,15}$")) }
                    val hasBankWord = cleanUpper.any { it in CARD_STOP_WORDS }
                    if (allAlpha && !hasBankWord) {
                        line.boundingBox?.let { drawPaddedBox(canvas, scaleRect(it, invScale), maxW, maxH) }
                        val nameVal = cleanUpper.joinToString(" ")
                        if (seenKeys.add("PII_CARDHOLDER:$nameVal")) {
                            allThreats.add(
                                DetectedThreat(
                                    value = nameVal,
                                    start = 0,
                                    end = nameVal.length,
                                    category = "PII_PERSON_NAME",
                                    description = "Cardholder Name Masked",
                                    confidence = 0.90
                                )
                            )
                        }
                    }
                }
            }
        }
    }

    suspend fun redactBitmapInMemory(
        sourceBitmap: Bitmap,
        filename: String = "capture.png",
        rawImageBytes: ByteArray? = null
    ): VisionRedactionResult {
        val t0 = System.nanoTime()
        val recognizer = TextRecognition.getClient(TextRecognizerOptions.DEFAULT_OPTIONS)
        val visionText1: Text = recognizer.process(InputImage.fromBitmap(sourceBitmap, 0)).await()

        val fullText1 = visionText1.text ?: ""
        val combinedNorm = Regex("[_\\-.]+").replace("$filename $fullText1".lowercase(Locale.US), " ")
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
                TelemetryHub.instance.recordWiretap("VISION_GATEWAY ($filename)", "[HTTP 403 QUARANTINED] Explicit '$kw'", 0)
                TelemetryHub.instance.recordEvent("NCII_EXPLICIT_BLOCKED", mapOf("filename" to filename, "status" to "BLOCKED"), dtMs)
                return VisionRedactionResult(
                    isBlocked = true,
                    blockReason = "Explicit Keyword Quarantined ('$kw')",
                    isRedacted = false,
                    redactionCount = 0,
                    redactedBitmap = blank,
                    detectedThreats = emptyList(),
                    ocrTextPreview = fullText1.take(300),
                    latencyMs = dtMs
                )
            }
        }

        val mutableBmp = sourceBitmap.copy(Bitmap.Config.ARGB_8888, true)
        val canvas = Canvas(mutableBmp)
        val allThreats = mutableListOf<DetectedThreat>()
        val seenKeys = HashSet<String>()

        // Optical Privacy 2.0: Strip EXIF GPS/Device metadata & black-box QR codes
        for (exifThreat in QrAndExifDetector.detectExifThreats(rawImageBytes)) {
            if (seenKeys.add("${exifThreat.category}:${exifThreat.value}")) {
                allThreats.add(exifThreat)
            }
        }
        val qrRects = QrAndExifDetector.detectQrCodeBounds(sourceBitmap)
        qrRects.forEachIndexed { idx, qrRect ->
            drawPaddedBox(canvas, qrRect, mutableBmp.width, mutableBmp.height, pad = 10)
            if (seenKeys.add("OPTICAL_QR_CODE:$idx")) {
                allThreats.add(
                    DetectedThreat(
                        value = "QR_CODE_${idx + 1}",
                        start = 0,
                        end = 0,
                        category = "OPTICAL_QR_CODE",
                        description = "Optical QR Code / Smart-ID Payload Black-Boxed",
                        confidence = 0.97
                    )
                )
            }
        }

        scanOcrPass(visionText1, 1.0f, canvas, mutableBmp.width, mutableBmp.height, allThreats, seenKeys)

        // Pass 2: High-contrast adaptive OCR for dark/silver/glare cards when Pass 1 saw < 2 threats
        if (allThreats.size < 2) {
            val maxDim = maxOf(sourceBitmap.width, sourceBitmap.height)
            val scale = if (maxDim <= 1050) 1.75f else (1800f / maxDim.toFloat()).coerceIn(0.6f, 1.75f)
            val boosted = createHighContrastUpscaled(sourceBitmap, scale)
            try {
                val visionText2: Text = recognizer.process(InputImage.fromBitmap(boosted, 0)).await()
                scanOcrPass(visionText2, 1.0f / scale, canvas, mutableBmp.width, mutableBmp.height, allThreats, seenKeys)
            } finally {
                boosted.recycle()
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
            TelemetryHub.instance.recordWiretap("VISION_GATEWAY ($filename)", "[PNG VERIFIED CLEAN] $filename", 0)
            TelemetryHub.instance.recordEvent("IMAGE_SCANNED_CLEAN", mapOf("filename" to filename, "status" to "CLEAN", "redaction_count" to 0), dtMs)
        }

        return VisionRedactionResult(
            isBlocked = false,
            blockReason = "",
            isRedacted = allThreats.isNotEmpty(),
            redactionCount = allThreats.size,
            redactedBitmap = mutableBmp,
            detectedThreats = allThreats,
            ocrTextPreview = fullText1.take(300),
            latencyMs = dtMs
        )
    }

    private fun drawPaddedBox(canvas: Canvas, rect: Rect, maxW: Int, maxH: Int, pad: Int = 7) {
        val left = maxOf(0, rect.left - pad).toFloat()
        val top = maxOf(0, rect.top - pad).toFloat()
        val right = minOf(maxW, rect.right + pad).toFloat()
        val bottom = minOf(maxH, rect.bottom + pad).toFloat()
        canvas.drawRect(left, top, right, bottom, blackPaint)
    }
}
