package com.ciphergateway.shield.vision

import android.graphics.Bitmap
import android.graphics.Rect
import android.media.ExifInterface
import android.os.Build
import com.ciphergateway.shield.core.DetectedThreat
import java.io.ByteArrayInputStream
import kotlin.math.abs
import kotlin.math.max
import kotlin.math.min

/**
 * Optical Privacy 2.0 (Offline, Zero External Dependencies):
 * 1. Scans JPEG/WebP/HEIC EXIF headers for embedded GPS Coordinates & Camera Make/Model.
 * 2. Detects QR Code 1:1:3:1:1 Finder Patterns to black-box Smart-ID / Payment QR payloads.
 */
object QrAndExifDetector {

    fun detectExifThreats(rawBytes: ByteArray?): List<DetectedThreat> {
        if (rawBytes == null || rawBytes.isEmpty() || Build.VERSION.SDK_INT < Build.VERSION_CODES.N) {
            return emptyList()
        }
        val out = mutableListOf<DetectedThreat>()
        try {
            val exif = ExifInterface(ByteArrayInputStream(rawBytes))
            val lat = exif.getAttribute(ExifInterface.TAG_GPS_LATITUDE)
            val lon = exif.getAttribute(ExifInterface.TAG_GPS_LONGITUDE)
            if (!lat.isNullOrBlank() || !lon.isNullOrBlank()) {
                out.add(
                    DetectedThreat(
                        value = "EXIF_GPS",
                        start = 0,
                        end = 0,
                        category = "PRIVACY_EXIF_GPS",
                        description = "Hidden EXIF GPS Coordinates Stripped from Image",
                        confidence = 0.99
                    )
                )
            } else {
                val make = exif.getAttribute(ExifInterface.TAG_MAKE)
                val model = exif.getAttribute(ExifInterface.TAG_MODEL)
                if (!make.isNullOrBlank() || !model.isNullOrBlank()) {
                    out.add(
                        DetectedThreat(
                            value = "EXIF_DEVICE",
                            start = 0,
                            end = 0,
                            category = "PRIVACY_EXIF_META",
                            description = "Camera EXIF Device Metadata Stripped",
                            confidence = 0.92
                        )
                    )
                }
            }
        } catch (_: Throwable) {
        }
        return out
    }

    private data class FinderBox(val cx: Float, val cy: Float, val modSize: Float)

    private fun checkFinderRatio(counts: IntArray): Float? {
        var total = 0
        for (c in counts) {
            if (c <= 0) return null
            total += c
        }
        if (total < 7) return null
        val unit = total / 7.0f
        val tol = unit * 0.48f
        if (abs(counts[0] - unit) > tol) return null
        if (abs(counts[1] - unit) > tol) return null
        if (abs(counts[2] - 3f * unit) > 3f * tol) return null
        if (abs(counts[3] - unit) > tol) return null
        if (abs(counts[4] - unit) > tol) return null
        return unit
    }

    private fun confirmVerticalRatio(gray: IntArray, w: Int, h: Int, cx: Int, cy: Int, expUnit: Float): Boolean {
        val threshold = 135
        val upMax = min(h - 1, cy)
        var r = cy
        while (r >= 0 && gray[r * w + cx] < threshold) r--
        val darkCenterTop = r + 1
        while (r >= 0 && gray[r * w + cx] >= threshold) r--
        val lightTop = darkCenterTop - 1 - r
        while (r >= 0 && gray[r * w + cx] < threshold) r--
        val darkTop = (darkCenterTop - 1 - lightTop) - r

        r = cy
        while (r < h && gray[r * w + cx] < threshold) r++
        val darkCenterBot = r - 1
        while (r < h && gray[r * w + cx] >= threshold) r++
        val lightBot = r - 1 - darkCenterBot
        while (r < h && gray[r * w + cx] < threshold) r++
        val darkBot = r - 1 - darkCenterBot - lightBot

        val counts = intArrayOf(darkTop, lightTop, (darkCenterBot - darkCenterTop + 1), lightBot, darkBot)
        if (upMax < 0) return false
        val vUnit = checkFinderRatio(counts) ?: return false
        return abs(vUnit - expUnit) <= max(2.0f, expUnit * 0.65f)
    }

    fun detectQrCodeBounds(bitmap: Bitmap): List<Rect> {
        val origW = bitmap.width
        val origH = bitmap.height
        if (origW < 40 || origH < 40) return emptyList()

        val maxDim = max(origW, origH)
        val scale = if (maxDim > 600) 600f / maxDim.toFloat() else 1.0f
        val sw = max(1, (origW * scale).toInt())
        val sh = max(1, (origH * scale).toInt())
        val scaled = if (scale < 1.0f) Bitmap.createScaledBitmap(bitmap, sw, sh, false) else bitmap

        val pixels = IntArray(sw * sh)
        scaled.getPixels(pixels, 0, sw, 0, 0, sw, sh)
        if (scaled !== bitmap) scaled.recycle()

        val gray = IntArray(sw * sh)
        for (i in pixels.indices) {
            val p = pixels[i]
            val r = (p shr 16) and 0xFF
            val g = (p shr 8) and 0xFF
            val b = p and 0xFF
            gray[i] = (r * 30 + g * 59 + b * 11) / 100
        }

        val threshold = 135
        val rawFinders = mutableListOf<FinderBox>()
        val step = max(1, sh / 220)

        for (y in 2 until sh - 2 step step) {
            val rowOff = y * sw
            val counts = IntArray(5)
            var state = 0
            for (x in 0 until sw) {
                val isDark = gray[rowOff + x] < threshold
                if (isDark) {
                    if (state == 1 || state == 3) state++
                    counts[state]++
                } else {
                    if (state == 0 || state == 2 || state == 4) {
                        if (state == 4) {
                            val unit = checkFinderRatio(counts)
                            if (unit != null) {
                                val cx = x - counts[4] - counts[3] - counts[2] / 2
                                if (cx in 1 until sw - 1 && confirmVerticalRatio(gray, sw, sh, cx, y, unit)) {
                                    rawFinders.add(FinderBox(cx.toFloat(), y.toFloat(), unit))
                                }
                            }
                            counts[0] = counts[2]
                            counts[1] = counts[3]
                            counts[2] = counts[4]
                            counts[3] = 1
                            counts[4] = 0
                            state = 3
                        } else {
                            state++
                            counts[state]++
                        }
                    } else {
                        counts[state]++
                    }
                }
            }
        }

        if (rawFinders.size < 3) return emptyList()

        // Cluster nearby detections into distinct finder squares
        val clusters = mutableListOf<FinderBox>()
        for (fb in rawFinders) {
            val mergeRadius = max(10f, fb.modSize * 5.0f)
            val existingIdx = clusters.indexOfFirst {
                abs(it.cx - fb.cx) < mergeRadius && abs(it.cy - fb.cy) < mergeRadius
            }
            if (existingIdx >= 0) {
                val ex = clusters[existingIdx]
                clusters[existingIdx] = FinderBox((ex.cx + fb.cx) / 2f, (ex.cy + fb.cy) / 2f, (ex.modSize + fb.modSize) / 2f)
            } else {
                clusters.add(fb)
            }
        }

        if (clusters.size < 3) return emptyList()

        // Locate a valid trio of finder squares of similar module scale forming QR corners
        val invScale = 1.0f / scale
        val qrRects = mutableListOf<Rect>()
        val used = BooleanArray(clusters.size)
        for (i in clusters.indices) {
            if (used[i]) continue
            val group = mutableListOf(i)
            val a = clusters[i]
            for (j in clusters.indices) {
                if (i == j || used[j]) continue
                val b = clusters[j]
                val ratio = min(a.modSize, b.modSize) / max(0.1f, max(a.modSize, b.modSize))
                if (ratio < 0.55f) continue
                val dist = kotlin.math.hypot((a.cx - b.cx).toDouble(), (a.cy - b.cy).toDouble()).toFloat()
                if (dist in (a.modSize * 6f)..(a.modSize * 90f)) {
                    group.add(j)
                }
            }
            if (group.size >= 3) {
                group.forEach { used[it] = true }
                var minX = Float.MAX_VALUE
                var minY = Float.MAX_VALUE
                var maxX = Float.MIN_VALUE
                var maxY = Float.MIN_VALUE
                for (idx in group) {
                    val f = clusters[idx]
                    val halfFinder = f.modSize * 4.2f
                    minX = min(minX, f.cx - halfFinder)
                    minY = min(minY, f.cy - halfFinder)
                    maxX = max(maxX, f.cx + halfFinder)
                    maxY = max(maxY, f.cy + halfFinder)
                }
                qrRects.add(
                    Rect(
                        max(0, (minX * invScale).toInt()),
                        max(0, (minY * invScale).toInt()),
                        min(origW, (maxX * invScale).toInt()),
                        min(origH, (maxY * invScale).toInt())
                    )
                )
            }
        }
        return qrRects
    }
}
