package com.ciphergateway.shield.vision

import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.RectF
import android.graphics.Typeface
import java.io.ByteArrayOutputStream

/**
 * Generates clean in-RAM synthetic demo images (corporate card & VS Code .env terminal screenshot)
 * for zero-internet offline Science Fest demonstrations.
 */
object SampleAssetGenerator {

    fun generateSampleCardBitmap(): Bitmap {
        val w = 840
        val h = 520
        val bmp = Bitmap.createBitmap(w, h, Bitmap.Config.ARGB_8888)
        val canvas = Canvas(bmp)
        canvas.drawColor(Color.parseColor("#0B2B26"))

        val cardBg = Paint(Paint.ANTI_ALIAS_FLAG).apply { color = Color.parseColor("#163832") }
        canvas.drawRoundRect(RectF(24f, 24f, (w - 24).toFloat(), (h - 24).toFloat()), 28f, 28f, cardBg)

        val chipPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { color = Color.parseColor("#EAB308") }
        canvas.drawRoundRect(RectF(72f, 150f, 158f, 214f), 12f, 12f, chipPaint)

        val brandPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = Color.parseColor("#DAF1DE")
            textSize = 30f
            typeface = Typeface.create(Typeface.SANS_SERIF, Typeface.BOLD)
        }
        canvas.drawText("ACME FINTECH CORPORATE", 72f, 92f, brandPaint)

        val visaPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = Color.parseColor("#34D399")
            textSize = 34f
            typeface = Typeface.create(Typeface.SANS_SERIF, Typeface.BOLD)
        }
        canvas.drawText("VISA", 680f, 92f, visaPaint)

        val panPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = Color.WHITE
            textSize = 44f
            typeface = Typeface.MONOSPACE
            isFakeBoldText = true
        }
        canvas.drawText("4111  1111  1111  1111", 72f, 305f, panPaint)

        val metaPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = Color.parseColor("#A7F3D0")
            textSize = 26f
            typeface = Typeface.MONOSPACE
        }
        canvas.drawText("VALID THRU 12/28   CVV 892", 72f, 382f, metaPaint)
        canvas.drawText("CARDHOLDER RAHIM UDDIN", 72f, 444f, metaPaint)

        return bmp
    }

    fun generateSampleEnvScreenshotBitmap(): Bitmap {
        val w = 960
        val h = 420
        val bmp = Bitmap.createBitmap(w, h, Bitmap.Config.ARGB_8888)
        val canvas = Canvas(bmp)
        canvas.drawColor(Color.parseColor("#12161C"))

        val headerPaint = Paint().apply { color = Color.parseColor("#1C212A") }
        canvas.drawRect(0f, 0f, w.toFloat(), 54f, headerPaint)

        val titlePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = Color.parseColor("#B4C0D2")
            textSize = 22f
            typeface = Typeface.MONOSPACE
        }
        canvas.drawText(".env  -  fintech-backend  -  VS Code", 28f, 35f, titlePaint)

        val lines = listOf(
            "OPENAI_API_KEY=sk-proj-912837498172348123049812034812304918234" to "#7EE787",
            "DATABASE_URL=postgresql://admin:S3cr3tP4ss!@db.internal:5432/prod" to "#79C0FF",
            "INTERNAL_JUMP_IP=192.168.10.45:8080" to "#FFA657",
            "ADMIN_CONTACT=secops@bank-bd.com" to "#D2A8FF",
            "TREASURY_IBAN=DE89370400440532013000" to "#FDE68A"
        )
        val codePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            textSize = 22f
            typeface = Typeface.MONOSPACE
        }
        var y = 112f
        for ((text, colorHex) in lines) {
            codePaint.color = Color.parseColor(colorHex)
            canvas.drawText(text, 28f, y, codePaint)
            y += 62f
        }
        return bmp
    }

    fun generateSampleSmartNidQrBitmap(): Pair<Bitmap, ByteArray> {
        val w = 880
        val h = 500
        val bmp = Bitmap.createBitmap(w, h, Bitmap.Config.ARGB_8888)
        val canvas = Canvas(bmp)
        canvas.drawColor(Color.parseColor("#ECF4F0"))

        val headerPaint = Paint().apply { color = Color.parseColor("#0B2B26") }
        canvas.drawRect(24f, 24f, (w - 24).toFloat(), 110f, headerPaint)

        val hdrText = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = Color.parseColor("#DAF1DE")
            textSize = 26f
            typeface = Typeface.create(Typeface.SANS_SERIF, Typeface.BOLD)
        }
        canvas.drawText("BANGLADESH SMART NATIONAL ID (SAMPLE)", 48f, 78f, hdrText)

        val bodyText = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = Color.parseColor("#0F172A")
            textSize = 26f
            typeface = Typeface.MONOSPACE
        }
        canvas.drawText("Name: Md. Rahim Uddin", 48f, 175f, bodyText)
        canvas.drawText("DOB:  14 Aug 1994", 48f, 232f, bodyText)
        canvas.drawText("NID:  1994123456789", 48f, 290f, bodyText)
        canvas.drawText("MOB:  01711223344", 48f, 348f, bodyText)

        // Draw crisp 21x21 QR Code with 3 authentic 7x7 (1:1:3:1:1) finder squares
        val qrX = 580f
        val qrY = 150f
        val mod = 11f
        val whitePaint = Paint().apply { color = Color.WHITE }
        val blackPaint = Paint().apply { color = Color.BLACK }
        canvas.drawRect(qrX - 10f, qrY - 10f, qrX + 21f * mod + 10f, qrY + 21f * mod + 10f, whitePaint)

        fun drawFinder(colOff: Int, rowOff: Int) {
            val x = qrX + colOff * mod
            val y = qrY + rowOff * mod
            canvas.drawRect(x, y, x + 7f * mod, y + 7f * mod, blackPaint)
            canvas.drawRect(x + mod, y + mod, x + 6f * mod, y + 6f * mod, whitePaint)
            canvas.drawRect(x + 2f * mod, y + 2f * mod, x + 5f * mod, y + 5f * mod, blackPaint)
        }
        drawFinder(0, 0)
        drawFinder(14, 0)
        drawFinder(0, 14)

        for (r in 0 until 21) {
            for (c in 0 until 21) {
                val inCorner = (r < 8 && c < 8) || (r < 8 && c >= 13) || (r >= 13 && c < 8)
                if (inCorner) continue
                if (((r * 7 + c * 11) % 3 == 0) || (r == 6 && c % 2 == 0) || (c == 6 && r % 2 == 0)) {
                    val px = qrX + c * mod
                    val py = qrY + r * mod
                    canvas.drawRect(px, py, px + mod, py + mod, blackPaint)
                }
            }
        }

        val bos = ByteArrayOutputStream()
        bmp.compress(Bitmap.CompressFormat.PNG, 95, bos)
        return bmp to bos.toByteArray()
    }
}
