package com.ciphergateway.shield.vision

import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.RectF
import android.graphics.Typeface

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
}
