package com.ciphergateway.shield.vision

import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.Rect
import android.graphics.Typeface
import android.graphics.pdf.PdfDocument
import android.graphics.pdf.PdfRenderer
import android.os.ParcelFileDescriptor
import com.ciphergateway.shield.core.DetectedThreat
import com.ciphergateway.shield.core.TelemetryHub
import java.io.File
import java.io.FileOutputStream
import kotlin.math.min

data class PdfRedactionResult(
    val outputPdfFile: File,
    val firstPagePreviewBitmap: Bitmap?,
    val pageCount: Int,
    val totalRedactions: Int,
    val threats: List<DetectedThreat>,
    val latencyMs: Double
)

object PdfSanitizer {
    fun generateSampleConfidentialPdf(cacheDir: File): File {
        val outFile = File(cacheDir, "sample_kyc_dossier.pdf")
        val doc = PdfDocument()
        val w = 900
        val h = 1160
        val pageInfo = PdfDocument.PageInfo.Builder(w, h, 1).create()
        val page = doc.startPage(pageInfo)
        val c = page.canvas
        c.drawColor(Color.WHITE)

        val hdrBg = Paint().apply { color = Color.parseColor("#0B2B26") }
        c.drawRect(0f, 0f, w.toFloat(), 110f, hdrBg)

        val titlePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = Color.parseColor("#DAF1DE")
            textSize = 26f
            typeface = Typeface.create(Typeface.SANS_SERIF, Typeface.BOLD)
        }
        c.drawText("CONFIDENTIAL FINTECH & KYC DOSSIER", 44f, 68f, titlePaint)

        val bodyPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = Color.parseColor("#0F172A")
            textSize = 22f
            typeface = Typeface.MONOSPACE
        }
        val lines = listOf(
            "Customer Name: Rahim Uddin",
            "Smart NID: 1994123456789",
            "Mobile Phone: 01711223344",
            "Visa Card: 4111 2222 3333 4444",
            "IBAN: DE89370400440532013000",
            "OPENAI_API_KEY=sk-proj-912837498172348123049812034812304918234",
            "DATABASE_URL=postgresql://admin:S3cr3t@10.0.4.22:5432/prod",
            "Jump IP: 192.168.10.45:8080"
        )
        var y = 190f
        for (line in lines) {
            c.drawText(line, 44f, y, bodyPaint)
            y += 76f
        }

        doc.finishPage(page)
        FileOutputStream(outFile).use { doc.writeTo(it) }
        doc.close()
        return outFile
    }

    suspend fun redactPdfFile(inputFile: File, outputDir: File): PdfRedactionResult {
        val t0 = System.nanoTime()
        outputDir.mkdirs()
        val outFile = File(outputDir, "cipher_redacted.pdf")
        val allThreats = mutableListOf<DetectedThreat>()
        var totalRedactions = 0
        var previewBmp: Bitmap? = null
        var renderedCount = 0

        val outDoc = PdfDocument()
        val pfd = ParcelFileDescriptor.open(inputFile, ParcelFileDescriptor.MODE_READ_ONLY)
        pfd.use { fd ->
            val renderer = PdfRenderer(fd)
            renderer.use { pdf ->
                val count = min(pdf.pageCount, 8)
                renderedCount = count
                for (i in 0 until count) {
                    val page = pdf.openPage(i)
                    page.use { p ->
                        val scale = min(2.0f, 1600f / maxOf(1, p.width, p.height).toFloat())
                        val bw = maxOf(120, (p.width * scale).toInt())
                        val bh = maxOf(120, (p.height * scale).toInt())
                        val pageBmp = Bitmap.createBitmap(bw, bh, Bitmap.Config.ARGB_8888)
                        Canvas(pageBmp).drawColor(Color.WHITE)
                        p.render(pageBmp, null, null, PdfRenderer.Page.RENDER_MODE_FOR_DISPLAY)

                        val visionRes = VisionRedactor.redactBitmapInMemory(pageBmp, "${inputFile.name}_p${i + 1}.png")
                        pageBmp.recycle()

                        totalRedactions += visionRes.redactionCount
                        allThreats.addAll(visionRes.detectedThreats)
                        val outPageBmp = visionRes.redactedBitmap
                        if (i == 0) {
                            previewBmp = outPageBmp.copy(Bitmap.Config.ARGB_8888, false)
                        }
                        val outInfo = PdfDocument.PageInfo.Builder(outPageBmp.width, outPageBmp.height, i + 1).create()
                        val outPage = outDoc.startPage(outInfo)
                        outPage.canvas.drawBitmap(outPageBmp, null, Rect(0, 0, outPageBmp.width, outPageBmp.height), null)
                        outDoc.finishPage(outPage)
                        outPageBmp.recycle()
                    }
                }
            }
        }

        FileOutputStream(outFile).use { outDoc.writeTo(it) }
        outDoc.close()

        val dtMs = (System.nanoTime() - t0) / 1_000_000.0
        TelemetryHub.instance.recordWiretap(
            "PDF_SANITY (${inputFile.name})",
            "[PDF REDACTED IN RAM] ${renderedCount}p · $totalRedactions black-boxes",
            totalRedactions
        )
        return PdfRedactionResult(
            outputPdfFile = outFile,
            firstPagePreviewBitmap = previewBmp,
            pageCount = renderedCount,
            totalRedactions = totalRedactions,
            threats = allThreats,
            latencyMs = dtMs
        )
    }
}
