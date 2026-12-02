package com.ciphergateway.shield.service

import android.Manifest
import android.content.ContentValues
import android.content.Context
import android.content.pm.PackageManager
import android.database.ContentObserver
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.media.MediaScannerConnection
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.os.Handler
import android.os.Looper
import android.provider.MediaStore
import androidx.core.content.ContextCompat
import com.ciphergateway.shield.core.TelemetryHub
import com.ciphergateway.shield.vision.VisionRedactor
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import java.io.File
import java.io.FileOutputStream
import java.util.Collections

/**
 * Automatic Zero-Effort Image & Screenshot Guard:
 * Watches MediaStore for newly captured screenshots or saved card/.env images in the background.
 * When secrets/cards are detected, automatically black-boxes them in-place (with All Files Access)
 * or saves a clean copy at the top of Recent Photos before ChatGPT/Gemini/Chrome can upload them.
 */
class AutoImageSentinel(
    private val context: Context,
    private val prefs: ShieldPreferences
) {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val processedKeys = Collections.synchronizedSet(HashSet<String>())
    private var observer: ContentObserver? = null
    private var started = false
    private var scanJob: Job? = null

    fun hasFullFileAccess(): Boolean {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            Environment.isExternalStorageManager()
        } else {
            ContextCompat.checkSelfPermission(context, Manifest.permission.WRITE_EXTERNAL_STORAGE) ==
                PackageManager.PERMISSION_GRANTED
        }
    }

    fun start() {
        if (started) return
        started = true
        val obs = object : ContentObserver(Handler(Looper.getMainLooper())) {
            override fun onChange(selfChange: Boolean, uri: Uri?) {
                if (!prefs.shieldEnabled || !prefs.autoImageGuard) return
                scheduleRecentScan()
            }
        }
        observer = obs
        try {
            context.contentResolver.registerContentObserver(
                MediaStore.Images.Media.EXTERNAL_CONTENT_URI,
                true,
                obs
            )
        } catch (_: Throwable) {
        }
    }

    fun stop() {
        started = false
        scanJob?.cancel()
        observer?.let {
            try {
                context.contentResolver.unregisterContentObserver(it)
            } catch (_: Throwable) {
            }
        }
        observer = null
    }

    private fun scheduleRecentScan() {
        scanJob?.cancel()
        scanJob = scope.launch {
            delay(650L)
            scanLatestMediaImages()
        }
    }

    @Suppress("DEPRECATION")
    private fun scanLatestMediaImages() {
        val nowSec = System.currentTimeMillis() / 1000L
        val projection = arrayOf(
            MediaStore.Images.Media._ID,
            MediaStore.Images.Media.DATA,
            MediaStore.Images.Media.DISPLAY_NAME
        )
        val selection = "${MediaStore.Images.Media.DATE_ADDED} >= ?"
        val args = arrayOf((nowSec - 25L).toString())

        val candidates = mutableListOf<Triple<Long, String, String>>()
        try {
            context.contentResolver.query(
                MediaStore.Images.Media.EXTERNAL_CONTENT_URI,
                projection,
                selection,
                args,
                "${MediaStore.Images.Media.DATE_ADDED} DESC"
            )?.use { cursor ->
                val idCol = cursor.getColumnIndex(MediaStore.Images.Media._ID)
                val dataCol = cursor.getColumnIndex(MediaStore.Images.Media.DATA)
                val nameCol = cursor.getColumnIndex(MediaStore.Images.Media.DISPLAY_NAME)
                var count = 0
                while (cursor.moveToNext() && count < 3) {
                    val id = if (idCol >= 0) cursor.getLong(idCol) else -1L
                    val path = if (dataCol >= 0) cursor.getString(dataCol) ?: "" else ""
                    val name = if (nameCol >= 0) cursor.getString(nameCol) ?: "image.png" else "image.png"
                    if (path.isNotBlank()) {
                        candidates.add(Triple(id, path, name))
                        count++
                    }
                }
            }
        } catch (_: Throwable) {
            return
        }

        for ((mediaId, path, name) in candidates) {
            if (name.startsWith("CipherSafe_", ignoreCase = true) || path.contains("CipherGateway_Safe")) continue
            val file = File(path)
            if (!file.exists() || !file.isFile || file.length() <= 0L) continue
            val key = "$path:${file.length()}"
            if (!processedKeys.add(key)) continue

            val bmp = decodeBoundedBitmap(file) ?: continue
            try {
                val result = kotlinx.coroutines.runBlocking {
                    VisionRedactor.redactBitmapInMemory(bmp, name)
                }
                if (result.isRedacted) {
                    val format = if (path.endsWith(".jpg", true) || path.endsWith(".jpeg", true)) {
                        Bitmap.CompressFormat.JPEG
                    } else {
                        Bitmap.CompressFormat.PNG
                    }
                    if (file.canWrite()) {
                        FileOutputStream(file).use { out ->
                            result.redactedBitmap.compress(format, 95, out)
                        }
                        processedKeys.add("$path:${file.length()}")
                        MediaScannerConnection.scanFile(context, arrayOf(path), null, null)
                        TelemetryHub.instance.recordWiretap(
                            "AUTO_IMAGE_SENTINEL ($name)",
                            "[IN-PLACE REDACTED] ${result.redactionCount} regions black-boxed before any app could upload",
                            result.redactionCount
                        )
                        FloatingHudService.flashStatus("Auto-Redacted Card ($name)", isAlert = false)
                    } else if (mediaId >= 0L) {
                        saveSafeCopyToGallery(result.redactedBitmap, name)
                        FloatingHudService.flashStatus("Safe Copy Saved (Grant All Files for In-Place)", isAlert = true)
                    }
                }
            } catch (_: Throwable) {
            } finally {
                bmp.recycle()
            }
        }
    }

    private fun decodeBoundedBitmap(file: File): Bitmap? {
        return try {
            val opts = BitmapFactory.Options().apply { inJustDecodeBounds = true }
            BitmapFactory.decodeFile(file.absolutePath, opts)
            var sample = 1
            val maxDim = maxOf(opts.outWidth, opts.outHeight)
            while (maxDim / sample > 2200) sample *= 2
            val decodeOpts = BitmapFactory.Options().apply { inSampleSize = sample }
            BitmapFactory.decodeFile(file.absolutePath, decodeOpts)
        } catch (_: Throwable) {
            null
        }
    }

    private fun saveSafeCopyToGallery(bmp: Bitmap, origName: String) {
        try {
            val values = ContentValues().apply {
                put(MediaStore.Images.Media.DISPLAY_NAME, "CipherSafe_$origName")
                put(MediaStore.Images.Media.MIME_TYPE, "image/png")
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    put(MediaStore.Images.Media.RELATIVE_PATH, "${Environment.DIRECTORY_PICTURES}/CipherGateway_Safe")
                }
            }
            val uri = context.contentResolver.insert(MediaStore.Images.Media.EXTERNAL_CONTENT_URI, values) ?: return
            context.contentResolver.openOutputStream(uri)?.use { out ->
                bmp.compress(Bitmap.CompressFormat.PNG, 95, out)
            }
        } catch (_: Throwable) {
        }
    }
}
