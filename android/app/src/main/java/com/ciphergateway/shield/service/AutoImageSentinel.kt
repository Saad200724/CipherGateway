package com.ciphergateway.shield.service

import android.Manifest
import android.content.ContentUris
import android.content.ContentValues
import android.content.Context
import android.content.pm.PackageManager
import android.database.ContentObserver
import android.graphics.Bitmap
import android.media.MediaScannerConnection
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.os.FileObserver
import android.os.Handler
import android.os.Looper
import android.provider.MediaStore
import android.util.Log
import androidx.core.content.ContextCompat
import com.ciphergateway.shield.core.TelemetryHub
import com.ciphergateway.shield.vision.VisionRedactor
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.io.File
import java.io.FileOutputStream
import java.util.Collections

/**
 * Automatic Zero-Effort Image & Screenshot Guard:
 * Watches both MediaStore and key user directories (Pictures, Screenshots, Download)
 * so newly captured screenshots or downloaded card/.env photos are automatically
 * black-boxed in-place before ChatGPT, Gemini, Claude, or Chrome can upload them.
 */
class AutoImageSentinel(
    private val context: Context,
    private val prefs: ShieldPreferences
) {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val processedKeys = Collections.synchronizedSet(HashSet<String>())
    private var observer: ContentObserver? = null
    private val fileObservers = mutableListOf<FileObserver>()
    private var started = false
    private val scanMutex = Mutex()
    private var pollJob: Job? = null

    private fun watchedDirs(): List<File> = listOf(
        File(Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DCIM), "Camera"),
        Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DCIM),
        Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_PICTURES),
        File(Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_PICTURES), "Screenshots"),
        File(Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DCIM), "Screenshots"),
        Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS)
    )

    fun hasFullFileAccess(): Boolean {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            Environment.isExternalStorageManager()
        } else {
            ContextCompat.checkSelfPermission(context, Manifest.permission.WRITE_EXTERNAL_STORAGE) ==
                PackageManager.PERMISSION_GRANTED
        }
    }

    private fun attachFileObservers() {
        for (fo in fileObservers) {
            try {
                fo.stopWatching()
            } catch (_: Throwable) {
            }
        }
        fileObservers.clear()
        for (dir in watchedDirs()) {
            if (!dir.exists() || !dir.isDirectory) continue
            try {
                @Suppress("DEPRECATION")
                val fo = object : FileObserver(dir.absolutePath, CLOSE_WRITE or MOVED_TO) {
                    override fun onEvent(event: Int, relPath: String?) {
                        if (relPath == null || !prefs.shieldEnabled || !prefs.autoImageGuard) return
                        if (!isImageName(relPath)) return
                        val full = File(dir, relPath).absolutePath
                        Log.i(TAG, "FileObserver event=$event path=$full")
                        scheduleRecentScan(full)
                    }
                }
                fo.startWatching()
                fileObservers.add(fo)
            } catch (t: Throwable) {
                Log.w(TAG, "FileObserver failed for ${dir.absolutePath}: ${t.message}")
            }
        }
    }

    fun refreshObservers() {
        if (!started) {
            start()
            return
        }
        attachFileObservers()
        scheduleRecentScan(null)
    }

    fun start() {
        if (started) return
        started = true
        Log.i(TAG, "AutoImageSentinel started (fullFileAccess=${hasFullFileAccess()})")

        val obs = object : ContentObserver(Handler(Looper.getMainLooper())) {
            override fun onChange(selfChange: Boolean, uri: Uri?) {
                if (!prefs.shieldEnabled || !prefs.autoImageGuard) return
                Log.i(TAG, "MediaStore onChange uri=$uri")
                scheduleRecentScan(null)
            }
        }
        observer = obs
        try {
            context.contentResolver.registerContentObserver(
                MediaStore.Images.Media.EXTERNAL_CONTENT_URI,
                true,
                obs
            )
        } catch (t: Throwable) {
            Log.w(TAG, "Failed to register MediaStore observer: ${t.message}")
        }

        attachFileObservers()

        pollJob?.cancel()
        pollJob = scope.launch {
            while (isActive && started) {
                if (prefs.shieldEnabled && prefs.autoImageGuard) {
                    scanMutex.withLock {
                        scanLatestMediaImages()
                        scanNewestDirectoryFiles()
                    }
                }
                delay(2500L)
            }
        }
    }

    fun stop() {
        started = false
        pollJob?.cancel()
        observer?.let {
            try {
                context.contentResolver.unregisterContentObserver(it)
            } catch (_: Throwable) {
            }
        }
        observer = null
        for (fo in fileObservers) {
            try {
                fo.stopWatching()
            } catch (_: Throwable) {
            }
        }
        fileObservers.clear()
    }

    private fun scheduleRecentScan(directPath: String?) {
        scope.launch {
            delay(350L)
            scanMutex.withLock {
                if (directPath != null) {
                    processSingleFile(-1L, directPath, File(directPath).name)
                }
                scanLatestMediaImages()
                scanNewestDirectoryFiles()
            }
        }
    }

    @Suppress("DEPRECATION")
    private suspend fun scanLatestMediaImages() {
        val projection = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            arrayOf(
                MediaStore.Images.Media._ID,
                MediaStore.Images.Media.DATA,
                MediaStore.Images.Media.DISPLAY_NAME,
                MediaStore.Images.Media.IS_PENDING
            )
        } else {
            arrayOf(
                MediaStore.Images.Media._ID,
                MediaStore.Images.Media.DATA,
                MediaStore.Images.Media.DISPLAY_NAME
            )
        }
        val candidates = mutableListOf<Triple<Long, String, String>>()
        try {
            context.contentResolver.query(
                MediaStore.Images.Media.EXTERNAL_CONTENT_URI,
                projection,
                null,
                null,
                "${MediaStore.Images.Media.DATE_MODIFIED} DESC"
            )?.use { cursor ->
                val idCol = cursor.getColumnIndex(MediaStore.Images.Media._ID)
                val dataCol = cursor.getColumnIndex(MediaStore.Images.Media.DATA)
                val nameCol = cursor.getColumnIndex(MediaStore.Images.Media.DISPLAY_NAME)
                val pendingCol = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    cursor.getColumnIndex(MediaStore.Images.Media.IS_PENDING)
                } else {
                    -1
                }
                var count = 0
                while (cursor.moveToNext() && count < 10) {
                    if (pendingCol >= 0 && cursor.getInt(pendingCol) == 1) continue
                    val id = if (idCol >= 0) cursor.getLong(idCol) else -1L
                    val path = if (dataCol >= 0) cursor.getString(dataCol) ?: "" else ""
                    val name = if (nameCol >= 0) cursor.getString(nameCol) ?: "image.png" else "image.png"
                    if (path.isNotBlank() || id >= 0L) {
                        candidates.add(Triple(id, path, name))
                        count++
                    }
                }
            }
        } catch (t: Throwable) {
            Log.w(TAG, "MediaStore query error: ${t.message}")
            return
        }

        for ((mediaId, path, name) in candidates) {
            processSingleFile(mediaId, path, name)
        }
    }

    private suspend fun scanNewestDirectoryFiles() {
        for (dir in watchedDirs()) {
            if (!dir.exists() || !dir.isDirectory) continue
            val recent = dir.listFiles()
                ?.asSequence()
                ?.filter { it.isFile && !it.name.startsWith(".") && isImageName(it.name) }
                ?.sortedByDescending { it.lastModified() }
                ?.take(4)
                ?.toList()
                ?: continue
            for (file in recent) {
                processSingleFile(-1L, file.absolutePath, file.name)
            }
        }
    }

    private fun isImageName(name: String): Boolean {
        val lower = name.lowercase()
        return lower.endsWith(".png") || lower.endsWith(".jpg") || lower.endsWith(".jpeg") || lower.endsWith(".webp")
    }

    private suspend fun processSingleFile(mediaId: Long, path: String, name: String) {
        if (name.startsWith("CipherSafe_", ignoreCase = true) || path.contains("CipherGateway_Safe")) return
        val file = File(path)
        val fileReadable = path.isNotBlank() && file.exists() && file.isFile && file.length() > 0L && file.canRead()
        if (!fileReadable && mediaId < 0L) return

        val key = if (file.exists()) "$path:${file.length()}" else "media:$mediaId:$name"
        if (processedKeys.contains(key)) return

        var rawBytes: ByteArray? = null
        var bmp: Bitmap? = null
        if (fileReadable) {
            rawBytes = try {
                if (file.length() <= 12L * 1024L * 1024L) file.readBytes() else null
            } catch (_: Throwable) {
                null
            }
            bmp = VisionRedactor.decodeUprightBitmapFromFile(file, maxDim = 2200)
        } else if (mediaId >= 0L) {
            val contentUri = ContentUris.withAppendedId(MediaStore.Images.Media.EXTERNAL_CONTENT_URI, mediaId)
            rawBytes = try {
                context.contentResolver.openInputStream(contentUri)?.use { it.readBytes() }
            } catch (_: Throwable) {
                null
            }
            if (rawBytes != null && rawBytes.isNotEmpty()) {
                bmp = VisionRedactor.decodeUprightBitmap(rawBytes, maxDim = 2200)
            }
        }
        val decodedBmp = bmp ?: return
        processedKeys.add(key)

        Log.i(TAG, "Scanning image: ${if (path.isNotBlank()) path else "media:$mediaId"} (${decodedBmp.width}x${decodedBmp.height})")
        var redactedBmp: Bitmap? = null
        try {
            val result = VisionRedactor.redactBitmapInMemory(decodedBmp, name, rawBytes)
            redactedBmp = result.redactedBitmap
            Log.i(TAG, "Scan done for $name: isRedacted=${result.isRedacted} count=${result.redactionCount}")
            if (result.isRedacted) {
                val format = if (name.endsWith(".jpg", true) || name.endsWith(".jpeg", true) ||
                    path.endsWith(".jpg", true) || path.endsWith(".jpeg", true)
                ) {
                    Bitmap.CompressFormat.JPEG
                } else {
                    Bitmap.CompressFormat.PNG
                }
                if (file.exists() && file.canWrite()) {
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
                    FloatingHudService.flashStatus("Auto-Redacted ($name)", isAlert = false)
                } else {
                    saveSafeCopyToGallery(result.redactedBitmap, name)
                    TelemetryHub.instance.recordWiretap(
                        "AUTO_IMAGE_SENTINEL_SAFE_COPY ($name)",
                        "[SAFE COPY SAVED] ${result.redactionCount} regions black-boxed in Pictures/CipherGateway_Safe",
                        result.redactionCount
                    )
                    FloatingHudService.flashStatus("Safe Copy Saved (Grant All Files)", isAlert = true)
                }
            }
        } catch (t: Throwable) {
            Log.e(TAG, "Error redacting $path: ${t.message}")
        } finally {
            if (redactedBmp != null && redactedBmp !== decodedBmp && !redactedBmp.isRecycled) {
                redactedBmp.recycle()
            }
            if (!decodedBmp.isRecycled) {
                decodedBmp.recycle()
            }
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

    companion object {
        private const val TAG = "CipherAutoImage"
    }
}
