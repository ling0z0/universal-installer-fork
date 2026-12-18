package app.pwhs.universalinstaller.wearos.data

import android.content.ContentUris
import android.content.ContentValues
import android.content.Context
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.provider.MediaStore
import android.util.Log
import app.pwhs.core.data.ApkMetadataReader
import app.pwhs.core.install.isBundleFileName
import app.pwhs.core.util.SourceFileDeleter
import app.pwhs.core.util.WatchAppCheck
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.withContext
import java.io.File
import java.io.OutputStream
import java.util.UUID

/**
 * Packages received from the paired phone.
 *
 * The in-memory list is rebuilt from app cache and received Downloads on start, so packages survive
 * the watch killing this process between the transfer and the user opening the app.
 */
class WearApkRepository(
    private val context: Context,
    private val metadataReader: ApkMetadataReader,
) {

    private val cacheDir: File
        get() = File(context.filesDir, "wear_apk_cache").also { it.mkdirs() }

    private val receivedDownloadPath =
        "${Environment.DIRECTORY_DOWNLOADS}/UniversalInstaller/Received/"

    private val _apks = MutableStateFlow<List<WearApkInfo>>(emptyList())
    val apks: StateFlow<List<WearApkInfo>> = _apks.asStateFlow()

    private val _isLoading = MutableStateFlow(true)
    val isLoading: StateFlow<Boolean> = _isLoading.asStateFlow()

    /** Rebuilds the list from whatever is on disk. Files that no longer parse are deleted. */
    suspend fun refresh() = withContext(Dispatchers.IO) {
        _isLoading.value = true
        try {
            val localFiles: List<Pair<File, Uri?>> =
                cacheDir.listFiles().orEmpty().filter { it.isFile }.map { it to null }
            _apks.value = (localFiles + listReceivedDownloads())
                .mapNotNull { (file, uri) ->
                    readInfo(file, uri) ?: run {
                        if (uri == null) file.delete() else deleteIncomingDownload(uri)
                        null
                    }
                }
                .sortedByDescending { it.receivedAt }
        } finally {
            _isLoading.value = false
        }
    }

    /** Called by WearReceiverService once a full package has been written to disk. */
    suspend fun addApk(apkFile: File, contentUri: Uri? = null): WearApkInfo? = withContext(Dispatchers.IO) {
        val info = readInfo(apkFile, contentUri) ?: return@withContext null
        _apks.value = (_apks.value.filterNot { it.id == info.id } + info)
            .sortedByDescending { it.receivedAt }
        info
    }

    fun getById(id: String): WearApkInfo? = _apks.value.find { it.id == id }

    /** Bytes the queue occupies — measured on disk, so files that failed to parse still count. */
    suspend fun queueBytes(): Long = withContext(Dispatchers.IO) {
        cacheDir.listFiles().orEmpty().filter { it.isFile }.sumOf { it.length() } +
            listReceivedDownloads().sumOf { it.first.length() }
    }

    suspend fun clearAll() = withContext(Dispatchers.IO) {
        cacheDir.listFiles().orEmpty().forEach { it.delete() }
        listReceivedDownloads().forEach { (_, uri) -> uri?.let(::deleteIncomingDownload) }
        _apks.value = emptyList()
    }

    suspend fun deleteById(id: String) = withContext(Dispatchers.IO) {
        val entry = getById(id) ?: return@withContext
        val contentUri = entry.contentUri?.let(Uri::parse)
        if (contentUri == null) File(entry.cachedFilePath).delete() else deleteIncomingDownload(contentUri)
        _apks.value = _apks.value.filter { it.id != id }
    }

    /** Create a file in the cache dir to write incoming bytes into. */
    fun createTempApkFile(fileName: String): File {
        val safe = fileName.replace(Regex("[^a-zA-Z0-9._-]"), "_")
        return File(cacheDir, "${UUID.randomUUID()}_$safe")
    }

    fun createIncomingDownload(fileName: String): Uri {
        val safeName = fileName.replace(Regex("[^a-zA-Z0-9._-]"), "_").ifBlank { "received.apk" }
        val values = ContentValues().apply {
            put(MediaStore.MediaColumns.DISPLAY_NAME, "${UUID.randomUUID()}_$safeName")
            put(MediaStore.MediaColumns.MIME_TYPE, "application/octet-stream")
            put(MediaStore.MediaColumns.RELATIVE_PATH, receivedDownloadPath)
            put(MediaStore.MediaColumns.IS_PENDING, 1)
        }
        return context.contentResolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values)
            ?: error("Could not create package in Downloads")
    }

    fun openIncomingDownload(uri: Uri): OutputStream =
        context.contentResolver.openOutputStream(uri, "w")
            ?: error("Could not open package in Downloads")

    fun publishIncomingDownload(uri: Uri): File {
        val values = ContentValues().apply { put(MediaStore.MediaColumns.IS_PENDING, 0) }
        if (context.contentResolver.update(uri, values, null, null) == 0) {
            error("Could not publish package in Downloads")
        }
        val path = SourceFileDeleter.resolveFilePathFromUri(context, uri)
            ?: error("Could not resolve package path in Downloads")
        return File(path)
    }

    fun deleteIncomingDownload(uri: Uri) {
        context.contentResolver.delete(uri, null, null)
    }

    private fun listReceivedDownloads(): List<Pair<File, Uri?>> {
        val entries = mutableListOf<Pair<File, Uri?>>()
        val pendingUris = mutableListOf<Uri>()
        val collection = MediaStore.Downloads.EXTERNAL_CONTENT_URI
        val cursor = context.contentResolver.query(
            collection,
            arrayOf(MediaStore.MediaColumns._ID, MediaStore.MediaColumns.IS_PENDING),
            "${MediaStore.MediaColumns.RELATIVE_PATH} = ?",
            arrayOf(receivedDownloadPath),
            null,
        ) ?: error("Could not query received packages in Downloads")

        cursor.use {
            val idColumn = it.getColumnIndexOrThrow(MediaStore.MediaColumns._ID)
            val pendingColumn = it.getColumnIndexOrThrow(MediaStore.MediaColumns.IS_PENDING)
            while (it.moveToNext()) {
                val uri = ContentUris.withAppendedId(collection, it.getLong(idColumn))
                if (it.getInt(pendingColumn) != 0) {
                    pendingUris += uri
                    continue
                }
                val path = SourceFileDeleter.resolveFilePathFromUri(context, uri)
                if (path == null) {
                    Log.w(TAG, "Could not resolve received package path: $uri")
                    continue
                }
                val file = File(path)
                if (file.isFile) entries += file to uri
            }
        }
        pendingUris.forEach(::deleteIncomingDownload)
        return entries
    }

    private suspend fun readInfo(file: File, contentUri: Uri? = null): WearApkInfo? {
        val metadata = metadataReader.readMetadata(
            contentUri ?: Uri.fromFile(file),
            file.name.isBundleFileName(),
        )
            ?: return null
        return metadata.toWearApkInfo(
            file = file,
            declaresWatchFeature = if (contentUri == null) {
                WatchAppCheck.declaresWatchFeature(context, file.absolutePath)
            } else {
                WatchAppCheck.declaresWatchFeature(context, contentUri)
            },
            installedVersionCode = installedVersionCode(metadata.packageName),
            contentUri = contentUri,
        )
    }

    private fun installedVersionCode(packageName: String): Long? = runCatching {
        val info = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            context.packageManager.getPackageInfo(packageName, PackageManager.PackageInfoFlags.of(0L))
        } else {
            @Suppress("DEPRECATION") context.packageManager.getPackageInfo(packageName, 0)
        }
        info.longVersionCode
    }.getOrNull()

    companion object {
        private const val TAG = "WearApkRepository"
    }
}
