package app.pwhs.universalinstaller.presentation.install.util

import android.content.ContentResolver
import android.content.Context
import android.net.Uri
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import timber.log.Timber
import java.io.File
import java.util.concurrent.ConcurrentHashMap

/**
 * Manages local application cache. External package URIs are no longer copied into
 * [EXTERNAL_APKS_DIR]; install backends open the original URI (or a root-readable path)
 * and stream bytes into the package session. Legacy staged-path helpers remain so
 * delete-after-install still works if an older build left entries in the map.
 */
object AppCacheManager {

    private const val EXTERNAL_APKS_DIR = "external_apks"
    private const val STAGED_MAX_AGE_MS = 24 * 60 * 60 * 1000L // 24 hours

    // Maps staged cache file path -> original external source URI (legacy / no longer filled).
    private val stagedToSource = ConcurrentHashMap<String, Uri>()

    fun resolveOriginalSourceForStaged(uri: Uri): Uri? {
        if (uri.scheme != ContentResolver.SCHEME_FILE) return null
        val path = uri.path ?: return null
        return stagedToSource[path]
    }

    fun forgetStagedSource(uri: Uri) {
        if (uri.scheme == ContentResolver.SCHEME_FILE) {
            uri.path?.let { stagedToSource.remove(it) }
        }
    }

    /**
     * Returns [uri] unchanged. Previously copied external content into cache/external_apks;
     * that second copy is removed so install uses the original URI stream.
     */
    @Suppress("UNUSED_PARAMETER")
    suspend fun stageExternalUri(context: Context, uri: Uri, displayName: String): Uri? =
        withContext(Dispatchers.IO) {
            Timber.d("Skipping external URI staging; install will use original URI: $uri")
            uri
        }

    /**
     * Calculates total cached bytes in internal and external cache directories.
     */
    fun getCacheSizeBytes(context: Context): Long {
        var size = 0L
        runCatching {
            context.cacheDir?.let { size += getFolderSize(it) }
            context.externalCacheDir?.let { size += getFolderSize(it) }
        }
        return size
    }

    /**
     * Clears all temporary files in internal and external cache directories.
     * Returns the total number of bytes freed.
     */
    suspend fun clearCache(context: Context): Long = withContext(Dispatchers.IO) {
        val initialSize = getCacheSizeBytes(context)
        runCatching {
            context.cacheDir?.listFiles()?.forEach { file ->
                file.deleteRecursively()
            }
            context.externalCacheDir?.listFiles()?.forEach { file ->
                file.deleteRecursively()
            }
        }.onFailure {
            Timber.e(it, "Error while clearing application cache")
        }
        val finalSize = getCacheSizeBytes(context)
        (initialSize - finalSize).coerceAtLeast(0L)
    }

    private fun getFolderSize(file: File): Long {
        var size = 0L
        if (file.isDirectory) {
            file.listFiles()?.forEach { size += getFolderSize(it) }
        } else {
            size += file.length()
        }
        return size
    }

    private fun pruneOldStagedFiles(dir: File) {
        val now = System.currentTimeMillis()
        dir.listFiles()?.forEach { file ->
            if (now - file.lastModified() > STAGED_MAX_AGE_MS) {
                file.deleteRecursively()
            }
        }
    }
}
