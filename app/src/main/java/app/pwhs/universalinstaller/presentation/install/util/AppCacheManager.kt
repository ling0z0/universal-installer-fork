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
 * Manages local application cache. Readable external URIs are not copied — install backends open
 * the original URI and stream bytes into the package session. The one exception is a restricted
 * path (Android/data, Android/obb, /data/data caches) that this uid cannot open at all: those get
 * a staged copy in the app cache, and the mapping below is what lets delete-after-install remove
 * the user's original instead of the copy.
 */
object AppCacheManager {

    private const val EXTERNAL_APKS_DIR = "external_apks"
    private const val STAGED_MAX_AGE_MS = 24 * 60 * 60 * 1000L // 24 hours

    // Maps staged cache file path -> original external source URI.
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
     * Remembers that [staged] is a copy of [original] so deleting the install source removes the
     * file the user actually owns. Staged URIs are usually `content://` from our own FileProvider,
     * which is why the query side also accepts non-`file` schemes here.
     */
    fun rememberStagedSource(staged: Uri, original: Uri) {
        val path = staged.path ?: return
        stagedToSource[path] = original
    }

    /**
     * Returns [uri] unchanged. Readable external packages stream from their original URI, so no
     * second copy is made; restricted paths are staged by
     * [app.pwhs.universalinstaller.presentation.install.RestrictedRootFiles] instead.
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
     * Clears all temporary files in internal and external cache directories, including the staged
     * copies of restricted packages. Returns the total number of bytes freed.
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
