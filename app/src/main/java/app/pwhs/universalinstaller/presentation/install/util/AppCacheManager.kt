package app.pwhs.universalinstaller.presentation.install.util

import android.content.Context
import android.net.Uri
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import timber.log.Timber
import java.io.File
import java.util.concurrent.ConcurrentHashMap

/**
 * Manages local application cache. Readable external packages are not copied — install backends open
 * the original URI and stream bytes into the package session. The copies that do exist are staged
 * packages: a restricted path this uid cannot open at all (Android/data, Android/obb, /data/data
 * caches), or a deferred install whose caller grant may expire. The mapping below is what lets
 * delete-after-install remove the user's original instead of the copy.
 */
object AppCacheManager {

    private const val EXTERNAL_APKS_DIR = "external_apks"
    private const val STAGED_MAX_AGE_MS = 24 * 60 * 60 * 1000L // 24 hours

    // Staged URI (and, for legacy entries, its file path) -> original external source URI.
    private val stagedToSource = ConcurrentHashMap<String, Uri>()

    /**
     * Accepts both keys: staged packages are usually `content://` URIs from our own FileProvider, so
     * matching only on `file` paths would silently lose the mapping and delete the copy but leave the
     * user's file behind.
     */
    fun resolveOriginalSourceForStaged(uri: Uri): Uri? =
        stagedToSource[uri.toString()] ?: uri.path?.let { stagedToSource[it] }

    fun forgetStagedSource(uri: Uri) {
        stagedToSource.remove(uri.toString())
        uri.path?.let { stagedToSource.remove(it) }
    }

    /**
     * Remembers that [staged] is a copy of [original], so deleting the install source removes the
     * file the user actually owns. Registered by whoever creates the copy
     * ([PendingInstallStager], [app.pwhs.universalinstaller.presentation.install.RestrictedRootFiles]).
     */
    fun rememberStagedSource(staged: Uri, original: Uri) {
        stagedToSource[staged.toString()] = original
        staged.path?.let { stagedToSource[it] = original }
    }

    /**
     * Returns [uri] unchanged. Readable external packages stream from their original URI, so no
     * second copy is made; restricted paths are staged by
     * [app.pwhs.universalinstaller.presentation.install.RestrictedRootFiles].
     */
    @Suppress("UNUSED_PARAMETER")
    suspend fun stageExternalUri(context: Context, uri: Uri, displayName: String): Uri? =
        withContext(Dispatchers.IO) {
            Timber.d("Skipping external URI staging; install will use original URI: $uri")
            uri
        }

    /** Calculates total cached bytes in internal and external cache directories. */
    fun getCacheSizeBytes(context: Context): Long {
        var size = 0L
        runCatching {
            context.cacheDir?.let { size += getFolderSize(it) }
            context.externalCacheDir?.let { size += getFolderSize(it) }
        }
        return size
    }

    /**
     * Clears all temporary files in internal and external cache directories, including staged
     * packages. Returns the total number of bytes freed.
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
