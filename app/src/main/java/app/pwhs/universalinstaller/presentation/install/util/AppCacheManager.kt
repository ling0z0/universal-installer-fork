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

    /** Filename prefix for temporary batch-parse copies created by InstallBatchDelegate. */
    const val TEMP_PARSE_PREFIX = "batch_parse_"

    /** Default grace period before a batch-parse temp file is eligible for TTL cleanup. */
    private const val TEMP_PARSE_MAX_AGE_MS = 30 * 60 * 1000L // 30 minutes

    // Staged URI (and, for legacy entries, its file path) -> original external source URI.
    private val stagedToSource = ConcurrentHashMap<String, Uri>()

    // In-process registry of temp parse files; lets the creator release them deterministically.
    private val registeredTempFiles: MutableSet<File> = ConcurrentHashMap.newKeySet()

    fun resolveOriginalSourceForStaged(uri: Uri): Uri? =
        stagedToSource[uri.toString()] ?: uri.path?.let { stagedToSource[it] }

    fun forgetStagedSource(uri: Uri) {
        stagedToSource.remove(uri.toString())
        uri.path?.let { stagedToSource.remove(it) }
    }

    fun rememberStagedSource(staged: Uri, original: Uri) {
        stagedToSource[staged.toString()] = original
        staged.path?.let { stagedToSource[it] = original }
    }

    @Suppress("UNUSED_PARAMETER")
    suspend fun stageExternalUri(context: Context, uri: Uri, displayName: String): Uri? =
        withContext(Dispatchers.IO) {
            Timber.d("Skipping external URI staging; install will use original URI: $uri")
            uri
        }

    // ---------------- batch-parse temp files ----------------

    /** Register a temp file so [cleanupTempFile] / [cleanupAllTempFiles] can release it. */
    fun registerTempFile(file: File) {
        registeredTempFiles.add(file)
    }

    /**
     * Delete a specific temp file (idempotent) and drop it from the registry.
     * Safe to call after the file was already removed by [clearCache].
     */
    fun cleanupTempFile(file: File) {
        registeredTempFiles.remove(file)
        runCatching { if (file.exists()) file.delete() }
    }

    /** Drop every registered temp file — used by [clearCache] and best-effort process-exit sweeps. */
    fun cleanupAllTempFiles() {
        val snapshot = registeredTempFiles.toList()
        registeredTempFiles.clear()
        snapshot.forEach { runCatching { if (it.exists()) it.delete() } }
    }

    /**
     * TTL sweep for batch-parse temp files that outlived their creating coroutine
     * (process death, cancelled scope, etc.). Only files older than [maxAgeMs] are removed,
     * so an in-flight parse is never disturbed. Call from Application.onCreate or a
     * background maintenance job.
     */
    fun pruneStaleTempParseFiles(
        context: Context,
        maxAgeMs: Long = TEMP_PARSE_MAX_AGE_MS,
    ) {
        val now = System.currentTimeMillis()
        context.cacheDir?.listFiles()?.forEach { file ->
            if (!file.isFile) return@forEach
            if (!file.name.startsWith(TEMP_PARSE_PREFIX)) return@forEach
            if (now - file.lastModified() < maxAgeMs) return@forEach
            runCatching {
                if (file.delete()) {
                    registeredTempFiles.remove(file)
                }
            }.onFailure { Timber.w(it, "pruneStaleTempParseFiles: failed to delete $file") }
        }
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

    suspend fun clearCache(context: Context): Long = withContext(Dispatchers.IO) {
        val initialSize = getCacheSizeBytes(context)
        // Drop the registry first; the actual files are removed below along with the rest of cacheDir.
        registeredTempFiles.clear()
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
