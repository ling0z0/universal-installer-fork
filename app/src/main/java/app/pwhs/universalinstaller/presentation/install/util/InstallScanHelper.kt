package app.pwhs.universalinstaller.presentation.install.util

import android.content.Context
import android.net.Uri
import android.os.Environment
import androidx.core.content.FileProvider
import app.pwhs.universalinstaller.BuildConfig
import app.pwhs.universalinstaller.presentation.install.ApkScanner
import app.pwhs.universalinstaller.presentation.install.FoundPackageFile
import app.pwhs.universalinstaller.presentation.install.RestrictedRootFiles
import app.pwhs.universalinstaller.presentation.install.ScanState
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File

object InstallScanHelper {

    suspend fun performDeviceScan(
        context: Context,
        onProgress: (status: String, foundCount: Int, progress: Float?) -> Unit = { _, _, _ -> },
    ): ScanState {
        if (!ApkScanner.hasAllFilesAccess(context)) {
            return ScanState.PermissionNeeded
        }
        val results = try {
            ApkScanner.scan(context, onProgress)
        } catch (ce: CancellationException) {
            throw ce
        } catch (t: Throwable) {
            emptyList()
        }
        return ScanState.Ready(results)
    }

    fun resolveUriForFile(context: Context, file: File): Uri {
        return runCatching {
            FileProvider.getUriForFile(context, "${BuildConfig.APPLICATION_ID}.fileprovider", file)
        }.getOrElse { Uri.fromFile(file) }
    }

    /**
     * Install-ready URI for a scanned entry, or null when it needs a privileged backend that is not
     * available right now.
     *
     * Readable paths keep the previous FileProvider behaviour. Restricted paths
     * (`Android/data/<pkg>`, `Android/obb/<pkg>`, `/data/data/<pkg>/cache`) are never openable by this
     * uid — `MANAGE_EXTERNAL_STORAGE` does not cover other apps' `Android/data` — so the raw
     * `file://` path is returned: the root backend's `RootTargetedInstaller.writeSplit()` sees a
     * `directPath`, `rootCanRead()` passes, and `pm install-write <path>` reads it as uid 0. No copy
     * is made here or anywhere downstream (metadata is read by
     * [app.pwhs.universalinstaller.presentation.install.RootApkParser] straight from the file).
     *
     * Callers must surface a null instead of returning silently.
     */
    fun resolveInstallUri(context: Context, found: FoundPackageFile): Uri? {
        val file = File(found.path)
        if (file.canRead()) return resolveUriForFile(context, file)
        if (!found.path.startsWith("/")) return null
        if (!RestrictedRootFiles.hasRoot()) return null
        return Uri.fromFile(file)
    }
    /**
     * Resolves a local `file://` URI or one of this app's own FileProvider URIs directly back
     * to a readable [File] so callers can avoid copying large APKs (100-500 MB) into `cacheDir`.
     */
    fun resolveDirectFile(context: Context, uri: Uri): File? {
        if (uri.scheme == "file") {
            return uri.path?.let(::File)?.takeIf { it.exists() && it.isFile && it.canRead() }
        }
        if (uri.scheme != "content" || uri.authority != "${BuildConfig.APPLICATION_ID}.fileprovider") {
            return null
        }
        val segments = uri.pathSegments.takeIf { it.isNotEmpty() } ?: return null
        val baseDir = when (segments.first()) {
            "external_files" -> Environment.getExternalStorageDirectory()
            "root" -> File("/")
            "cache" -> context.cacheDir
            "downloads" -> File(context.cacheDir, "downloads")
            "share" -> File(context.cacheDir, "share")
            "apk_parse_fallback" -> File(context.cacheDir, "apk_parse_fallback")
            "external_cache" -> context.externalCacheDir
            else -> return null
        } ?: return null
        val relativeSegments = segments.drop(1)
        if (relativeSegments.any { it == ".." }) return null
        val target = if (relativeSegments.isEmpty()) {
            baseDir
        } else {
            File(baseDir, relativeSegments.joinToString(File.separator))
        }
        return target.takeIf { it.exists() && it.isFile && it.canRead() }
    }

    fun collectUrisFromScan(context: Context, found: List<FoundPackageFile>): List<Uri> =
        found.mapNotNull { resolveInstallUri(context, it) }

    /** Outcome of a batch delete; [failed] holds display names, never silent success. */
    data class DeleteReport(val deleted: Int, val failed: List<String>)

    suspend fun deleteFoundFiles(files: List<FoundPackageFile>): DeleteReport =
        withContext(Dispatchers.IO) {
            val privileged = mutableListOf<String>()
            files.forEach { entry ->
                val path = entry.originalPath?.takeIf { it.isNotBlank() } ?: entry.path
                // File.exists()/delete() are only trustworthy for paths this uid can already open.
                // Under Android/data a file that merely looks absent is unreadable, not deleted, so
                // never report success for it — let uid 0 do the removal and verify afterwards.
                if (RestrictedRootFiles.needsPrivilegedAccess(path)) {
                    privileged += path
                } else {
                    val plain = runCatching { File(path).delete() }.getOrDefault(false)
                    if (!plain) privileged += path
                }
            }
            val gone = RestrictedRootFiles.deleteAll(privileged).toSet()
            val failed = privileged.filterNot { it in gone }
            DeleteReport(files.size - failed.size, failed.map { it.substringAfterLast('/') })
        }
}