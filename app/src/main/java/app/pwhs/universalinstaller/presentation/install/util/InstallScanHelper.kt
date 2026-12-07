package app.pwhs.universalinstaller.presentation.install.util

import android.content.Context
import android.net.Uri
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
     * Install-ready URI for a scanned entry, or null when the entry needs a privileged backend
     * that is not available right now.
     *
     * Readable paths keep the previous FileProvider behaviour unchanged. Restricted paths
     * (`Android/data/<pkg>`, `Android/obb/<pkg>`, `/data/data/<pkg>/cache`) are never openable by
     * this uid — `MANAGE_EXTERNAL_STORAGE` does not cover other apps' `Android/data` — so a uid-0
     * copy into our own cache is staged and everything downstream (archive parse, icon, permission
     * list, signature check, security scan, install write) reads that copy instead of hitting
     * EACCES on the original. Handing the raw path to `Apk.fromUri` was what made those rows
     * unreadable-as-installable: the parse returned null and the UI said "file is corrupt".
     *
     * Callers must surface a null instead of returning silently.
     */
    fun resolveInstallUri(context: Context, found: FoundPackageFile): Uri? {
        val file = File(found.path)
        if (file.canRead()) return resolveUriForFile(context, file)
        if (!found.path.startsWith("/")) return null
        val staged = RestrictedRootFiles.stageUri(context, found.path) ?: return null
        // Delete-after-install must remove the user's original, not our copy.
        AppCacheManager.rememberStagedSource(staged, Uri.fromFile(file))
        return staged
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
                // never report success for it — let uid 0 do the removal and verify that afterwards.
                if (RestrictedRootFiles.needsPrivilegedAccess(path)) {
                    privileged += path
                } else {
                    val plain = runCatching { File(path).delete() }.getOrDefault(false)
                    if (!plain) privileged += path
                }
            }
            val gone = RestrictedRootFiles.deleteAll(privileged).toSet()
            files.forEach { RestrictedRootFiles.unstage(it.path) }
            val failed = privileged.filterNot { it in gone }
            DeleteReport(files.size - failed.size, failed.map { it.substringAfterLast('/') })
        }
}
