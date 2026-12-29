package app.pwhs.universalinstaller.presentation.install.util

import android.content.Context
import android.net.Uri
import androidx.core.content.FileProvider
import app.pwhs.universalinstaller.domain.model.ApkInfo
import app.pwhs.universalinstaller.domain.model.VtStatus
import app.pwhs.universalinstaller.presentation.install.AttachedObb
import app.pwhs.universalinstaller.presentation.install.ObbEntry
import app.pwhs.universalinstaller.presentation.install.PendingInstallStore
import app.pwhs.universalinstaller.presentation.install.RestrictedRootFiles
import app.pwhs.universalinstaller.presentation.install.dialog.isDowngrade
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import timber.log.Timber
import java.io.File

/**
 * Holds a parsed install until the user answers the notification prompt.
 *
 * The copy used to be unconditional: the caller's URI carries a one-shot read grant that dies with
 * the receiving activity, so a prompt answered later had nothing to read. But most handoffs point at
 * a file this app can already open (or one root can open), where a private copy buys nothing and
 * leaves a whole APK behind in `cache/pending_install/`. Staging now degrades in three levels and
 * only the last one touches disk:
 *
 * 1. Original path, app-readable → a FileProvider URI for the original file. No copy, and every
 *    backend (system installer, Shizuku, root, manual) can still open it.
 * 2. Original path, root-readable only (`Android/data`, `Android/obb`, `/data/data` caches) → a
 *    plain `file://` URI so the root backend can `pm install-write` straight from it. Needs a
 *    privileged backend, which is exactly the configuration where such a file is installable.
 * 3. Neither (provider with no backing path, a bare stream) → the previous cache copy.
 *
 * What is never copied is also never left behind.
 */
object PendingInstallStager {

    private const val PENDING_INSTALL_DIR = "pending_install"
    private const val PENDING_INSTALL_TTL_MS = 60 * 60 * 1000L

    private val IN_PROGRESS_VT_STATUSES = setOf(
        VtStatus.SCANNING,
        VtStatus.UPLOADING,
        VtStatus.QUEUED,
        VtStatus.ANALYZING,
    )

    internal fun sanitizeApkInfoForStash(apkInfo: ApkInfo): ApkInfo = apkInfo.copy(
        vtResult = apkInfo.vtResult?.takeUnless { it.status in IN_PROGRESS_VT_STATUSES },
        isScanningTrackers = false,
    )

    suspend fun stashPendingInstall(
        context: Context,
        apkInfo: ApkInfo?,
        pendingFileName: String?,
        pendingOriginalUri: Uri?,
        pendingApkUris: List<Uri>?,
        pendingObbEntries: List<ObbEntry>,
        attachedObbFiles: List<AttachedObb>,
        cachedIconPath: String?,
        analysisSkipped: Boolean = false,
    ): PendingInstallStore.Entry? {
        apkInfo ?: return null
        val splits = apkInfo.splitEntries
        val fileName = pendingFileName ?: return null

        val sourceUris = if (splits.isNotEmpty()) splits.map { it.uri } else pendingApkUris
        if (sourceUris.isNullOrEmpty()) return null

        val resolved = resolveInstallSources(context, sourceUris) ?: return null
        val stagedUris = resolved.uris

        // Only a real re-copy needs the split URIs rewritten; level 1 keeps the parse as it is.
        val stagedInfo = sanitizeApkInfoForStash(
            if (splits.isNotEmpty() && resolved.copiedFiles.isNotEmpty()) {
                apkInfo.copy(
                    splitEntries = splits.zip(stagedUris).map { (split, staged) -> split.copy(uri = staged) },
                )
            } else {
                apkInfo
            }
        )

        val entry = PendingInstallStore.Entry(
            id = java.util.UUID.randomUUID().toString(),
            apkUris = stagedUris,
            originalUri = pendingOriginalUri,
            fileName = fileName,
            packageName = apkInfo.packageName,
            appName = apkInfo.appName,
            iconPath = cachedIconPath,
            obbEntries = pendingObbEntries,
            attachedObbs = attachedObbFiles,
            isDowngrade = isDowngrade(apkInfo),
            apkInfo = stagedInfo,
            stagedFiles = resolved.copiedFiles,
            analysisSkipped = analysisSkipped,
        )
        return PendingInstallStore.put(entry)
    }

    /** [uris] are what the install will read; [copiedFiles] is empty whenever nothing was copied. */
    data class Resolved(val uris: List<Uri>, val copiedFiles: List<File>)

    private sealed class SourceResult {
        class Direct(val uri: Uri) : SourceResult()
        class Copied(val uri: Uri, val file: File) : SourceResult()
    }

    private suspend fun resolveInstallSources(context: Context, uris: List<Uri>): Resolved? =
        withContext(Dispatchers.IO) {
            pruneOrphanStagedFiles(context)
            val out = mutableListOf<Uri>()
            val copies = mutableListOf<File>()
            for ((idx, srcUri) in uris.withIndex()) {
                when (val result = resolveOne(context, srcUri, idx)) {
                    is SourceResult.Direct -> out += result.uri
                    is SourceResult.Copied -> {
                        out += result.uri
                        copies += result.file
                    }
                    null -> {
                        // Partial staging is useless — drop what we already wrote.
                        copies.forEach { file -> runCatching { file.delete() } }
                        return@withContext null
                    }
                }
            }
            Resolved(out, copies)
        }

    private fun resolveOne(context: Context, uri: Uri, index: Int): SourceResult? {
        // A staged URI from a previous round must resolve back to the user's real file.
        val path = AppCacheManager.resolveOriginalSourceForStaged(uri)?.path
            ?: app.pwhs.core.util.SourceFileDeleter.resolveFilePathFromUri(context, uri)

        if (path != null) {
            val file = File(path)
            if (file.canRead()) {
                val direct = runCatching {
                    FileProvider.getUriForFile(context, "${context.packageName}.fileprovider", file)
                }.getOrNull() ?: Uri.fromFile(file)
                Timber.i("Pending install reuses the original file, no copy: %s", path)
                return SourceResult.Direct(direct)
            }
            if (RestrictedRootFiles.hasRoot() && RestrictedRootFiles.canReadViaRoot(path)) {
                Timber.i("Pending install points at a root-readable path, no copy: %s", path)
                return SourceResult.Direct(Uri.fromFile(file))
            }
        }

        // Level 3: no usable path, so a copy really is the only way to outlive the grant.
        val dir = File(context.cacheDir, PENDING_INSTALL_DIR).apply { mkdirs() }
        val dst = File(dir, "staged_${System.currentTimeMillis()}_$index.apk")
        return try {
            context.contentResolver.openInputStream(uri)?.use { input ->
                dst.outputStream().use { output -> input.copyTo(output) }
            } ?: run {
                runCatching { dst.delete() }
                return null
            }
            Timber.i("Pending install copied %d bytes for %s", dst.length(), uri)
            val stagedUri = runCatching {
                FileProvider.getUriForFile(context, "${context.packageName}.fileprovider", dst)
            }.getOrDefault(Uri.fromFile(dst))
            AppCacheManager.rememberStagedSource(stagedUri, uri)
            SourceResult.Copied(stagedUri, dst)
        } catch (e: Exception) {
            Timber.e(e, "Failed to copy APK for later install: $uri")
            runCatching { dst.delete() }
            null
        }
    }

    /**
     * Removes staged copies no live entry needs. Entries exist in memory only, so anything left by a
     * previous process is an orphan by definition; running this before every stash reclaims space
     * without waiting for the age cutoff.
     */
    private fun pruneOrphanStagedFiles(context: Context) {
        val dir = File(context.cacheDir, PENDING_INSTALL_DIR)
        if (!dir.exists()) return
        val keep = PendingInstallStore.liveStagedPaths()
        val now = System.currentTimeMillis()
        dir.listFiles()?.forEach { file ->
            if (file.absolutePath in keep) return@forEach
            val expired = now - file.lastModified() > PENDING_INSTALL_TTL_MS
            if (expired || runCatching { file.delete() }.getOrDefault(false)) {
                Timber.d("Pruned staged file %s (expired=%b)", file.name, expired)
            }
        }
    }
}
