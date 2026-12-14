package app.pwhs.universalinstaller.presentation.install.util

import android.app.Application
import android.content.ContentResolver
import android.content.Context
import android.net.Uri
import android.widget.Toast
import app.pwhs.core.util.ApkContentAccessor
import app.pwhs.core.util.StorageUtil
import app.pwhs.universalinstaller.R
import app.pwhs.universalinstaller.presentation.install.BatchInstallState
import app.pwhs.universalinstaller.presentation.install.controller.BaseInstallController
import com.topjohnwu.superuser.Shell
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import timber.log.Timber
import java.io.File
import java.util.UUID

class InstallBatchDelegate(
    private val application: Application,
    private val scope: CoroutineScope,
    private val backendFactory: app.pwhs.universalinstaller.presentation.install.controller.InstallerBackendFactory? = null,
    private val resolveController: suspend (String?) -> BaseInstallController,
    private val onStorageInsufficient: (Long) -> Unit = {},
    private val onSessionTracked: ((UUID, String, String, String?) -> Unit)? = null,
) {
    private val _batchState = MutableStateFlow<BatchInstallState>(BatchInstallState.Idle)
    val batchState: StateFlow<BatchInstallState> = _batchState.asStateFlow()

    private val _batchDetailUri = MutableStateFlow<Uri?>(null)
    val batchDetailUri: StateFlow<Uri?> = _batchDetailUri.asStateFlow()

    private var batchParseJob: Job? = null

    fun parseBatch(
        context: Context,
        uris: List<Uri>,
        mergeSplits: Boolean,
        contentAccessor: ApkContentAccessor? = null,
    ) {
        if (uris.size <= 1) return
        _batchState.value = BatchInstallState.Parsing(
            uris = uris,
            processed = 0,
            total = uris.size,
        )
        batchParseJob?.cancel()
        batchParseJob = scope.launch {
            val effectiveUris = uris.map { prepareParseUri(context, it) }
            // Option A: temp parse copies are NOT deleted here. They may be referenced by
            // BatchInstallState.Ready(entries).splitUris and consumed by executeBatchInstall
            // after this coroutine returns. Reclamation is handled by
            // AppCacheManager.pruneStaleTempParseFiles() (TTL) and clearCache().
            try {
                val entries = BatchInstallHelper.parseBatchUrisWithAckpine(
                    context = context,
                    uris = effectiveUris,
                    useMerge = mergeSplits,
                    onProgress = { processed, total ->
                        _batchState.value = BatchInstallState.Parsing(uris, processed, total)
                    },
                )
                _batchState.value = BatchInstallState.Ready(entries)
            } catch (ce: kotlinx.coroutines.CancellationException) {
                throw ce
            } catch (t: Throwable) {
                Timber.w(t, "InstallBatchDelegate: parseBatchUrisWithAckpine failed")
                // On parse failure no Ready(entries) is published, so the temp files created
                // for this attempt are unreachable; hand them to the TTL sweeper by leaving
                // them registered. No eager delete to avoid racing a partially-built entry.
                _batchState.value = BatchInstallState.Idle
            }
        }
    }

    fun toggleBatchSelection(uri: Uri) {
        _batchState.value = BatchInstallHelper.toggleBatchSelection(_batchState.value, uri)
    }

    fun setBatchAllSelected(selected: Boolean) {
        _batchState.value = BatchInstallHelper.setBatchAllSelected(_batchState.value, selected)
    }

    fun dismissBatchInstall() {
        _batchState.value = BatchInstallState.Idle
    }

    fun openBatchDetail(uri: Uri) {
        _batchDetailUri.value = uri
    }

    fun closeBatchDetail() {
        _batchDetailUri.value = null
    }

    fun saveBatchDetail(uri: Uri, newSplitUris: List<Uri>) {
        _batchState.value = BatchInstallHelper.saveBatchDetail(_batchState.value, uri, newSplitUris)
        _batchDetailUri.value = null
    }

    fun confirmBatchInstall(selectedProfileId: String?) {
        val ready = _batchState.value as? BatchInstallState.Ready ?: return
        val picked = ready.entries.filter { it.selected && it.splitUris.isNotEmpty() }
        _batchState.value = BatchInstallState.Idle
        if (picked.isEmpty()) return

        if (!StorageUtil.hasSufficientStorage()) {
            onStorageInsufficient(0L)
            return
        }

        scope.launch {
            InstallExecutionCoordinator.executeBatchInstall(
                application = application,
                scope = scope,
                picked = picked,
                currentProfileId = selectedProfileId,
                backendFactory = backendFactory,
                resolveActiveController = resolveController,
                onSessionTracked = onSessionTracked,
            )
        }
    }

    fun skipBatchParseAndInstall() {
        val parsing = _batchState.value as? BatchInstallState.Parsing ?: return
        val uris = parsing.uris
        batchParseJob?.cancel()
        batchParseJob = null
        _batchState.value = BatchInstallState.Idle

        if (!StorageUtil.hasSufficientStorage()) {
            onStorageInsufficient(0L)
            return
        }

        scope.launch {
            InstallExecutionCoordinator.executeSkipBatch(
                application = application,
                scope = scope,
                uris = uris,
                resolveActiveController = { resolveController(null) },
            )
        }
    }
}

private fun prepareParseUri(context: Context, uri: Uri): Uri {
    if (uri.scheme == ContentResolver.SCHEME_CONTENT) return uri
    val path = uri.path ?: return uri
    if (File(path).canRead()) return uri
    return copyApkToCacheForParsing(context, path)?.let { Uri.fromFile(it) } ?: uri
}

/**
 * Root-only copy used by batch parsing (ackpine needs random access to the archive).
 * The resulting file is registered with [AppCacheManager] and reclaimed by the TTL sweeper
 * or [AppCacheManager.clearCache] — never eagerly, because [BatchInstallState.Ready] may
 * still reference it after [InstallBatchDelegate.parseBatch] returns.
 */
private fun copyApkToCacheForParsing(context: Context, originalPath: String): File? {
    if (!Shell.rootAccess()) return null
    val dest = File(
        context.cacheDir,
        "${AppCacheManager.TEMP_PARSE_PREFIX}${originalPath.hashCode().toUInt()}_${Thread.currentThread().id}.apk",
    )
    val src = "'" + originalPath.replace("'", "'\\''") + "'"
    val dst = "'" + dest.absolutePath.replace("'", "'\\''") + "'"
    val result = Shell.cmd("cp $src $dst && chmod 644 $dst").exec()
    if (result.isSuccess && dest.exists() && dest.length() > 0L) {
        AppCacheManager.registerTempFile(dest)
        return dest
    }
    val detail = (result.out + result.err).joinToString("\n").ifBlank { "exit=${result.code}" }
    Timber.w("InstallBatchDelegate copyApkToCacheForParsing failed: $detail")
    runCatching { if (dest.exists()) dest.delete() }
    return null
}
