package app.pwhs.universalinstaller.presentation.install.util

import android.app.Application
import android.content.ContentResolver
import android.content.Context
import android.net.Uri
import app.pwhs.core.util.ApkContentAccessor
import app.pwhs.core.util.StorageUtil
import app.pwhs.universalinstaller.presentation.install.BatchInstallState
import app.pwhs.universalinstaller.presentation.install.components.ApkDetailSection
import app.pwhs.universalinstaller.presentation.install.controller.BaseInstallController
import app.pwhs.universalinstaller.util.extension.getDisplayName
import com.topjohnwu.superuser.Shell
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import timber.log.Timber
import java.io.File
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

class InstallBatchDelegate(
    private val application: Application,
    private val scope: CoroutineScope,
    private val securityScannerOrchestrator: SecurityScannerOrchestrator,
    private val virusTotalNotifier: VirusTotalNotifier,
    private val backendFactory: app.pwhs.universalinstaller.presentation.install.controller.InstallerBackendFactory? = null,
    private val resolveController: suspend (String?) -> BaseInstallController,
    private val onStorageInsufficient: (Long) -> Unit = {},
    private val onSessionTracked: ((UUID, String, String, String?) -> Unit)? = null,
) {
    private val _batchState = MutableStateFlow<BatchInstallState>(BatchInstallState.Idle)
    val batchState: StateFlow<BatchInstallState> = _batchState.asStateFlow()

    private val _batchDetailUri = MutableStateFlow<Uri?>(null)
    val batchDetailUri: StateFlow<Uri?> = _batchDetailUri.asStateFlow()

    private val _batchDetailInitialSection = MutableStateFlow(ApkDetailSection.INFO)
    val batchDetailInitialSection: StateFlow<ApkDetailSection> = _batchDetailInitialSection.asStateFlow()

    private var batchParseJob: Job? = null

    /**
     * Bumped by every state-machine transition (new parse, dismiss, skip, confirm). A parse job
     * that has already been cancelled can still finish a blocking step and try to publish
     * `Parsing(n/n)`; that write used to resurrect the sheet after "skip" or "cancel" and left it
     * stuck at 100% because the job died before it could publish `Ready`. Only the job whose epoch
     * is still current may write.
     */
    private var parseEpoch = 0

    /** Guards the skip-parse install against a second click while the first one is running. */
    private var skipInstallInFlight = false

    /** Entries finished by the running parse, kept so the list can be opened early. */
    private var partialEntries: List<app.pwhs.universalinstaller.presentation.install.BatchApkEntry> =
        emptyList()

    /**
     * True while the confirmation list is already on screen and the parse keeps filling the rows
     * that are still pending. The sheet must not fall back to the progress body in that window.
     */
    private var fillingInBackground = false

    private fun publish(epoch: Int, next: BatchInstallState) {
        if (epoch == parseEpoch) _batchState.value = next
    }

    /** Invalidates the running parse before a transition this delegate itself performs. */
    private fun invalidateParseJob() {
        parseEpoch++
        batchParseJob?.cancel()
        batchParseJob = null
    }

    fun parseBatch(
        context: Context,
        uris: List<Uri>,
        mergeSplits: Boolean,
        contentAccessor: ApkContentAccessor? = null,
    ) {
        if (uris.size <= 1) return
        invalidateParseJob()
        val epoch = parseEpoch
        partialEntries = emptyList()
        fillingInBackground = false
        _batchState.value = BatchInstallState.Parsing(
            uris = uris,
            processed = 0,
            total = uris.size,
        )
        batchParseJob = scope.launch {
            val effectiveUris = uris.map { prepareParseUri(context, it) }
            // Option A: temp parse copies are NOT deleted here. They may be referenced by
            // BatchInstallState.Ready(entries).splitUris and consumed by executeBatchInstall
            // after this coroutine returns. Reclamation handled by AppCacheManager's TTL sweep / clearCache.
            try {
                val entries = BatchInstallHelper.parseBatchUrisWithAckpine(
                    context = context,
                    uris = effectiveUris,
                    useMerge = mergeSplits,
                    onProgress = { processed, total ->
                        // While the list is already visible the progress body must stay hidden;
                        // [mergeFilledEntries] updates the rows instead.
                        if (!fillingInBackground) {
                            publish(epoch, BatchInstallState.Parsing(uris, processed, total))
                        }
                    },
                    onEntry = { done ->
                        when {
                            epoch != parseEpoch -> Unit
                            fillingInBackground -> mergeFilledEntries(done)
                            else -> partialEntries = done
                        }
                    },
                )
                fillingInBackground = false
                publish(epoch, BatchInstallState.Ready(keepUserSelection(entries)))
            } catch (ce: kotlinx.coroutines.CancellationException) {
                throw ce
            } catch (t: Throwable) {
                Timber.w(t, "InstallBatchDelegate: parseBatchUrisWithAckpine failed")
                fillingInBackground = false
                publish(epoch, BatchInstallState.Idle)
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
        val state = _batchState.value
        if (state is BatchInstallState.Parsing) {
            // Cancel never waits for the remaining files: the confirmation list opens at once with
            // every picked file — already-parsed rows keep their real data, the rest are shown as
            // pending rows that fill themselves in while the parse keeps running in place.
            fillingInBackground = true
            _batchState.value = BatchInstallState.Ready(buildFullList(state.uris, partialEntries))
            return
        }
        // Everyone else (list dismissed, install started, ...) really stops the parse: without the
        // cancel the coroutine kept going after the sheet closed and re-published Parsing(n/n).
        fillingInBackground = false
        invalidateParseJob()
        partialEntries = emptyList()
        _batchState.value = BatchInstallState.Idle
    }

    /** One row per picked file, in the original order, with whatever is already known. */
    private fun buildFullList(
        uris: List<Uri>,
        done: List<app.pwhs.universalinstaller.presentation.install.BatchApkEntry>,
    ): List<app.pwhs.universalinstaller.presentation.install.BatchApkEntry> {
        val byUri = done.associateBy { it.uri }
        return uris.map { uri ->
            byUri[uri] ?: runCatching {
                pendingBatchEntry(uri, application.contentResolver.getDisplayName(uri))
            }.getOrElse { pendingBatchEntry(uri, uri.lastPathSegment.orEmpty()) }
        }
    }

    /** Row shown while its file is still being parsed (no split URIs yet, not selectable). */
    private fun pendingBatchEntry(
        uri: Uri,
        fileName: String,
    ) = app.pwhs.universalinstaller.presentation.install.BatchApkEntry(
        uri = uri,
        fileName = fileName,
        apkInfo = app.pwhs.universalinstaller.domain.model.ApkInfo(
            appName = fileName.substringBeforeLast('.'),
            packageName = "",
            versionName = "",
            versionCode = 0L,
            icon = null,
            minSdkVersion = 0,
            targetSdkVersion = 0,
            fileSizeBytes = 0,
            permissions = emptyList(),
        ),
        splitUris = emptyList(),
        selected = false,
    )

    /**
     * Drops freshly parsed rows into the visible list, keeping the rows that are still pending and
     * the selection the user already made.
     */
    private fun mergeFilledEntries(
        done: List<app.pwhs.universalinstaller.presentation.install.BatchApkEntry>,
    ) {
        val current = _batchState.value as? BatchInstallState.Ready ?: return
        val byUri = done.associateBy { it.uri }
        _batchState.value = BatchInstallState.Ready(
            current.entries.map { row ->
                val fresh = byUri[row.uri]
                when {
                    fresh == null -> row
                    fresh.splitUris.isEmpty() -> row
                    row.splitUris.isNotEmpty() -> fresh.copy(selected = row.selected)
                    else -> fresh
                }
            }
        )
    }

    /** Keeps selection the user made on rows that were already parsed when the list opened. */
    private fun keepUserSelection(
        entries: List<app.pwhs.universalinstaller.presentation.install.BatchApkEntry>,
    ): List<app.pwhs.universalinstaller.presentation.install.BatchApkEntry> {
        val previous = (_batchState.value as? BatchInstallState.Ready)?.entries.orEmpty()
        if (previous.isEmpty()) return entries
        val byUri = previous.associateBy { it.uri }
        return entries.map { entry ->
            val row = byUri[entry.uri]
            if (row != null && row.splitUris.isNotEmpty()) entry.copy(selected = row.selected) else entry
        }
    }

    fun openBatchDetail(uri: Uri) {
        _batchDetailUri.value = uri
    }

    fun closeBatchDetail() {
        _batchDetailUri.value = null
        _batchDetailInitialSection.value = ApkDetailSection.INFO
    }

    fun saveBatchDetail(uri: Uri, newSplitUris: List<Uri>) {
        _batchState.value = BatchInstallHelper.saveBatchDetail(_batchState.value, uri, newSplitUris)
        _batchDetailUri.value = null
        _batchDetailInitialSection.value = ApkDetailSection.INFO
    }

    fun confirmBatchInstall(selectedProfileId: String?) {
        val ready = _batchState.value as? BatchInstallState.Ready ?: return
        val picked = ready.entries.filter { it.selected && it.splitUris.isNotEmpty() }
        fillingInBackground = false
        invalidateParseJob()
        _batchState.value = BatchInstallState.Idle
        if (picked.isEmpty()) return

        if (!StorageUtil.hasSufficientStorage(context = application)) {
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

    fun skipBatchParseAndInstall(onAnalysisSkipped: (List<Uri>) -> Unit = {}) {
        val parsing = _batchState.value as? BatchInstallState.Parsing ?: return
        // The stuck sheet at "n/n" let a second click start a second install pass. One skip, one
        // install: ignore clicks until the first pass reports back.
        if (skipInstallInFlight) {
            Timber.d("skipBatchParseAndInstall ignored: install already in flight")
            return
        }
        val uris = parsing.uris
        fillingInBackground = false
        invalidateParseJob()
        _batchState.value = BatchInstallState.Idle

        if (!StorageUtil.hasSufficientStorage(context = application)) {
            onStorageInsufficient(0L)
            return
        }
        skipInstallInFlight = true

        // The user chose not to wait for the analysis, not to skip the package structure: archives
        // are expanded here so each session gets real APKs instead of the container.
        onAnalysisSkipped(uris)
        scope.launch {
            try {
                val items = uris.map { uri ->
                    val name = application.contentResolver.getDisplayName(uri)
                    InstallExecutionCoordinator.SkipInstallItem(
                        originalUri = uri,
                        uris = InstallApkSplitsHelper.resolveInstallUris(application, uri, name),
                        fileName = name,
                    )
                }
                InstallExecutionCoordinator.executeSkipBatch(
                    application = application,
                    scope = scope,
                    items = items,
                    resolveActiveController = { resolveController(null) },
                )
            } finally {
                skipInstallInFlight = false
            }
        }
    }
}

/**
 * 批量解析前把 URI 换成「可读的东西」。
 *
 * 受限目录（别的应用的 `Android/data`、`Android/obb`、DATA 分区的应用私有 cache）里的
 * **单个 .apk 不再 root `cp` 进 cacheDir**：一个 200 MB 的游戏包就是 200 MB 缓存，取消批量
 * 安装后还要等 30 分钟 TTL 才回收。原路径直接交给下游就够了——
 * [app.pwhs.universalinstaller.presentation.install.util.InstallApkSplitsHelper] 的 restricted
 * 分支会用 [app.pwhs.universalinstaller.presentation.install.RootApkMetadata] 在 root 进程里原地
 * 解析，Base 入口指向原始 `file://` 路径，安装时由
 * [app.pwhs.universalinstaller.presentation.install.controller.RootTargetedInstaller] 走
 * `pm install-write <path>` 读，全程零拷贝。
 *
 * 只有「一个归档里套着多个分包」的格式（apks / xapk / apkm / zip）才保留拷贝兜底：ackpine 的
 * `ZippedApkSplits` 必须能对真实文件随机读，这个 uid 打不开受限路径，没有第二条路。
 */
private fun prepareParseUri(context: Context, uri: Uri): Uri {
    if (uri.scheme == ContentResolver.SCHEME_CONTENT) return uri
    val path = uri.path ?: return uri
    if (File(path).canRead()) return uri
    val isSingleApk = path.substringAfterLast('.', "").equals("apk", ignoreCase = true)
    if (isSingleApk) {
        Timber.d("InstallBatchDelegate: keep restricted path as-is (no cache copy): $path")
        return uri
    }
    return stagedCopyForParsing(context, path)?.let { Uri.fromFile(it) } ?: uri
}

/**
 * Copies a package this uid cannot read (Android/data/<pkg>/…) into `cacheDir/batch_parse_*` with
 * uid 0. Only for containers that a parser must random-access — single APKs stay in place and are
 * installed by path. The `batch_parse_` prefix keeps the copy inside
 * [AppCacheManager.pruneStaleTempParseFiles]'s TTL sweep.
 */
internal fun stagedCopyForParsing(context: Context, originalPath: String, suffix: String = "apk"): File? {
    if (!Shell.rootAccess()) return null
    val dest = File(
        context.cacheDir,
        "batch_parse_${originalPath.hashCode().toUInt()}_${Thread.currentThread().id}.$suffix",
    )
    val src = "'" + originalPath.replace("'", "'\\''") + "'"
    val dst = "'" + dest.absolutePath.replace("'", "'\\''") + "'"
    val result = Shell.cmd("cp $src $dst && chmod 644 $dst").exec()
    if (result.isSuccess && dest.exists() && dest.length() > 0L) return dest
    val detail = (result.out + result.err).joinToString("\n").ifBlank { "exit=${result.code}" }
    Timber.w("InstallBatchDelegate stagedCopyForParsing failed: $detail")
    runCatching { if (dest.exists()) dest.delete() }
    return null
}
