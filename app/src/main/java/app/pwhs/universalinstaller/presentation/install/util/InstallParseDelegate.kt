package app.pwhs.universalinstaller.presentation.install.util

import android.app.Application
import android.content.Context
import android.net.Uri
import app.pwhs.core.domain.scanner.SecurityScannerOrchestrator
import app.pwhs.core.network.VirusDetecService
import app.pwhs.core.util.ApkContentAccessor
import app.pwhs.universalinstaller.data.remote.VirusTotalNotifier
import app.pwhs.universalinstaller.domain.model.ApkInfo
import app.pwhs.universalinstaller.domain.model.InstallerProfile
import app.pwhs.universalinstaller.domain.model.SplitType
import app.pwhs.core.domain.model.VtScanPhase
import app.pwhs.universalinstaller.domain.model.VtResult
import app.pwhs.universalinstaller.domain.model.VtStatus
import app.pwhs.universalinstaller.domain.scanner.DexTrackerScanner
import app.pwhs.universalinstaller.presentation.install.PendingInstallStore
import app.pwhs.universalinstaller.telemetry.Telemetry
import app.pwhs.universalinstaller.telemetry.TelemetryEvents
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import ru.solrudev.ackpine.splits.SplitPackage
import timber.log.Timber
import java.util.concurrent.atomic.AtomicLong

class InstallParseDelegate(
    private val application: Application,
    private val scope: CoroutineScope,
    private val securityScannerOrchestrator: SecurityScannerOrchestrator,
    private val virusTotalNotifier: VirusTotalNotifier,
    private val obbDelegate: InstallObbDelegate,
    private val onProfileMatched: (String) -> Unit,
    private val onParseFailed: ((String) -> Unit)? = null,
    private val contentAccessor: ApkContentAccessor,
) {
    constructor(
        application: Application,
        scope: CoroutineScope,
        virusDetecService: VirusDetecService,
        virusTotalNotifier: VirusTotalNotifier,
        obbDelegate: InstallObbDelegate,
        onProfileMatched: (String) -> Unit,
        onParseFailed: ((String) -> Unit)? = null,
        contentAccessor: ApkContentAccessor?,
    ) : this(
        application = application,
        scope = scope,
        securityScannerOrchestrator = SecurityScannerOrchestrator(
            scanners = mapOf(
                // 引擎只剩 VirusTotal：这里原先塞的是 AppShield 扫描器。
                app.pwhs.core.domain.scanner.ScannerProviderId.VIRUSTOTAL to
                app.pwhs.core.domain.scanner.impl.VirusTotalScanner(contentAccessor = contentAccessor),
            ),
            contentAccessor = contentAccessor,
        ),
        virusTotalNotifier = virusTotalNotifier,
        obbDelegate = obbDelegate,
        onProfileMatched = onProfileMatched,
        onParseFailed = onParseFailed,
        contentAccessor = contentAccessor ?: throw IllegalArgumentException(
            "InstallParseDelegate secondary constructor requires a non-null ApkContentAccessor"
        ),
    )
    
    private val _isLoading = MutableStateFlow(false)
    val isLoading: StateFlow<Boolean> = _isLoading.asStateFlow()
    
    private val _isApk = MutableStateFlow(false)
    val isApk: StateFlow<Boolean> = _isApk.asStateFlow()
    
    private val _pendingApkInfo = MutableStateFlow<ApkInfo?>(null)
    val pendingApkInfo: StateFlow<ApkInfo?> = _pendingApkInfo.asStateFlow()
    
    var pendingApkUris: List<Uri>? = null
    private set
    
    var pendingFileName: String? = null
    private set
    
    var pendingOriginalUri: Uri? = null
    private set
    
    fun setPendingOriginalUri(uri: Uri?) {
        pendingOriginalUri = uri
    }
    
    private var lastParsedApkInfo: ApkInfo? = null
    private var lastParsedApkUris: List<Uri>? = null
    private var lastParsedFileName: String? = null
    private var lastParsedOriginalUri: Uri? = null
    
    fun stashCurrentParsed() {
        _pendingApkInfo.value?.let {
            lastParsedApkInfo = it
            lastParsedApkUris = pendingApkUris
            lastParsedFileName = pendingFileName
            lastParsedOriginalUri = pendingOriginalUri
        }
    }
    
    fun restoreLastParsedIfEmpty(): Boolean {
        if (_pendingApkInfo.value != null) return true
        val info = lastParsedApkInfo ?: return false
        _pendingApkInfo.value = info
        pendingApkUris = lastParsedApkUris
        pendingFileName = lastParsedFileName
        pendingOriginalUri = lastParsedOriginalUri
        return true
    }
    
    private var scanJob: Job? = null
    private var parseJob: Job? = null
    private var hashJob: Job? = null
    private var trackerScanJob: Job? = null
    private val securityScanGeneration = AtomicLong()

    /**
     * Original URIs whose security analysis the user explicitly skipped.
     *
     * `securityScanGeneration` only stops *in-flight* jobs; it cannot stop the next parse from
     * seeding a fresh `SCANNING` placeholder. Without this set, a failed install → retry (or a
     * dialog restore from the notification) re-runs the hash lookup and tracker scan, and the
     * prepare screen opens the scan sheet again on the file the user already skipped.
     */
    private val analysisSkippedUris: MutableSet<String> =
        java.util.Collections.synchronizedSet(mutableSetOf<String>())

    /** Records that the user skipped the analysis for [uri]; cleared once the install is dismissed. */
    fun markAnalysisSkipped(uri: Uri?) {
        uri?.let { analysisSkippedUris.add(it.toString()) }
    }

    fun markAnalysisSkipped(uris: Collection<Uri>) {
        uris.forEach { analysisSkippedUris.add(it.toString()) }
    }

    private fun isAnalysisSkipped(uri: Uri?): Boolean =
        uri != null && analysisSkippedUris.contains(uri.toString())
    
    fun parseApkInfo(
        context: Context,
        uri: Uri,
        splitPackage: SplitPackage.Provider,
        fileName: String,
        isAndroidAuto: Boolean? = null,
        blacklist: Set<String>,
        currentProfiles: List<InstallerProfile>,
        appProfileMapping: Map<String, String>,
    ) {
        invalidateSecurityScans()
        obbDelegate.setPendingEntries(emptyList())
        parseJob?.cancel()
        parseJob = scope.launch {
            _isLoading.value = true
            _isApk.value = fileName.substringAfterLast('.', "").lowercase() == "apk"
            pendingFileName = fileName
            pendingOriginalUri = uri
            try {
                val result = InstallParseCoordinator.parseApkInfo(
                    context = context,
                    uri = uri,
                    splitPackage = splitPackage,
                    fileName = fileName,
                    isAndroidAuto = isAndroidAuto,
                    blacklist = blacklist,
                    currentProfiles = currentProfiles,
                    appProfileMapping = appProfileMapping,
                )
                
                if (result.info.packageName.isEmpty() ||
                    result.info.packageName == "Unknown" ||
                    (result.splitUris.isNullOrEmpty() && result.info.versionCode == 0L)
                ) {
                    _isLoading.value = false
                    _pendingApkInfo.value = null
                    onParseFailed?.invoke(context.getString(app.pwhs.universalinstaller.R.string.dialog_parse_failed_text))
                    return@launch
                }
                
                val status = if (result.info.packageName.isNotEmpty()) {
                    app.pwhs.core.telemetry.TelemetryEvents.PARSE_SUCCESS
                } else {
                    app.pwhs.core.telemetry.TelemetryEvents.PARSE_CORRUPTED
                }
                app.pwhs.core.telemetry.AnalyticsHelper.logPackageParseResult(
                    fileType = fileName,
                    status = status,
                    hasObb = result.obbEntries.isNotEmpty(),
                    targetSdk = result.info.targetSdkVersion
                )
                pendingApkUris = result.splitUris
                obbDelegate.setPendingEntries(result.obbEntries)
                // Seed initial scanning placeholders before emitting pendingApkInfo so the
                // ModalBottomSheet renders at its final height on frame 0 without mid-slide jumps.
                // Unless the user skipped the analysis for this file — then keep the fields empty,
                // otherwise the prepare screen's `isScanInProgress()` reopens the scan sheet.
                val analysisSkipped = isAnalysisSkipped(uri)
                val vtDisabled = InstallVirusTotalHelper.isDisabled(context, securityScannerOrchestrator)
                val trackerTarget = if (analysisSkipped) null else resolveTrackerTarget(uri, result.splitUris)
                val initialInfo = result.info.copy(
                    vtResult = if (!vtDisabled && !analysisSkipped) {
                        VtResult(status = VtStatus.SCANNING, scanPhase = VtScanPhase.HASHING)
                    } else {
                        null
                    },
                    isScanningTrackers = trackerTarget != null,
                )
                _pendingApkInfo.value = initialInfo
                stashCurrentParsed()
                _isLoading.value = false
                if (result.matchingProfileId != null) {
                    onProfileMatched(result.matchingProfileId)
                }
                if (!analysisSkipped) {
                    launchHashLookupOnly(context, uri, startDelayMs = 320L)
                    launchTrackerScan(context, uri, result.splitUris, startDelayMs = 320L)
                }
            } catch (ce: kotlinx.coroutines.CancellationException) {
                throw ce
            } catch (t: Throwable) {
                Timber.e(t, "parseApkInfo failed for $fileName")
                _isLoading.value = false
                _pendingApkInfo.value = null
                onParseFailed?.invoke(t.message ?: context.getString(app.pwhs.universalinstaller.R.string.dialog_parse_failed_text))
            }
        }
    }
    
    fun toggleSplit(index: Int) {
        val info = _pendingApkInfo.value ?: return
        val entries = info.splitEntries.toMutableList()
        if (index !in entries.indices) return
        val entry = entries[index]
        if (entry.type == SplitType.Base) return
        entries[index] = entry.copy(selected = !entry.selected)
        _pendingApkInfo.value = info.copy(splitEntries = entries)
        pendingApkUris = entries.filter { it.selected }.map { it.uri }
    }
    
    fun dismissPendingInstall() {
        invalidateSecurityScans()
        virusTotalNotifier.cancelAll()
        val stagedUri = pendingOriginalUri
        // The skip only covers one install attempt: reopening the same file later must scan again.
        stagedUri?.let { analysisSkippedUris.remove(it.toString()) }
        _pendingApkInfo.value = null
        pendingApkUris = null
        pendingFileName = null
        pendingOriginalUri = null
        obbDelegate.clear()
        AppCacheManager.deleteStagedCopy(application, stagedUri)
    }
    
    suspend fun stashPendingInstall(): PendingInstallStore.Entry? {
        val entry = PendingInstallStager.stashPendingInstall(
            context = application,
            apkInfo = _pendingApkInfo.value,
            pendingFileName = pendingFileName,
            pendingOriginalUri = pendingOriginalUri,
            pendingApkUris = pendingApkUris,
            pendingObbEntries = obbDelegate.pendingObbEntries,
            attachedObbFiles = obbDelegate.attachedObbFiles.value,
            cachedIconPath = InstallSessionManager.cacheIcon(application, _pendingApkInfo.value),
            analysisSkipped = isAnalysisSkipped(pendingOriginalUri),
        )
        if (entry != null) {
            dismissPendingInstall()
        }
        return entry
    }

    fun restorePendingInstall(entry: PendingInstallStore.Entry, resumeBackgroundScans: Boolean = true) {
        invalidateSecurityScans()
        // A stashed install carries the user's "skip analysis" decision with it; re-apply before
        // deciding whether background scans resume, otherwise restoring restarts the scan.
        if (entry.analysisSkipped) markAnalysisSkipped(entry.originalUri)
        val cleanedInfo = entry.apkInfo?.let { info ->
            PendingInstallStager.sanitizeApkInfoForStash(
                info.copy(sourceUri = info.sourceUri ?: entry.originalUri),
            )
        }
        _pendingApkInfo.value = cleanedInfo
        pendingApkUris = entry.apkUris
        pendingFileName = entry.fileName
        pendingOriginalUri = entry.originalUri
        obbDelegate.restore(entry.obbEntries, entry.attachedObbs)
        stashCurrentParsed()
        if (resumeBackgroundScans && cleanedInfo != null && !isAnalysisSkipped(entry.originalUri)) {
            val fallbackUri = entry.apkUris.firstOrNull()
            if (cleanedInfo.sha256.isBlank() || cleanedInfo.vtResult == null) {
                launchHashLookupOnly(application, entry.originalUri, fallbackUri = fallbackUri)
            }
            if (cleanedInfo.trackers.isEmpty()) {
                launchTrackerScan(application, entry.originalUri ?: fallbackUri, entry.apkUris)
            }
        }
    }

    private suspend fun resolveReadableUri(context: Context, primary: Uri?, fallback: Uri?): Uri? =
        withContext(Dispatchers.IO) {
            if (primary != null && (contentAccessor.openStream(context, primary)?.use { true } == true || runCatching {
                    context.contentResolver.openInputStream(primary)?.use { true } == true
                }.getOrDefault(false))
            ) {
                primary
            } else {
                fallback
            }
        }

    fun updatePendingApkInfo(transform: (ApkInfo) -> ApkInfo) {
        val current = _pendingApkInfo.value ?: return
        _pendingApkInfo.value = transform(current)
    }
    
    fun stopParsing() {
        _isLoading.value = false
        parseJob?.cancel()
        invalidateSecurityScans()
    }

    fun skipSecurityChecksForCurrentInstall() {
        // Persist the choice for this file: every later parse / restore / retry must stay skipped.
        markAnalysisSkipped(pendingOriginalUri)
        invalidateSecurityScans()
        _pendingApkInfo.value = _pendingApkInfo.value?.clearInProgressSecurityChecks()
    }
    
    fun scanVirusTotal(context: Context) {
        if (scanJob?.isActive == true) return
        val expectedOriginal = pendingOriginalUri
        val expectedFileName = pendingFileName
        val primaryUri = expectedOriginal
        val fallbackUri = pendingApkUris?.firstOrNull()
        if (primaryUri == null && fallbackUri == null) return
        val fileName = expectedFileName ?: "APK"
        val current = _pendingApkInfo.value ?: return
        // An explicit "check VirusTotal" is the user overriding an earlier skip.
        primaryUri?.let { analysisSkippedUris.remove(it.toString()) }
        fallbackUri?.let { analysisSkippedUris.remove(it.toString()) }
        val generation = securityScanGeneration.get()
        scanJob = scope.launch {
            if (InstallVirusTotalHelper.isDisabled(context, securityScannerOrchestrator)) return@launch
            val uri = resolveReadableUri(context, primaryUri, fallbackUri) ?: return@launch
            Telemetry.feature(TelemetryEvents.FEATURE_VIRUSTOTAL)
            InstallVirusTotalHelper.scanVirusTotal(
                context = context,
                uri = uri,
                fileName = fileName,
                current = current,
                scannerOrchestrator = securityScannerOrchestrator,
                virusTotalNotifier = virusTotalNotifier,
                contentAccessor = contentAccessor,   // ← 新增
                onUpdateSha256 = { sha256 ->
                    if (isSecurityScanCurrent(generation, expectedOriginal, expectedFileName)) {
                        _pendingApkInfo.value = _pendingApkInfo.value?.copy(
                            sha256 = sha256,
                            md5 = InstallVirusTotalHelper.cachedMd5(sha256).ifBlank {
                                _pendingApkInfo.value?.md5.orEmpty()
                            },
                        )
                    }
                },
                onProgress = { vtResult ->
                    if (isSecurityScanCurrent(generation, expectedOriginal, expectedFileName)) {
                        _pendingApkInfo.value = _pendingApkInfo.value?.copy(vtResult = vtResult)
                    }
                },
            )
        }
    }

    private fun launchHashLookupOnly(
        context: Context,
        originalUri: Uri?,
        fallbackUri: Uri? = null,
        startDelayMs: Long = 0L,
    ) {
        if (isAnalysisSkipped(originalUri) || isAnalysisSkipped(pendingOriginalUri)) {
            Timber.d("Hash lookup skipped by user for %s", originalUri)
            return
        }
        // Hashing runs outside parseJob: cancel any in-flight hash so a slow first file can
        // never land its SHA-256 on a second APK parsed in the meantime.
        hashJob?.cancel()
        val expectedOriginal = pendingOriginalUri
        val expectedFileName = pendingFileName
        val generation = securityScanGeneration.get()
        hashJob = scope.launch {
            fun isStillCurrent() = isSecurityScanCurrent(generation, expectedOriginal, expectedFileName)
            if (startDelayMs > 0L) delay(startDelayMs)
            val readableUri = resolveReadableUri(context, originalUri, fallbackUri) ?: return@launch
            if (InstallVirusTotalHelper.isDisabled(context, securityScannerOrchestrator)) {
                val (sha256, md5) = InstallVirusTotalHelper.computeHashes(
                    context,
                    readableUri,
                    contentAccessor,
                )
                if (sha256.isNotBlank() && isStillCurrent()) {
                    _pendingApkInfo.value = _pendingApkInfo.value?.copy(sha256 = sha256, md5 = md5)
                }
                return@launch
            }
            val result = InstallVirusTotalHelper.launchHashLookupOnly(
                context = context,
                originalUri = readableUri,
                scannerOrchestrator = securityScannerOrchestrator,
                apkInfo = _pendingApkInfo.value,
                contentAccessor = contentAccessor,   // ← 新增
                onHashingStart = {
                    if (isStillCurrent()) {
                        _pendingApkInfo.value = _pendingApkInfo.value?.copy(
                            vtResult = VtResult(
                                status = VtStatus.SCANNING,
                                scanPhase = app.pwhs.core.domain.model.VtScanPhase.HASHING,
                            ),
                        )
                    }
                },
                onAutoLookupStart = {
                    if (isStillCurrent()) {
                        _pendingApkInfo.value = _pendingApkInfo.value?.copy(
                            vtResult = VtResult(
                                status = VtStatus.SCANNING,
                                scanPhase = app.pwhs.core.domain.model.VtScanPhase.LOOKUP_CACHE,
                            ),
                        )
                    }
                },
            )
            if (!isStillCurrent()) return@launch
            _pendingApkInfo.value = _pendingApkInfo.value?.copy(
                sha256 = result.first,
                md5 = InstallVirusTotalHelper.cachedMd5(result.first).ifBlank {
                    _pendingApkInfo.value?.md5.orEmpty()
                },
                vtResult = result.second,
            )
        }
    }

    private fun resolveTrackerTarget(uri: Uri?, splitUris: List<Uri>?): Uri? =
        splitUris?.firstOrNull { it.path?.contains("base", ignoreCase = true) == true }
            ?: splitUris?.firstOrNull()
            ?: uri

    private fun launchTrackerScan(
        context: Context,
        uri: Uri?,
        splitUris: List<Uri>?,
        startDelayMs: Long = 0L,
    ) {
        if (isAnalysisSkipped(uri) || isAnalysisSkipped(pendingOriginalUri)) {
            Timber.d("Tracker scan skipped by user for %s", uri)
            return
        }
        trackerScanJob?.cancel()
        val targetUri = resolveTrackerTarget(uri, splitUris) ?: return
        val expectedOriginal = pendingOriginalUri
        val expectedFileName = pendingFileName
        val generation = securityScanGeneration.get()
        trackerScanJob = scope.launch(Dispatchers.IO) {
            withContext(Dispatchers.Main) {
                if (!isSecurityScanCurrent(generation, expectedOriginal, expectedFileName)) return@withContext
                if (_pendingApkInfo.value?.isScanningTrackers != true) {
                    updatePendingApkInfo { it.copy(isScanningTrackers = true) }
                }
            }
            if (!isSecurityScanCurrent(generation, expectedOriginal, expectedFileName)) return@launch
            if (startDelayMs > 0L) delay(startDelayMs)
            val detected = DexTrackerScanner.scanApkCancellable(context, targetUri, contentAccessor)
            withContext(Dispatchers.Main) {
                if (!isSecurityScanCurrent(generation, expectedOriginal, expectedFileName)) return@withContext
                updatePendingApkInfo {
                    it.copy(isScanningTrackers = false, trackers = detected)
                }
            }
        }
    }

    private fun invalidateSecurityScans() {
        securityScanGeneration.incrementAndGet()
        scanJob?.cancel()
        scanJob = null
        hashJob?.cancel()
        hashJob = null
        trackerScanJob?.cancel()
        trackerScanJob = null
    }

    private fun isSecurityScanCurrent(
        generation: Long,
        expectedOriginal: Uri?,
        expectedFileName: String?,
    ): Boolean =
        generation == securityScanGeneration.get() &&
            pendingOriginalUri == expectedOriginal &&
            pendingFileName == expectedFileName
}

internal fun ApkInfo.clearInProgressSecurityChecks(): ApkInfo = copy(
    vtResult = vtResult?.takeUnless {
        it.status in setOf(
            VtStatus.SCANNING,
            VtStatus.UPLOADING,
            VtStatus.QUEUED,
            VtStatus.ANALYZING,
        )
    },
    isScanningTrackers = false,
)
