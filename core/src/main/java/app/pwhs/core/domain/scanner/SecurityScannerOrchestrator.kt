package app.pwhs.core.domain.scanner

import android.content.Context
import android.net.Uri
import app.pwhs.core.data.local.SharedPrefsKeys
import app.pwhs.core.data.local.dataStore
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.flowOn
import timber.log.Timber
import app.pwhs.core.util.ApkContentAccessor

class SecurityScannerOrchestrator(
    private val scanners: Map<ScannerProviderId, ApkSecurityScanner>,
    private val preferencesDataSource: SecurityPreferencesDataSource? = null,
    private val contentAccessor: ApkContentAccessor? = null,
) {
    private val prefs: SecurityPreferencesDataSource = preferencesDataSource ?: DefaultSecurityPreferencesDataSource()

    constructor(
        scannerList: List<ApkSecurityScanner>,
        preferencesDataSource: SecurityPreferencesDataSource? = null,
    ) : this(
        scanners = scannerList.associateBy { it.providerId },
        preferencesDataSource = preferencesDataSource,
    )

    fun getAvailableScanners(): List<ScannerProviderId> = scanners.keys.toList()

    fun getScanner(id: ScannerProviderId): ApkSecurityScanner? = scanners[id]

    suspend fun isScanningDisabled(context: Context): Boolean = prefs.isScanningDisabled(context)

    suspend fun getActivePrimaryScanner(context: Context): ScannerProviderId = prefs.getActivePrimaryScanner(context)

    suspend fun getActiveBackupScanner(context: Context): ScannerProviderId = prefs.getActiveBackupScanner(context)

    suspend fun isAutoFallbackEnabled(context: Context): Boolean = prefs.isAutoFallbackEnabled(context)

    suspend fun isOfflineChecksEnabled(context: Context): Boolean = prefs.isOfflineChecksEnabled(context)

    suspend fun lookupHash(
        context: Context,
        sha256: String,
        metadata: ScanApkMetadata,
    ): Result<SecurityScanResult?> {
        if (isScanningDisabled(context)) return Result.success(null)

        val primaryId = getActivePrimaryScanner(context)
        val backupId = getActiveBackupScanner(context)
        val autoFallback = isAutoFallbackEnabled(context)

        val primaryScanner = scanners[primaryId] ?: scanners.values.firstOrNull()
        val backupScanner = scanners[backupId] ?: scanners.values.firstOrNull { it.providerId != primaryScanner?.providerId }

        if (primaryScanner != null && primaryScanner.isConfigured(context)) {
            val primaryResult = primaryScanner.lookupHash(context, sha256, metadata)
            if (primaryResult.isSuccess) return primaryResult
            Timber.w(primaryResult.exceptionOrNull(), "Primary scanner ($primaryId) lookup failed")

            if (autoFallback && backupScanner != null && backupScanner.providerId != primaryScanner.providerId && backupScanner.isConfigured(context)) {
                Timber.i("Falling back to backup scanner ($backupId) for hash lookup")
                val backupResult = backupScanner.lookupHash(context, sha256, metadata)
                if (backupResult.isSuccess) return backupResult
            }
            return primaryResult
        }

        if (autoFallback && backupScanner != null && backupScanner.isConfigured(context)) {
            Timber.i("Primary scanner not configured, using backup scanner ($backupId) for lookup")
            return backupScanner.lookupHash(context, sha256, metadata)
        }

        return Result.failure(
            NoConfiguredScannerException(
                ScanError.NoApiKey(
                    provider = primaryId,
                    message = "No operational security scanner configured",
                ),
            ),
        )
    }

    fun scan(
        context: Context,
        uri: Uri,
        fileName: String,
        metadata: ScanApkMetadata,
        options: ScanOptions = ScanOptions(),
    ): Flow<ScanStep> = flow {
        if (isScanningDisabled(context)) return@flow

        val primaryId = getActivePrimaryScanner(context)
        val backupId = getActiveBackupScanner(context)
        val autoFallback = isAutoFallbackEnabled(context) && options.enableFallback

        var activeScanner = scanners[primaryId] ?: scanners.values.firstOrNull()
        val backupScanner = scanners[backupId] ?: scanners.values.firstOrNull { it.providerId != activeScanner?.providerId }

        if (autoFallback &&
            (activeScanner == null || !activeScanner.isConfigured(context)) &&
            backupScanner != null && backupScanner.isConfigured(context)
        ) {
            Timber.i("Primary scanner ($primaryId) not configured, routing directly to backup ($backupId)")
            activeScanner = backupScanner
        }

        if (activeScanner == null || !activeScanner.isConfigured(context)) {
            emit(ScanStep.Failed(ScanError.NoApiKey(
                provider = primaryId,
                message = "No configured security scanner available",
            )))
            return@flow
        }

        var shouldFallback = false
        var fallbackError: ScanError? = null

        activeScanner.scanApk(context, uri, fileName, metadata, options).collect { step ->
            when (step) {
                is ScanStep.Failed -> {
                    if (autoFallback &&
                        step.error.isEligibleForFallback() &&
                        backupScanner != null &&
                        backupScanner.providerId != activeScanner.providerId &&
                        backupScanner.isConfigured(context)
                    ) {
                        shouldFallback = true
                        fallbackError = step.error
                    } else {
                        emit(step)
                    }
                }
                is ScanStep.Completed -> {
                    val finalResult = augmentWithOfflineChecksIfNeeded(context, step.result, metadata, options)
                    emit(ScanStep.Completed(finalResult))
                }
                else -> emit(step)
            }
        }

        if (shouldFallback && backupScanner != null && fallbackError != null) {
            Timber.i("Triggering fallback scan with ${backupScanner.providerId}")
            emit(ScanStep.FallbackTriggered(
                primaryError = fallbackError,
                fallbackProvider = backupScanner.providerId,
            ))

            backupScanner.scanApk(context, uri, fileName, metadata, options).collect { backupStep ->
                when (backupStep) {
                    is ScanStep.Completed -> {
                        val finalResult = augmentWithOfflineChecksIfNeeded(context, backupStep.result, metadata, options)
                        emit(ScanStep.Completed(finalResult))
                    }
                    else -> emit(backupStep)
                }
            }
        }
        // 扫描链路要用 root 进程的文件系统读 APK：PrivilegedServiceClient 的 RootService.bind
        // 是 @MainThread 且会阻塞等待，必须在 IO 上跑。放在这里统一约束所有 scanner 实现。
    }.flowOn(Dispatchers.IO)

    private suspend fun augmentWithOfflineChecksIfNeeded(
        context: Context,
        cloudResult: SecurityScanResult,
        metadata: ScanApkMetadata,
        options: ScanOptions,
    ): SecurityScanResult {
        if (!options.runOfflineChecks && !isOfflineChecksEnabled(context)) return cloudResult
        val offlineScanner = scanners[ScannerProviderId.OFFLINE_STATIC] ?: return cloudResult
        val offlineLookup = runCatching { offlineScanner.lookupHash(context, cloudResult.sha256, metadata) }.getOrNull()
        val offlineResult = offlineLookup?.getOrNull() ?: return cloudResult

        val combinedFindings = cloudResult.findings + offlineResult.findings
        val combinedVerdict = when {
            cloudResult.verdict == ScannerVerdict.MALICIOUS || offlineResult.verdict == ScannerVerdict.MALICIOUS -> ScannerVerdict.MALICIOUS
            cloudResult.verdict == ScannerVerdict.SUSPICIOUS || offlineResult.verdict == ScannerVerdict.SUSPICIOUS -> ScannerVerdict.SUSPICIOUS
            cloudResult.verdict == ScannerVerdict.RISKWARE || offlineResult.verdict == ScannerVerdict.RISKWARE -> ScannerVerdict.RISKWARE
            else -> cloudResult.verdict
        }

        return cloudResult.copy(
            verdict = combinedVerdict,
            findings = combinedFindings,
            riskScore = maxOf(cloudResult.riskScore, offlineResult.riskScore),
        )
    }

    class NoConfiguredScannerException(val error: ScanError.NoApiKey) : IllegalStateException(error.message)
}
