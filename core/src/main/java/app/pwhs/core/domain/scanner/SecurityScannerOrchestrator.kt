package app.pwhs.core.domain.scanner

import android.content.Context
import android.net.Uri
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.flowOn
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

    /**
     * 引擎已固定为 VirusTotal：这套产品只保留一个云端引擎（外加可选的离线静态检查），
     * 这三个方法保留只是为了不动调用方签名，返回的都是常量。
     */
    suspend fun getActivePrimaryScanner(context: Context): ScannerProviderId = ScannerProviderId.VIRUSTOTAL

    suspend fun getActiveBackupScanner(context: Context): ScannerProviderId = ScannerProviderId.VIRUSTOTAL

    /** 没有备选引擎，自动回退恒为关闭（参数保留以兼容调用方）。 */
    suspend fun isAutoFallbackEnabled(context: Context): Boolean = false

    suspend fun isOfflineChecksEnabled(context: Context): Boolean = prefs.isOfflineChecksEnabled(context)

    suspend fun lookupHash(
        context: Context,
        sha256: String,
        metadata: ScanApkMetadata,
    ): Result<SecurityScanResult?> {
        if (isScanningDisabled(context)) return Result.success(null)

        // 唯一云端引擎：VirusTotal。没有主/备切换，也没有自动回退。
        val scanner = scanners[ScannerProviderId.VIRUSTOTAL] ?: return Result.failure(
            NoConfiguredScannerException(
                ScanError.NoApiKey(
                    provider = ScannerProviderId.VIRUSTOTAL,
                    message = "VirusTotal scanner is not available",
                ),
            ),
        )
        if (!scanner.isConfigured(context)) {
            return Result.failure(
                NoConfiguredScannerException(
                    ScanError.NoApiKey(
                        provider = ScannerProviderId.VIRUSTOTAL,
                        message = "VirusTotal is not configured",
                    ),
                ),
            )
        }
        return scanner.lookupHash(context, sha256, metadata)
    }

    fun scan(
        context: Context,
        uri: Uri,
        fileName: String,
        metadata: ScanApkMetadata,
        options: ScanOptions = ScanOptions(),
    ): Flow<ScanStep> = flow {
        if (isScanningDisabled(context)) return@flow

        val scanner = scanners[ScannerProviderId.VIRUSTOTAL]
        if (scanner == null || !scanner.isConfigured(context)) {
            emit(ScanStep.Failed(ScanError.NoApiKey(
                provider = ScannerProviderId.VIRUSTOTAL,
                message = "VirusTotal is not configured",
            )))
            return@flow
        }

        scanner.scanApk(context, uri, fileName, metadata, options).collect { step ->
            when (step) {
                is ScanStep.Completed -> {
                    val finalResult = augmentWithOfflineChecksIfNeeded(context, step.result, metadata, options)
                    emit(ScanStep.Completed(finalResult))
                }
                else -> emit(step)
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
