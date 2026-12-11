package app.pwhs.core.domain.scanner.impl

import android.content.Context
import android.net.Uri
import app.pwhs.core.data.local.SharedPrefsKeys
import app.pwhs.core.data.local.dataStore
import app.pwhs.core.domain.model.LookupRequest
import app.pwhs.core.domain.scanner.ApkSecurityScanner
import app.pwhs.core.domain.scanner.ScanApkMetadata
import app.pwhs.core.domain.scanner.ScanError
import app.pwhs.core.domain.scanner.ScanOptions
import app.pwhs.core.domain.scanner.ScanStep
import app.pwhs.core.domain.scanner.ScannerCapabilities
import app.pwhs.core.domain.scanner.ScannerProviderId
import app.pwhs.core.domain.scanner.SecurityScanResult
import app.pwhs.core.domain.scanner.ScannerVerdict
import app.pwhs.core.domain.scanner.toSecurityScanResult
import app.pwhs.core.network.ConnectionQuoteManager
import app.pwhs.core.network.DeviceIdProvider
import app.pwhs.core.network.ProTokenStore
import app.pwhs.core.network.SyncTokenStore
import app.pwhs.core.network.VirusTotalApiException
import app.pwhs.core.network.VirusTotalKeyManager
import app.pwhs.core.network.VirusTotalQuotaStore
import app.pwhs.core.network.VirusTotalService
import app.pwhs.core.util.RootStream
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.channelFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.withContext
import timber.log.Timber
import java.io.File
import java.util.Locale

class VirusTotalScanner(
    private val service: VirusTotalService = VirusTotalService(),
    private val keyManager: VirusTotalKeyManager = VirusTotalKeyManager.getInstance(),
    private val connectionQuoteManager: ConnectionQuoteManager = ConnectionQuoteManager(),
    /** 可选流式打开器：非空且能拿到流时走流式上传，避免 FUSE 受限目录开不了临时文件。
     *  app 侧注入 LibsuStream.opener；不注入则完全退化为原来的 File 上传路径。 */
    private val streamOpener: RootStream.ApkStreamOpener? = null,
) : ApkSecurityScanner {

    override val providerId: ScannerProviderId = ScannerProviderId.VIRUSTOTAL

    override val capabilities: ScannerCapabilities = ScannerCapabilities(
        supportsHashLookup = true,
        supportsBinaryUpload = true,
        requiresNetwork = true,
        requiresApiKey = true,
        maxFileSizeBytes = MAX_FILE_SIZE_BYTES,
        supportsStreamingProgress = true,
    )

    companion object {
        const val MAX_FILE_SIZE_BYTES = 650L * 1024 * 1024 // 650 MB
        private const val APK_MIME = "application/vnd.android.package-archive"
    }

    override suspend fun isConfigured(context: Context): Boolean {
        val key = keyManager.getApiKey(context)
        if (key.isNotBlank()) return true
        return isBuiltInQuotaAvailable(context)
    }

    private suspend fun isBuiltInQuotaAvailable(context: Context): Boolean {
        return try {
            val prefs = context.dataStore.data.first()
            if (prefs[SharedPrefsKeys.IS_PRO_USER] == true) return true
            val trialExp = prefs[SharedPrefsKeys.PRO_TRIAL_EXPIRATION_TIMESTAMP] ?: 0L
            if (trialExp > VirusTotalQuotaStore.currentTrueTimeMillis()) return true
            val used = VirusTotalQuotaStore.getAppShieldUsageToday(prefs)
            used < VirusTotalKeyManager.getAppShieldDailyLimit()
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            true
        }
    }

    private suspend fun syncQuotaExhaustedIfRateLimited(context: Context, error: ScanError) {
        if (error is ScanError.RateLimited && !VirusTotalKeyManager.isProUser(context)) {
            VirusTotalQuotaStore.markAppShieldQuotaExhausted(
                context = context,
                dailyLimit = VirusTotalKeyManager.getAppShieldDailyLimit(),
            )
        }
    }

    override suspend fun lookupHash(
        context: Context,
        sha256: String,
        metadata: ScanApkMetadata,
    ): Result<SecurityScanResult?> = withContext(Dispatchers.IO) {
        if (service.deviceIdProvider == null) {
            service.deviceIdProvider = { DeviceIdProvider.getDeviceId(context) }
        }
        if (service.proTokenProvider == null) {
            service.proTokenProvider = { ProTokenStore.getValidToken(context) }
        }
        if (service.syncTokenProvider == null) {
            service.syncTokenProvider = { SyncTokenStore.getValidToken(context) }
        }
        VirusTotalQuotaStore.syncWithServer(service)
        val apiKey = keyManager.getApiKey(context)
        val normalized = sha256.trim().lowercase(Locale.US)
        if (apiKey.isBlank() && !isBuiltInQuotaAvailable(context)) {
            return@withContext Result.failure(
                ScanErrorException(
                    ScanError.RateLimited(
                        provider = providerId,
                        message = "Daily free AppShield scan limit reached",
                    )
                )
            )
        }
        runCatching {
            if (apiKey.isNotBlank()) {
                val response = keyManager.analyzeBySha256(
                    sha256 = normalized,
                    deviceIdProvider = { DeviceIdProvider.getDeviceId(context) },
                )
                response.data?.attributes?.lastAnalysisResults?.toSecurityScanResult(
                    providerId = ScannerProviderId.VIRUSTOTAL,
                    sha256 = normalized,
                )
            } else {
                val req = LookupRequest(
                    sha256 = normalized,
                    packageName = metadata.packageName,
                    appName = metadata.appName,
                    versionName = metadata.versionName,
                    versionCode = metadata.versionCode,
                    minSdk = metadata.minSdk,
                    targetSdk = metadata.targetSdk,
                    certSha256 = metadata.certSha256,
                    permissions = metadata.permissions,
                    services = metadata.services,
                    receivers = metadata.receivers,
                    installerPackage = metadata.installerPackage,
                )
                val response = service.lookup(req).getOrThrow()
                val isPrecheck = response.report == null && response.precheckReport != null
                val report = response.report ?: response.precheckReport
                if (response.report != null) {
                    VirusTotalQuotaStore.recordAppShieldHashUsed(context, normalized)
                }
                report?.toSecurityScanResult(providerId = ScannerProviderId.VIRUSTOTAL)
                    ?.copy(isPrecheckOnly = isPrecheck)
            }
        }.recoverCatching { t ->
            val mapped = if (t is ScanErrorException) t else ScanErrorException(mapExceptionToScanError(t))
            if (mapped.error is ScanError.RateLimited) {
                syncQuotaExhaustedIfRateLimited(context, mapped.error)
            }
            throw mapped
        }
    }

    override fun scanApk(
        context: Context,
        uri: Uri,
        fileName: String,
        metadata: ScanApkMetadata,
        options: ScanOptions,
    ): Flow<ScanStep> = channelFlow {
        if (service.deviceIdProvider == null) {
            service.deviceIdProvider = { DeviceIdProvider.getDeviceId(context) }
        }
        if (service.proTokenProvider == null) {
            service.proTokenProvider = { ProTokenStore.getValidToken(context) }
        }
        if (service.syncTokenProvider == null) {
            service.syncTokenProvider = { SyncTokenStore.getValidToken(context) }
        }
        VirusTotalQuotaStore.syncWithServer(service)

        // 上传 + 轮询，两个上传分支共用；局部函数捕获 context/trySend，避免引 ProducerScope
        suspend fun uploadAndWatch(source: UploadSource, len: Long, sha: String) {
            send(ScanStep.Uploading(progressPercent = 0, bytesUploaded = 0L, totalBytes = len))
            val ticketRes = runCatching {
                when (source) {
                    is UploadSource.Stream -> {
                        val uploadUrl = keyManager.requestQuotaUploadUrl(len, fileName)
                    }
                    is UploadSource.FileSource -> keyManager.requestQuotaUploadUrl(len, fileName)
                }
            }
            if (ticketRes.isFailure || ticketRes.getOrNull().isNullOrBlank()) {
                val err = mapExceptionToScanError(ticketRes.exceptionOrNull())
                syncQuotaExhaustedIfRateLimited(context, err)
                send(ScanStep.Failed(err))
                return
            }
            val uploadUrl = ticketRes.getOrThrow()!!

            val uploadRes = runCatching {
                when (source) {
                    is UploadSource.FileSource -> keyManager.uploadAndPoll(
                        file = source.file,
                        fileName = fileName,
                        isQuotaUpload = true,
                        uploadUrl = uploadUrl,
                        onUploadProgress = { pct ->
                            val sent = (len * pct / 100).coerceAtMost(len)
                            trySend(ScanStep.Uploading(progressPercent = pct, bytesUploaded = sent, totalBytes = len))
                        },
                        onPollProgress = { pct ->
                            trySend(ScanStep.Analyzing(progressPercent = pct, stageDescription = "Analyzing…"))
                        },
                    )
                    is UploadSource.Stream -> keyManager.uploadAndPollStream(
                        length = len,
                        fileName = fileName,
                        mimeType = APK_MIME,
                        open = source.open,
                        uploadUrl = uploadUrl,
                        onUploadProgress = { pct ->
                            val sent = (len * pct / 100).coerceAtMost(len)
                            trySend(ScanStep.Uploading(progressPercent = pct, bytesUploaded = sent, totalBytes = len))
                        },
                        onPollProgress = { pct ->
                            trySend(ScanStep.Analyzing(progressPercent = pct, stageDescription = "Analyzing…"))
                        },
                    )
                }
            }.getOrElse { Result.failure(it) }

            if (uploadRes.isFailure) {
                val err = mapExceptionToScanError(uploadRes.exceptionOrNull())
                syncQuotaExhaustedIfRateLimited(context, err)
                send(ScanStep.Failed(err))
                return
            }
            val analysis = uploadRes.getOrNull()
            if (analysis != null) {
                send(ScanStep.Completed(analysis.toSecurityScanResult(ScannerProviderId.VIRUSTOTAL, sha256 = sha)))
            } else {
                send(ScanStep.Failed(ScanError.Generic(providerId, "Upload finished without analysis result")))
            }
        }

        // 1. File size
        val fileSize = if (metadata.fileSizeBytes > 0) metadata.fileSizeBytes else queryFileSize(context, uri)
        if (fileSize > capabilities.maxFileSizeBytes) {
            send(ScanStep.Failed(ScanError.FileTooLarge(providerId, fileSize, capabilities.maxFileSizeBytes)))
            return@channelFlow
        }

        // 2. Hash（streamOpener 命中时记住 preferPath，供上传复用同一候选路径）
        var sha256 = metadata.sha256.trim().lowercase(Locale.US)
        var preferPath: String? = null
        if (sha256.isBlank()) {
            send(ScanStep.Hashing(0))
            val computed = if (streamOpener != null) {
                val ref = streamOpener.toRef(context, uri)
                if (ref != null) {
                    val res = runCatching { streamOpener.sha256(context, ref) }.getOrNull()
                    if (res != null) preferPath = res.second
                    res?.first
                } else null
            } else {
                runCatching {
                    context.contentResolver.openInputStream(uri)?.use { service.computeSha256(it) }
                }.getOrNull()
            }
            if (computed.isNullOrBlank()) {
                send(ScanStep.Failed(ScanError.Generic(providerId, "Could not compute SHA-256 for $fileName")))
                return@channelFlow
            }
            sha256 = computed.trim().lowercase(Locale.US)
            send(ScanStep.Hashing(100))
        }

        // 3. Cache lookup
        send(ScanStep.LookupCache(sha256))
        if (!options.forceRecheck) {
            val lookup = lookupHash(context, sha256, metadata.copy(sha256 = sha256))
            if (lookup.isSuccess) {
                val cached = lookup.getOrNull()
                if (cached != null && !cached.isPrecheckOnly) {
                    send(ScanStep.Completed(cached))
                    return@channelFlow
                }
            } else {
                val err = lookup.exceptionOrNull()
                val scanErr = if (err is ScanErrorException) err.error else mapExceptionToScanError(err)
                if (scanErr.isEligibleForFallback()) {
                    send(ScanStep.Failed(scanErr))
                    return@channelFlow
                }
            }
        }

        // 4. Upload
        if (!options.allowUpload) {
            send(ScanStep.Failed(ScanError.NotFound(providerId, sha256)))
            return@channelFlow
        }

        val apiKey = keyManager.getApiKey(context)
        if (apiKey.isBlank()) {
            if (!isBuiltInQuotaAvailable(context)) {
                send(ScanStep.Failed(ScanError.RateLimited(providerId, message = "Daily free AppShield scan limit reached")))
                return@channelFlow
            }
            // AppShield 通道：走 engine 的 createUploadTicket + uploadBinaryStream，与 VirusDetec 同构
            val streamRef = if (streamOpener != null) {
                streamOpener.toRef(context, uri, preferPath = preferPath)
            } else null
            val streamInput = streamRef?.let { runCatching { streamOpener!!.open(context, it) }.getOrNull() }
            val streamLength = streamRef?.let { runCatching { streamOpener!!.length(context, it) }.getOrNull() } ?: 0L
            val directFile = if (uri.scheme == android.content.ContentResolver.SCHEME_FILE) {
                uri.path?.let(::File)?.takeIf { it.isFile && it.canRead() }
            } else null
            val tempFile = if (streamInput != null) null
            else directFile ?: createTempApkFile(context, uri, fileName)
            val shouldDeleteTemp = tempFile != null && directFile == null
            if (streamInput == null && (tempFile == null || !tempFile.exists())) {
                send(ScanStep.Failed(ScanError.Generic(providerId, "Could not prepare file for upload")))
                return@channelFlow
            }
            try {
                if (streamInput != null) {
                    val total = if (streamLength > 0) streamLength else fileSize
                    send(ScanStep.Uploading(progressPercent = 0, bytesUploaded = 0L, totalBytes = total))
                    val ticketRes = service.createUploadTicket(sha256, total, options.preferredLanguage)
                    if (ticketRes.isFailure) {
                        val err = mapExceptionToScanError(ticketRes.exceptionOrNull())
                        syncQuotaExhaustedIfRateLimited(context, err)
                        send(ScanStep.Failed(err))
                        return@channelFlow
                    }
                    val ticket = ticketRes.getOrThrow()
                    val uploadRes = runCatching {
                        service.uploadBinaryStream(
                            uploadUrl = ticket.uploadUrl,
                            length = total,
                            mimeType = APK_MIME,
                            open = { streamInput },
                        ) { pct ->
                            val sent = (total * pct / 100).coerceAtMost(total)
                            trySend(ScanStep.Uploading(progressPercent = pct, bytesUploaded = sent, totalBytes = total))
                        }
                    }.getOrElse { Result.failure(it) }
                    if (uploadRes.isFailure) {
                        val err = mapExceptionToScanError(uploadRes.exceptionOrNull())
                        syncQuotaExhaustedIfRateLimited(context, err)
                        send(ScanStep.Failed(err))
                        return@channelFlow
                    }
                    val report = service.pollAnalysisWithSse(
                        jobId = ticket.jobId,
                        language = options.preferredLanguage,
                        onProgress = { pct ->
                            trySend(ScanStep.Analyzing(progressPercent = pct, stageDescription = "Analyzing…"))
                        },
                    ).getOrNull()
                    VirusTotalQuotaStore.recordAppShieldHashUsed(context, sha256)
                    if (report != null) {
                        send(ScanStep.Completed(report.toSecurityScanResult(ScannerProviderId.VIRUSTOTAL, sha256 = sha256)))
                    } else {
                        send(ScanStep.Failed(ScanError.Generic(providerId, "Scan finished without report")))
                    }
                } else {
                    uploadAndWatch(UploadSource.FileSource(tempFile!!), tempFile.length(), sha256)
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                Timber.e(e, "VirusTotalScanner AppShield scan failed")
                send(ScanStep.Failed(mapExceptionToScanError(e)))
            } finally {
                if (shouldDeleteTemp) runCatching { tempFile?.delete() }
            }
            return@channelFlow
        }

        // 自带 Key 通道：流式优先，退化到临时文件
        val streamRef = if (streamOpener != null) {
            streamOpener.toRef(context, uri, preferPath = preferPath)
        } else null
        val streamInput = streamRef?.let { runCatching { streamOpener!!.open(context, it) }.getOrNull() }
        val streamLength = streamRef?.let { runCatching { streamOpener!!.length(context, it) }.getOrNull() } ?: 0L
        val directFile = if (uri.scheme == android.content.ContentResolver.SCHEME_FILE) {
            uri.path?.let(::File)?.takeIf { it.isFile && it.canRead() }
        } else null
        val tempFile = if (streamInput != null) null
        else directFile ?: createTempApkFile(context, uri, fileName)
        val shouldDeleteTemp = tempFile != null && directFile == null
        if (streamInput == null && (tempFile == null || !tempFile.exists())) {
            send(ScanStep.Failed(ScanError.Generic(providerId, "Could not prepare file for upload")))
            return@channelFlow
        }
        try {
            if (streamInput != null) {
                val total = if (streamLength > 0) streamLength else fileSize
                val totalForQuote = total.coerceAtMost(MAX_FILE_SIZE_BYTES)
                Timber.d("VT usage check: fileSize=$total, usageBytes=$totalForQuote")
                val quoteCheck = connectionQuoteManager.checkConnectionQuote(context, totalForQuote)
                if (quoteCheck.isFailure) {
                    send(ScanStep.Failed(ScanError.Generic(providerId, quoteCheck.exceptionOrNull()?.message ?: "Connection quota check failed")))
                    return@channelFlow
                }
                uploadAndWatch(UploadSource.Stream(open = { streamInput }), total, sha256)
            } else {
                val len = tempFile!!.length()
                val lenForQuote = len.coerceAtMost(MAX_FILE_SIZE_BYTES)
                Timber.d("VT usage check: fileSize=$len, usageBytes=$lenForQuote")
                val quoteCheck = connectionQuoteManager.checkConnectionQuote(context, lenForQuote)
                if (quoteCheck.isFailure) {
                    send(ScanStep.Failed(ScanError.Generic(providerId, quoteCheck.exceptionOrNull()?.message ?: "Connection quota check failed")))
                    return@channelFlow
                }
                uploadAndWatch(UploadSource.FileSource(tempFile), len, sha256)
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            Timber.e(e, "VirusTotalScanner scan execution failed")
            send(ScanStep.Failed(mapExceptionToScanError(e)))
        } finally {
            if (shouldDeleteTemp) runCatching { tempFile?.delete() }
        }
    }.flowOn(Dispatchers.IO)

    private sealed interface UploadSource {
        data class FileSource(val file: File) : UploadSource
        data class Stream(val open: () -> java.io.InputStream?) : UploadSource
    }

    private fun mapExceptionToScanError(t: Throwable?): ScanError {
        if (t is ScanErrorException) return t.error
        if (t is VirusTotalApiException) {
            return when (t.errorCode) {
                "RATE_LIMITED", "ERR_RATE_LIMITED" -> ScanError.RateLimited(
                    providerId,
                    retryAfterSeconds = t.rateLimit?.reset,
                    message = t.message,
                )
                "FILE_TOO_LARGE", "ERR_FILE_TOO_LARGE" -> ScanError.FileTooLarge(
                    providerId,
                    MAX_FILE_SIZE_BYTES,
                    MAX_FILE_SIZE_BYTES,
                    message = t.message,
                )
                "INVALID_API_KEY", "ERR_INVALID_API_KEY" -> ScanError.InvalidApiKey(providerId, t.message)
                "TIMEOUT", "SCAN_TIMEOUT", "ERR_SCAN_TIMEOUT" -> ScanError.Timeout(providerId, 60_000L, t.message)
                else -> when (t.httpCode) {
                    429 -> ScanError.RateLimited(providerId, message = t.message)
                    401, 403 -> ScanError.InvalidApiKey(providerId, t.message)
                    in 500..599 -> ScanError.ServerError(providerId, t.httpCode, t.message)
                    else -> ScanError.Generic(providerId, t.message, t)
                }
            }
        }
        val msg = t?.message.orEmpty()
        return when {
            t is java.net.SocketTimeoutException || t is io.ktor.client.plugins.HttpRequestTimeoutException ->
                ScanError.Timeout(providerId, 60_000L, "Connection timed out")
            t is java.net.ConnectException || t is java.net.UnknownHostException ->
                ScanError.NetworkError(providerId, t, "Network unavailable")
            msg.contains("Binary upload failed") -> ScanError.ServerError(providerId, 502, msg)
            msg.contains("429") -> ScanError.RateLimited(providerId, message = "VirusTotal rate limit reached")
            msg.contains("401") || msg.contains("403") -> ScanError.InvalidApiKey(providerId, t.message)
            msg.contains("500") || msg.contains("502") || msg.contains("503") || msg.contains("504") ->
                ScanError.ServerError(providerId, 500, "VirusTotal server temporarily unavailable")
            else -> ScanError.Generic(providerId, msg.ifBlank { "Scan failed" }, t)
        }
    }

    private fun queryFileSize(context: Context, uri: Uri): Long {
        return runCatching {
            context.contentResolver.openFileDescriptor(uri, "r")?.use { it.statSize }
        }.getOrNull() ?: 0L
    }

    private fun createTempApkFile(context: Context, uri: Uri, fileName: String): File? {
        return runCatching {
            val ext = fileName.substringAfterLast('.', "apk").ifBlank { "apk" }
            val f = File(context.cacheDir, "vt_scan_${System.currentTimeMillis()}.$ext")
            context.contentResolver.openInputStream(uri)?.use { input ->
                f.outputStream().use { output -> input.copyTo(output, bufferSize = 128 * 1024) }
            }
            f
        }.getOrNull()
    }

    class ScanErrorException(val error: ScanError) : Exception(error.message, error.cause)
}
