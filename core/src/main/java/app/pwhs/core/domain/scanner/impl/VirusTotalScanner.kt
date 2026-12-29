package app.pwhs.core.domain.scanner.impl

import android.content.Context
import android.net.Uri
import app.pwhs.core.domain.model.VtResult
import app.pwhs.core.domain.model.VtStatus
import app.pwhs.core.domain.scanner.ApkSecurityScanner
import app.pwhs.core.domain.scanner.EngineDetection
import app.pwhs.core.domain.scanner.ScanApkMetadata
import app.pwhs.core.domain.scanner.ScanError
import app.pwhs.core.domain.scanner.ScanOptions
import app.pwhs.core.domain.scanner.ScanStep
import app.pwhs.core.domain.scanner.ScannerCapabilities
import app.pwhs.core.domain.scanner.ScannerFinding
import app.pwhs.core.domain.scanner.ScannerProviderId
import app.pwhs.core.domain.scanner.ScannerSeverity
import app.pwhs.core.domain.scanner.ScannerVerdict
import app.pwhs.core.domain.scanner.SecurityScanResult
import app.pwhs.core.network.VirusTotalKeyManager
import app.pwhs.core.network.VirusTotalService
import app.pwhs.core.util.ApkContentAccessor
import app.pwhs.core.util.ApkUploadSource
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.channelFlow
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.withContext
import timber.log.Timber
import java.io.File
import java.io.InputStream

class VirusTotalScanner(
    private val service: VirusTotalService = VirusTotalService(),
    private val keyManager: VirusTotalKeyManager = VirusTotalKeyManager,
    private val contentAccessor: ApkContentAccessor? = null,
) : ApkSecurityScanner {
    
    override val providerId: ScannerProviderId = ScannerProviderId.VIRUSTOTAL
    
    override val capabilities: ScannerCapabilities = ScannerCapabilities(
        supportsHashLookup = true,
        supportsBinaryUpload = true,
        requiresNetwork = true,
        requiresApiKey = false,
        maxFileSizeBytes = VirusTotalService.SIZE_LIMIT_LARGE,
        supportsStreamingProgress = true,
    )
    
    override suspend fun isConfigured(context: Context): Boolean = keyManager.canUseVirusTotal(context)
    
    override suspend fun lookupHash(
        context: Context,
        sha256: String,
        metadata: ScanApkMetadata,
    ): Result<SecurityScanResult?> = withContext(Dispatchers.IO) {
        if (sha256.isBlank()) return@withContext Result.failure(IllegalArgumentException("SHA-256 cannot be blank"))
        return@withContext try {
            val vtResult = keyManager.checkFile(context, service, sha256)
            when (vtResult.status) {
                VtStatus.NOT_FOUND -> Result.success(null)
                VtStatus.CLEAN, VtStatus.MALICIOUS, VtStatus.SUSPICIOUS -> {
                    Result.success(toSecurityScanResult(vtResult, sha256))
                }
                VtStatus.RATE_LIMITED -> {
                    Result.failure(ScanErrorException(ScanError.RateLimited(providerId, vtResult.errorMessage.toLongOrNull(), "VirusTotal rate limit exceeded")))
                }
                VtStatus.NO_API_KEY -> {
                    Result.failure(ScanErrorException(ScanError.NoApiKey(providerId, "VirusTotal API key missing or daily quota exhausted")))
                }
                VtStatus.INVALID_API_KEY -> {
                    Result.failure(ScanErrorException(ScanError.InvalidApiKey(providerId, "VirusTotal API key is invalid")))
                }
                else -> {
                    if (vtResult.errorMessage == VirusTotalService.NETWORK_ERROR_TAG) {
                        Result.failure(ScanErrorException(ScanError.NetworkError(providerId, message = "Network error during VirusTotal lookup")))
                    } else {
                        Result.failure(ScanErrorException(ScanError.ServerError(providerId, 500, vtResult.errorMessage.ifBlank { "VirusTotal lookup error" })))
                    }
                }
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            Result.failure(e)
        }
    }
    
    override fun scanApk(
        context: Context,
        uri: Uri,
        fileName: String,
        metadata: ScanApkMetadata,
        options: ScanOptions,
    ): Flow<ScanStep> = channelFlow {
        val sizeBytes = if (metadata.fileSizeBytes > 0) metadata.fileSizeBytes else queryFileSize(context, uri)
        if (sizeBytes > VirusTotalService.SIZE_LIMIT_LARGE) {
            send(ScanStep.Failed(ScanError.FileTooLarge(providerId, sizeBytes, VirusTotalService.SIZE_LIMIT_LARGE)))
            return@channelFlow
        }
        
        // Hash
        val sha256 = if (metadata.sha256.isNotBlank()) {
            metadata.sha256
        } else {
            send(ScanStep.Hashing(0))
        val hash: String? = try {
            contentAccessor?.sha256(context, uri)?.sha256
            ?: context.contentResolver.openInputStream(uri)?.use { service.computeSha256(it) }
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            null
        }
            if (hash.isNullOrBlank()) {
                send(ScanStep.Failed(ScanError.Generic(providerId, "Failed to compute SHA-256")))
                return@channelFlow
            }
            send(ScanStep.Hashing(100))
            hash
        }
        
        if (sha256.isBlank()) {
            send(ScanStep.Failed(ScanError.Generic(providerId, "Could not hash APK file")))
            return@channelFlow
        }
        
        if (!options.forceRecheck) {
            send(ScanStep.LookupCache(sha256))
            val checkResult = keyManager.checkFile(context, service, sha256)
            when (checkResult.status) {
                VtStatus.CLEAN, VtStatus.MALICIOUS, VtStatus.SUSPICIOUS -> {
                    send(ScanStep.Completed(toSecurityScanResult(checkResult, sha256)))
                    return@channelFlow
                }
                VtStatus.RATE_LIMITED -> {
                    send(ScanStep.Failed(ScanError.RateLimited(providerId, checkResult.errorMessage.toLongOrNull(), "VirusTotal rate limited")))
                    return@channelFlow
                }
                VtStatus.INVALID_API_KEY -> {
                    send(ScanStep.Failed(ScanError.InvalidApiKey(providerId, "VirusTotal API key invalid")))
                    return@channelFlow
                }
                VtStatus.NO_API_KEY -> {
                    send(ScanStep.Failed(ScanError.NoApiKey(providerId, "VirusTotal API key missing or quota exhausted")))
                    return@channelFlow
                }
                VtStatus.NOT_FOUND -> Unit
                else -> {
                    if (checkResult.errorMessage == VirusTotalService.NETWORK_ERROR_TAG) {
                        send(ScanStep.Failed(ScanError.NetworkError(providerId, message = "Network error during VirusTotal lookup")))
                        return@channelFlow
                    }
                }
            }
        }
        
        if (!options.allowUpload) {
            send(ScanStep.Failed(ScanError.NotFound(providerId, sha256)))
            return@channelFlow
        }
        
        // Upload from accessor stream, then tempFile fallback.
        val accessor = contentAccessor
        // Ktor multipart bridges InputStreams to ByteReadChannel; adapting libsu's remote
        // FileChannel through Channels.newInputStream can stall on restricted Android/data files.
        val uploadSource = ApkUploadSource.probe(
            accessor = accessor,
            context = context,
            uri = uri,
            tag = "VirusTotalScanner",
            allowChannel = false,
        ) {
            metadata.fileSizeBytes.takeIf { it > 0L } ?: sizeBytes
        }
        
        if (uploadSource != null && accessor != null) {
            val uploadLength = uploadSource.length
            try {
                send(ScanStep.Uploading(progressPercent = 0, bytesUploaded = 0L, totalBytes = uploadLength))
                val open: () -> InputStream? = { accessor.openStream(context, uri) }
                val result = keyManager.uploadAndPollStream(
                    context = context,
                    service = service,
                    sha256 = sha256,
                    length = uploadLength,
                    fileName = fileName,
                    open = open,
                    onUploadProgress = { pct ->
                        val sent = (uploadLength * pct / 100).coerceAtMost(uploadLength)
                        trySend(ScanStep.Uploading(progressPercent = pct, bytesUploaded = sent, totalBytes = uploadLength))
                    },
                    onQueued = { analysisId ->
                        trySend(ScanStep.Queued(queuePosition = null, message = "Queued", analysisId = analysisId))
                    },
                    onPollProgress = { status, analysisId ->
                        when (status) {
                            VtStatus.QUEUED -> trySend(ScanStep.Queued(queuePosition = null, message = "Queued", analysisId = analysisId))
                            VtStatus.ANALYZING -> trySend(ScanStep.Analyzing(progressPercent = null, stageDescription = "Engines running"))
                            else -> Unit
                        }
                    },
                )
                when (result.status) {
                    VtStatus.CLEAN, VtStatus.MALICIOUS, VtStatus.SUSPICIOUS ->
                    send(ScanStep.Completed(toSecurityScanResult(result, sha256)))
                    VtStatus.RATE_LIMITED ->
                    send(ScanStep.Failed(ScanError.RateLimited(providerId, result.errorMessage.toLongOrNull(), "VirusTotal rate limit exceeded")))
                    VtStatus.INVALID_API_KEY ->
                    send(ScanStep.Failed(ScanError.InvalidApiKey(providerId, "VirusTotal API key is invalid")))
                    VtStatus.NO_API_KEY ->
                    send(ScanStep.Failed(ScanError.NoApiKey(providerId, "VirusTotal API key not configured or quota exhausted")))
                    VtStatus.TOO_LARGE ->
                    send(ScanStep.Failed(ScanError.FileTooLarge(providerId, uploadLength, VirusTotalService.SIZE_LIMIT_LARGE)))
                    else ->
                    send(ScanStep.Failed(ScanError.ServerError(providerId, 500, result.errorMessage.ifBlank { "VirusTotal upload failed" })))
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                Timber.e(e, "VirusTotalScanner stream upload failed")
                send(ScanStep.Failed(ScanError.ServerError(providerId, 500, e.message ?: "Scan failed")))
            }
            return@channelFlow
        }
        
        // 兜底 tempFile
        val tempFile = createTempApkFile(context, uri, fileName, contentAccessor)
        if (tempFile == null || !tempFile.exists()) {
            send(ScanStep.Failed(ScanError.Generic(providerId, "Could not prepare file for upload")))
            return@channelFlow
        }
        
        try {
            send(ScanStep.Uploading(progressPercent = 0, bytesUploaded = 0L, totalBytes = tempFile.length()))
            val uploadAndPollResult = keyManager.uploadAndPoll(
                context = context,
                service = service,
                sha256 = sha256,
                file = tempFile,
                onUploadProgress = { pct ->
                    val sent = (tempFile.length() * pct / 100).coerceAtMost(tempFile.length())
                    trySend(ScanStep.Uploading(progressPercent = pct, bytesUploaded = sent, totalBytes = tempFile.length()))
                },
                onQueued = { analysisId ->
                    trySend(ScanStep.Queued(queuePosition = null, message = "Queued", analysisId = analysisId))
                },
                onPollProgress = { status, analysisId ->
                    when (status) {
                        VtStatus.QUEUED -> trySend(ScanStep.Queued(queuePosition = null, message = "Queued", analysisId = analysisId))
                        VtStatus.ANALYZING -> trySend(ScanStep.Analyzing(progressPercent = null, stageDescription = "Engines running"))
                        else -> Unit
                    }
                }
            )
            
            when (uploadAndPollResult.status) {
                VtStatus.CLEAN, VtStatus.MALICIOUS, VtStatus.SUSPICIOUS ->
                send(ScanStep.Completed(toSecurityScanResult(uploadAndPollResult, sha256)))
                VtStatus.RATE_LIMITED ->
                send(ScanStep.Failed(ScanError.RateLimited(providerId, uploadAndPollResult.errorMessage.toLongOrNull(), "VirusTotal rate limit exceeded during analysis")))
                VtStatus.INVALID_API_KEY ->
                send(ScanStep.Failed(ScanError.InvalidApiKey(providerId, "VirusTotal API key is invalid")))
                VtStatus.NO_API_KEY ->
                send(ScanStep.Failed(ScanError.NoApiKey(providerId, "VirusTotal API key not configured or quota exhausted")))
                VtStatus.TOO_LARGE ->
                send(ScanStep.Failed(ScanError.FileTooLarge(providerId, tempFile.length(), VirusTotalService.SIZE_LIMIT_LARGE)))
                else ->
                send(ScanStep.Failed(ScanError.ServerError(providerId, 500, uploadAndPollResult.errorMessage.ifBlank { "VirusTotal upload failed" })))
            }
        } finally {
            tempFile.delete()
        }
    }.flowOn(Dispatchers.IO)
    
    private fun queryFileSize(context: Context, uri: Uri): Long {
        return runCatching {
            context.contentResolver.openFileDescriptor(uri, "r")?.use { it.statSize }
        }.getOrNull() ?: 0L
    }
    
    private suspend fun createTempApkFile(
        context: Context,
        uri: Uri,
        fileName: String,
        contentAccessor: ApkContentAccessor? = null,
    ): File? = withContext(Dispatchers.IO) {
        runCatching {
            val ext = fileName.substringAfterLast('.', "apk").ifBlank { "apk" }
            val f = File(context.cacheDir, "vt_scan_${System.currentTimeMillis()}.$ext")
            // 兜底也先问 accessor：受限目录下 contentResolver 必然 EACCES
            val input = contentAccessor?.openStream(context, uri)
                ?: context.contentResolver.openInputStream(uri)
                ?: return@withContext null
            input.use { src -> f.outputStream().use { dst -> src.copyTo(dst) } }
            f
        }.getOrNull()
    }
    
    private fun toSecurityScanResult(vtResult: VtResult, sha256: String): SecurityScanResult {
        val verdict = when {
            vtResult.malicious > 0 -> ScannerVerdict.MALICIOUS
            vtResult.suspicious > 0 -> ScannerVerdict.SUSPICIOUS
            vtResult.status == VtStatus.CLEAN || vtResult.harmless > 0 -> ScannerVerdict.SAFE
            else -> ScannerVerdict.UNKNOWN
        }
        
        val detections = vtResult.engineResults.map {
            EngineDetection(engineName = it.engineName, category = it.category, result = it.result)
        }
        
        val findings = vtResult.engineResults
        .filter { it.category in setOf("malicious", "suspicious") }
        .map {
            ScannerFinding(
                scanner = "virustotal",
                ruleId = "vt_${it.engineName.lowercase()}",
                title = it.engineName,
                description = it.result ?: it.category,
                severity = if (it.category == "malicious") ScannerSeverity.HIGH else ScannerSeverity.MEDIUM,
            )
        }
        
        val total = vtResult.malicious + vtResult.suspicious + vtResult.harmless + vtResult.undetected
        
        return SecurityScanResult(
            providerId = ScannerProviderId.VIRUSTOTAL,
            sha256 = sha256,
            verdict = verdict,
            riskScore = if (vtResult.malicious > 0) 100 else if (vtResult.suspicious > 0) 50 else 0,
            findings = findings,
            engineDetections = detections,
            maliciousCount = vtResult.malicious,
            suspiciousCount = vtResult.suspicious,
            harmlessCount = vtResult.harmless,
            undetectedCount = vtResult.undetected,
            totalEngines = total.takeIf { it > 0 } ?: 70,
            permalink = if (sha256.isNotBlank()) "https://www.virustotal.com/gui/file/$sha256" else null,
            scannedAtMillis = System.currentTimeMillis(),
        )
    }
    
    class ScanErrorException(val error: ScanError) : Exception(error.message, error.cause)
}
