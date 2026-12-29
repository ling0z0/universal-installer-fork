package app.pwhs.universalinstaller.presentation.install.dialog

import android.content.ContentResolver
import android.content.Context
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.provider.OpenableColumns
import app.pwhs.core.domain.model.FalsePositiveRequest
import app.pwhs.core.domain.model.FalsePositiveResponse
import app.pwhs.core.domain.model.FalsePositiveSampleUpload
import app.pwhs.core.network.VirusDetecService
import app.pwhs.core.util.ApkContentAccessor
import app.pwhs.universalinstaller.presentation.install.util.InstallVirusTotalHelper
import app.pwhs.universalinstaller.util.SignatureCheck
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.koin.core.context.GlobalContext
import timber.log.Timber
import java.io.File
import java.security.MessageDigest

data class FalsePositiveReportContext(
    val md5: String = "",
    val certSha256: String = "",
    val certSha1: String = "",
    val certSubject: String = "",
    val versionName: String = "",
    val versionCode: Long = 0L,
    val fileSize: Long = 0L,
    val verdict: String = "",
    val riskScore: Int? = null,
    val triggeredRules: List<String> = emptyList(),
    val sampleUri: Uri? = null,
    val sampleFilePath: String? = null,
)

sealed interface FpSubmitStage {
    data object Idle : FpSubmitStage
    data object Submitting : FpSubmitStage
    data class UploadingSample(val progressPercent: Int) : FpSubmitStage
    data object ConfirmingSample : FpSubmitStage
}

private data class ResolvedSampleSource(
    val directFile: File?,
    val sampleUri: Uri?,
)

private data class EnrichedMetadata(
    val md5: String,
    val certSha256: String,
    val certSha1: String,
    val certSubject: String,
    val fileSize: Long,
    val sampleSource: ResolvedSampleSource,
)

internal data class ResolvedFalsePositivePreview(
    val sha256: String,
    val md5: String,
    val packageName: String,
    val appName: String,
    val certSha256: String,
    val certSha1: String,
    val certSubject: String,
    val versionName: String,
    val versionCode: Long,
    val fileSize: Long,
    val installSource: String,
    val verdict: String,
    val riskScore: Int?,
    val triggeredRules: List<String>,
    val hasReadableSample: Boolean,
)

internal suspend fun resolveFalsePositivePreview(
    context: Context,
    sha256: String,
    packageName: String,
    appName: String,
    installSource: String,
    reportContext: FalsePositiveReportContext,
): ResolvedFalsePositivePreview = withContext(Dispatchers.IO) {
    val enriched = enrichMetadata(
        context = context,
        sha256 = sha256,
        packageName = packageName,
        reportContext = reportContext,
    )
    ResolvedFalsePositivePreview(
        sha256 = sha256,
        md5 = enriched.md5,
        packageName = packageName,
        appName = appName,
        certSha256 = enriched.certSha256,
        certSha1 = enriched.certSha1,
        certSubject = enriched.certSubject,
        versionName = reportContext.versionName,
        versionCode = reportContext.versionCode,
        fileSize = enriched.fileSize,
        installSource = installSource,
        verdict = reportContext.verdict,
        riskScore = reportContext.riskScore,
        triggeredRules = reportContext.triggeredRules
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .distinct(),
        hasReadableSample = enriched.sampleSource.directFile != null ||
            enriched.sampleSource.sampleUri != null,
    )
}

internal suspend fun submitFalsePositiveWithOptionalSample(
    context: Context,
    virusDetecService: VirusDetecService,
    sha256: String,
    packageName: String,
    appName: String,
    reason: String,
    contactEmail: String,
    category: String,
    sourceUrl: String,
    installSource: String,
    reportContext: FalsePositiveReportContext,
    allowSampleUpload: Boolean = true,
    onStageChange: (FpSubmitStage) -> Unit,
): Result<FalsePositiveResponse> {
    onStageChange(FpSubmitStage.Submitting)

    val enriched = withContext(Dispatchers.IO) {
        enrichMetadata(
            context = context,
            sha256 = sha256,
            packageName = packageName,
            reportContext = reportContext,
        )
    }

    val request = FalsePositiveRequest(
        sha256 = sha256,
        md5 = enriched.md5,
        packageName = packageName,
        appName = appName,
        reason = reason,
        contactEmail = contactEmail,
        category = category,
        sourceUrl = sourceUrl,
        installSource = installSource,
        certSha256 = enriched.certSha256,
        certSha1 = enriched.certSha1,
        certSubject = enriched.certSubject,
        versionName = reportContext.versionName,
        versionCode = reportContext.versionCode,
        fileSize = enriched.fileSize,
        verdict = reportContext.verdict,
        riskScore = reportContext.riskScore,
        triggeredRules = reportContext.triggeredRules,
    )

    val submitResult = virusDetecService.submitFalsePositive(request)
    val response = submitResult.getOrElse { err ->
        return Result.failure(err)
    }

    val sampleUpload = response.sampleUpload
    if (allowSampleUpload && response.needSampleUpload && sampleUpload != null && sampleUpload.url.isNotBlank()) {
        try {
            uploadSampleBestEffort(
                context = context,
                virusDetecService = virusDetecService,
                sha256 = sha256,
                reportId = response.reportId,
                sampleUpload = sampleUpload,
                source = enriched.sampleSource,
                onStageChange = onStageChange,
            )
        } catch (ce: CancellationException) {
            throw ce
        } catch (t: Throwable) {
            // Report itself already succeeded on backend; never show a failure banner.
            Timber.w(t, "FP sample upload skipped/failed after report ${response.reportId} succeeded")
        }
    }

    return Result.success(response)
}

private fun enrichMetadata(
    context: Context,
    sha256: String,
    packageName: String,
    reportContext: FalsePositiveReportContext,
): EnrichedMetadata {
    val sampleSource = resolveSampleSource(context, packageName, reportContext)
    val directFile = sampleSource.directFile
    val sampleUri = sampleSource.sampleUri

    var certSha256 = reportContext.certSha256.trim()
    var certSha1 = reportContext.certSha1.trim()
    var certSubject = reportContext.certSubject.trim()

    if (certSha256.isBlank() || certSha1.isBlank() || certSubject.isBlank()) {
        val certInfo = when {
            reportContext.sampleFilePath != null && directFile != null -> {
                val archive = runCatching {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                        context.packageManager.getPackageArchiveInfo(
                            directFile.absolutePath,
                            PackageManager.PackageInfoFlags.of(SignatureCheck.archiveFlag.toLong()),
                        )
                    } else {
                        @Suppress("DEPRECATION")
                        context.packageManager.getPackageArchiveInfo(
                            directFile.absolutePath,
                            SignatureCheck.archiveFlag,
                        )
                    }
                }.getOrNull()
                SignatureCheck.extractCertInfo(archive)
            }
            reportContext.sampleFilePath == null && reportContext.sampleUri == null && packageName.isNotBlank() -> {
                SignatureCheck.extractInstalledCertInfo(context, packageName)
            }
            else -> null
        }
        if (certInfo != null) {
            if (certSha256.isBlank()) certSha256 = certInfo.sha256
            if (certSha1.isBlank()) certSha1 = certInfo.sha1
            if (certSubject.isBlank()) certSubject = certInfo.subject
        }
    }

    val normalizedTargetSha = sha256.trim().lowercase()
    var md5 = reportContext.md5.trim().lowercase()
    if (md5.isBlank()) {
        md5 = InstallVirusTotalHelper.cachedMd5(normalizedTargetSha)
    }
    if (md5.isBlank() && directFile != null && directFile.length() in 1L..(200L * 1024L * 1024L)) {
        val hashes = computeFileHashes(directFile)
        if (hashes != null && hashes.first == normalizedTargetSha) {
            md5 = hashes.second
            InstallVirusTotalHelper.cacheMd5(hashes.first, hashes.second)
        }
    }

    val fileSize = when {
        reportContext.fileSize > 0L -> reportContext.fileSize
        directFile != null -> directFile.length()
        sampleUri != null -> queryUriSize(context, sampleUri)
        else -> 0L
    }

    return EnrichedMetadata(
        md5 = md5,
        certSha256 = certSha256,
        certSha1 = certSha1,
        certSubject = certSubject,
        fileSize = fileSize,
        sampleSource = sampleSource,
    )
}

private fun resolveSampleSource(
    context: Context,
    packageName: String,
    reportContext: FalsePositiveReportContext,
): ResolvedSampleSource {
    val explicitFile = reportContext.sampleFilePath
        ?.takeIf { it.isNotBlank() }
        ?.let(::File)
        ?.takeIf { it.isFile && it.canRead() }
    if (explicitFile != null) {
        return ResolvedSampleSource(directFile = explicitFile, sampleUri = reportContext.sampleUri)
    }

    val uri = reportContext.sampleUri
    if (uri != null) {
        val uriFile = if (uri.scheme == ContentResolver.SCHEME_FILE) {
            uri.path?.let(::File)?.takeIf { it.isFile && it.canRead() }
        } else {
            null
        }
        return ResolvedSampleSource(directFile = uriFile, sampleUri = uri)
    }

    val installedFile = if (packageName.isNotBlank()) {
        runCatching {
            val sourceDir = context.packageManager.getApplicationInfo(packageName, 0).sourceDir
            sourceDir?.takeIf { it.isNotBlank() }?.let(::File)?.takeIf { it.isFile && it.canRead() }
        }.getOrNull()
    } else {
        null
    }
    return ResolvedSampleSource(directFile = installedFile, sampleUri = null)
}

private suspend fun uploadSampleBestEffort(
    context: Context,
    virusDetecService: VirusDetecService,
    sha256: String,
    reportId: String,
    sampleUpload: FalsePositiveSampleUpload,
    source: ResolvedSampleSource,
    onStageChange: (FpSubmitStage) -> Unit,
) {
    val targetSha = sha256.trim().lowercase()
    val maxBytes = sampleUpload.maxBytes

    // 1) 有可读的真实文件：直接上传原文件，不复制。
    val direct = source.directFile
    if (direct != null && direct.isFile && direct.canRead()) {
        val len = withContext(Dispatchers.IO) { direct.length() }
        if (len <= 0L || (maxBytes > 0L && len > maxBytes)) {
            Timber.d("FP sample upload skipped: direct file size=$len exceeds max=$maxBytes")
            return
        }
        val computed = withContext(Dispatchers.IO) { computeFileHashes(direct) }
        if (computed == null || computed.first != targetSha) {
            Timber.w("FP sample upload skipped: SHA-256 mismatch for direct file")
            return
        }
        onStageChange(FpSubmitStage.UploadingSample(0))
        virusDetecService.uploadFalsePositiveSample(
            sampleUpload = sampleUpload,
            reportId = reportId,
            file = direct,
            onProgress = { pct -> onStageChange(FpSubmitStage.UploadingSample(pct)) },
            onConfirming = { onStageChange(FpSubmitStage.ConfirmingSample) },
        ).onFailure { err ->
            Timber.w(err, "FP sample upload/confirm failed for report $reportId")
        }
        return
    }

    // 2) 受限目录（别的应用的 Android/data、/data/app）或只有 content:// 的来源：
    //    经 accessor 的 root 通路流式上传，**不再**往 cacheDir 复制 fp_sample_*.apk。
    //    长度与哈希同样由 accessor 提供（root 下是 stat / sha256sum，不落盘）。
    val uri = source.sampleUri ?: run {
        Timber.d("FP sample upload skipped: no readable file and no URI")
        return
    }
    val accessor = runCatching { GlobalContext.get().get<ApkContentAccessor>() }.getOrNull() ?: run {
        Timber.w("FP sample upload skipped: no ApkContentAccessor")
        return
    }

    val length = withContext(Dispatchers.IO) { accessor.length(context, uri) }
    if (length <= 0L) {
        Timber.d("FP sample upload skipped: accessor length unavailable uri=$uri")
        return
    }
    if (maxBytes > 0L && length > maxBytes) {
        Timber.d("FP sample upload skipped: stream size=$length exceeds max=$maxBytes")
        return
    }
    val actualSha = withContext(Dispatchers.IO) { accessor.sha256(context, uri)?.sha256 }
    if (actualSha == null || actualSha != targetSha) {
        Timber.w("FP sample upload skipped: stream SHA-256 mismatch uri=$uri")
        return
    }

    onStageChange(FpSubmitStage.UploadingSample(0))
    virusDetecService.uploadFalsePositiveSampleStream(
        sampleUpload = sampleUpload,
        reportId = reportId,
        length = length,
        openStream = { accessor.openStream(context, uri) },
        onProgress = { pct -> onStageChange(FpSubmitStage.UploadingSample(pct)) },
        onConfirming = { onStageChange(FpSubmitStage.ConfirmingSample) },
    ).onFailure { err ->
        Timber.w(err, "FP stream sample upload/confirm failed for report $reportId")
    }
}

private fun computeFileHashes(file: File): Pair<String, String>? = runCatching {
    val shaDigest = MessageDigest.getInstance("SHA-256")
    val md5Digest = MessageDigest.getInstance("MD5")
    val buffer = ByteArray(16 * 1024)
    file.inputStream().use { input ->
        var read = input.read(buffer)
        while (read >= 0) {
            shaDigest.update(buffer, 0, read)
            md5Digest.update(buffer, 0, read)
            read = input.read(buffer)
        }
    }
    val sha = shaDigest.digest().joinToString("") { "%02x".format(it) }
    val md5 = md5Digest.digest().joinToString("") { "%02x".format(it) }
    sha to md5
}.getOrNull()

private fun queryUriSize(context: Context, uri: Uri): Long = runCatching {
    context.contentResolver.query(uri, arrayOf(OpenableColumns.SIZE), null, null, null)?.use { c ->
        if (c.moveToFirst()) {
            val idx = c.getColumnIndex(OpenableColumns.SIZE)
            if (idx >= 0 && !c.isNull(idx)) c.getLong(idx) else 0L
        } else {
            0L
        }
    } ?: 0L
}.getOrDefault(0L)
