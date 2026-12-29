package app.pwhs.core.network

import app.pwhs.core.domain.model.FalsePositiveRequest
import app.pwhs.core.domain.model.FalsePositiveResponse
import app.pwhs.core.domain.model.FalsePositiveSampleUpload
import io.ktor.client.request.post
import io.ktor.http.isSuccess
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import timber.log.Timber
import java.io.File
import java.net.URI

private const val DEFAULT_APK_CONTENT_TYPE = "application/vnd.android.package-archive"

internal fun normalizeHex(raw: String, expectedLen: Int): String {
    val clean = raw.trim().replace(":", "").lowercase()
    if (clean.length != expectedLen) return ""
    return if (clean.all { it in '0'..'9' || it in 'a'..'f' }) clean else ""
}

internal fun buildFalsePositivePayload(request: FalsePositiveRequest): JSONObject = JSONObject().apply {
    put("sha256", request.sha256)
    val md5 = normalizeHex(request.md5, 32)
    if (md5.isNotEmpty()) put("md5", md5)
    if (request.packageName.isNotBlank()) put("package_name", request.packageName)
    if (request.appName.isNotBlank()) put("app_name", request.appName)
    put("reason", request.reason)
    if (request.contactEmail.isNotBlank()) put("contact_email", request.contactEmail)
    if (request.category.isNotBlank()) put("category", request.category)
    if (request.sourceUrl.isNotBlank()) put("source_url", request.sourceUrl)
    if (request.installSource.isNotBlank()) put("install_source", request.installSource)

    val certSha256 = normalizeHex(request.certSha256, 64)
    if (certSha256.isNotEmpty()) put("cert_sha256", certSha256)
    val certSha1 = normalizeHex(request.certSha1, 40)
    if (certSha1.isNotEmpty()) put("cert_sha1", certSha1)
    if (request.certSubject.isNotBlank()) put("cert_subject", request.certSubject.trim())

    if (request.versionName.isNotBlank()) put("version_name", request.versionName.trim())
    if (request.versionCode > 0L) put("version_code", request.versionCode)
    if (request.fileSize > 0L) put("file_size", request.fileSize)

    val verdict = request.verdict.trim().uppercase()
    if (verdict.isNotEmpty()) put("verdict", verdict)
    if (request.riskScore != null && request.riskScore >= 0) put("risk_score", request.riskScore)

    val rules = request.triggeredRules
        .map { it.trim() }
        .filter { it.isNotEmpty() }
        .distinct()
    if (rules.isNotEmpty()) {
        put("triggered_rules", JSONArray(rules))
    }
}

internal fun parseFalsePositiveResponse(json: JSONObject): FalsePositiveResponse {
    val sampleObj = json.optJSONObject("sample_upload")
    val sampleUpload = sampleObj?.let { obj ->
        val url = obj.optSafeString("url")
        if (url.isBlank()) {
            null
        } else {
            FalsePositiveSampleUpload(
                url = url,
                method = obj.optSafeString("method", "PUT"),
                contentType = obj.optSafeString("content_type", DEFAULT_APK_CONTENT_TYPE),
                expiresInSeconds = obj.optInt("expires_in_seconds", 900),
                maxBytes = obj.optLong("max_bytes", 0L),
                confirmUrl = obj.optSafeString("confirm_url"),
            )
        }
    }
    return FalsePositiveResponse(
        status = json.optSafeString("status"),
        message = json.optSafeString("message"),
        reportId = json.optSafeString("report_id"),
        sha256 = json.optSafeString("sha256"),
        needSampleUpload = json.optBoolean("need_sample_upload", false),
        sampleUpload = sampleUpload,
    )
}

internal fun isBackendDirectUrl(
    uploadUrl: String,
    baseUrl: String,
    fallbackBaseUrl: String,
): Boolean {
    val uploadHost = extractHost(uploadUrl) ?: return false
    val primaryHost = extractHost(baseUrl)
    val fallbackHost = extractHost(fallbackBaseUrl)
    return (primaryHost != null && uploadHost == primaryHost) ||
        (fallbackHost != null && uploadHost == fallbackHost)
}

private fun extractHost(url: String): String? = runCatching {
    URI(url.trim()).host?.trim()?.lowercase()?.takeIf { it.isNotEmpty() }
}.getOrNull()

internal suspend fun uploadFalsePositiveSampleWithHelper(
    httpHelper: VirusDetecHttpHelper,
    sampleUpload: FalsePositiveSampleUpload,
    reportId: String,
    file: File,
    language: String,
    onProgress: (Int) -> Unit = {},
    onConfirming: () -> Unit = {},
): Result<Unit> = putFalsePositiveSample(
    httpHelper = httpHelper,
    sampleUpload = sampleUpload,
    reportId = reportId,
    language = language,
    onConfirming = onConfirming,
    sizeCheck = {
        require(file.isFile && file.canRead()) { "Sample APK file is not readable" }
        if (sampleUpload.maxBytes > 0L && file.length() > sampleUpload.maxBytes) {
            error("APK sample exceeds max upload size (${sampleUpload.maxBytes} bytes)")
        }
        file.length()
    },
    put = { contentType, headers ->
        BinaryUploadClient.putFile(
            uploadUrl = sampleUpload.url,
            file = file,
            contentType = contentType,
            headers = headers,
            onProgress = onProgress,
        ).getOrThrow()
    },
)

/**
 * 零副本版本：受限目录（Android/data、/data/app）里的样本，这个 uid 打不开，
 * 也不允许为了上报往 cacheDir 复制一份。字节由调用方的 `openStream`（通常是
 * [app.pwhs.core.util.ApkContentAccessor] 的 root 通路）直接流进 PUT body。
 * 剩余流程（确认回调、直传/签名 URL 判断）与文件版本完全一致。
 */
internal suspend fun uploadFalsePositiveSampleStreamWithHelper(
    httpHelper: VirusDetecHttpHelper,
    sampleUpload: FalsePositiveSampleUpload,
    reportId: String,
    length: Long,
    openStream: () -> java.io.InputStream?,
    language: String,
    onProgress: (Int) -> Unit = {},
    onConfirming: () -> Unit = {},
): Result<Unit> = putFalsePositiveSample(
    httpHelper = httpHelper,
    sampleUpload = sampleUpload,
    reportId = reportId,
    language = language,
    onConfirming = onConfirming,
    sizeCheck = {
        require(length > 0L) { "Sample stream length must be > 0 (was $length)" }
        if (sampleUpload.maxBytes > 0L && length > sampleUpload.maxBytes) {
            error("APK sample exceeds max upload size (${sampleUpload.maxBytes} bytes)")
        }
        length
    },
    put = { contentType, headers ->
        BinaryUploadClient.putStream(
            uploadUrl = sampleUpload.url,
            length = length,
            contentType = contentType,
            headers = headers,
            openStream = openStream,
            onProgress = onProgress,
        ).getOrThrow()
    },
)

/**
 * 两种来源共用的骨架：校验 → PUT 样本 → 通知后端确认。
 * [sizeCheck] 负责各自的来源校验并返回字节数（仅用于日志），[put] 负责真正写 body。
 */
private suspend fun putFalsePositiveSample(
    httpHelper: VirusDetecHttpHelper,
    sampleUpload: FalsePositiveSampleUpload,
    reportId: String,
    language: String,
    onConfirming: () -> Unit,
    sizeCheck: () -> Long,
    put: suspend (contentType: String, headers: Map<String, String>) -> Unit,
): Result<Unit> = withContext(Dispatchers.IO) {
    runCatching {
        require(sampleUpload.url.isNotBlank()) { "Missing sample upload URL" }
        val size = sizeCheck()
        Timber.d("FalsePositive sample upload: size=${size}B report=$reportId")

        val isDirect = isBackendDirectUrl(
            uploadUrl = sampleUpload.url,
            baseUrl = httpHelper.baseUrl,
            fallbackBaseUrl = httpHelper.fallbackBaseUrl,
        )
        val putHeaders = if (isDirect) {
            httpHelper.buildCommonHeadersMap(language)
        } else {
            emptyMap()
        }

        put(sampleUpload.contentType.ifBlank { DEFAULT_APK_CONTENT_TYPE }, putHeaders)

        onConfirming()

        val primaryBase = httpHelper.baseUrl.trimEnd('/')
        val fallbackBase = httpHelper.fallbackBaseUrl.trimEnd('/')
        val confirmUrl = sampleUpload.confirmUrl.trim().takeIf { it.isNotBlank() }
            ?: "$primaryBase/api/v1/reports/false-positive/$reportId/sample-uploaded"

        val response = try {
            httpHelper.client.post(confirmUrl) {
                httpHelper.attachCommonHeaders(this, language, includeJsonContentType = false)
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            if (fallbackBase != primaryBase && confirmUrl.startsWith(primaryBase)) {
                val fallbackConfirmUrl = fallbackBase + confirmUrl.removePrefix(primaryBase)
                Timber.w(e, "Confirm upload to primary failed, retrying fallback: $fallbackConfirmUrl")
                httpHelper.client.post(fallbackConfirmUrl) {
                    httpHelper.attachCommonHeaders(this, language, includeJsonContentType = false)
                }
            } else {
                throw e
            }
        }

        if (!response.status.isSuccess()) {
            httpHelper.handleApiError(response)
        }
    }
}
