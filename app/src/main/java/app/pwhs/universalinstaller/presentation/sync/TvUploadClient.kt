package app.pwhs.universalinstaller.presentation.sync

import android.content.Context
import android.net.Uri
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.DataOutputStream
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.URL

/**
 * Streams selected files or installed APK payloads to a TV receiver using multipart/form-data.
 */
object TvUploadClient {

    sealed interface Result {
        data object Success : Result
        data class Failure(val message: String) : Result
    }

    suspend fun upload(
        context: Context,
        scanned: String,
        apk: Uri,
        fileName: String,
        onProgress: ((bytesUploaded: Long, totalBytes: Long, percent: Int) -> Unit)? = null,
    ): Result = withContext(Dispatchers.IO) {
        val resolver = context.contentResolver
        val size = runCatching {
            resolver.query(apk, arrayOf(android.provider.OpenableColumns.SIZE), null, null, null)?.use { cursor ->
                if (cursor.moveToFirst()) {
                    val idx = cursor.getColumnIndex(android.provider.OpenableColumns.SIZE)
                    if (idx != -1) cursor.getLong(idx) else null
                } else null
            }
        }.getOrNull() ?: runCatching {
            resolver.openAssetFileDescriptor(apk, "r")?.use { it.length }
        }.getOrNull()?.takeIf { it >= 0 } ?: -1L

        uploadStream(scanned, fileName, size, { resolver.openInputStream(apk) }, onProgress)
    }

    suspend fun uploadInstalled(
        scanned: String,
        payload: InstalledApkPayload,
        onProgress: ((bytesUploaded: Long, totalBytes: Long, percent: Int) -> Unit)? = null,
    ): Result = uploadStream(
        scanned = scanned,
        fileName = payload.fileName,
        size = payload.contentLength,
        openStream = payload::openStream,
        onProgress = onProgress,
    )

    private suspend fun uploadStream(
        scanned: String,
        fileName: String,
        size: Long,
        openStream: () -> InputStream?,
        onProgress: ((bytesUploaded: Long, totalBytes: Long, percent: Int) -> Unit)?,
    ): Result = withContext(Dispatchers.IO) {
        val parsed = runCatching { Uri.parse(scanned) }.getOrNull()
        val host = parsed?.host
        val port = parsed?.port?.takeIf { it > 0 }
        val token = parsed?.getQueryParameter("token").orEmpty()
        if (host == null || port == null) {
            return@withContext Result.Failure("Not a valid TV code")
        }

        val boundary = "----uitv${System.currentTimeMillis()}"
        val crlf = "\r\n"
        val preamble = buildString {
            append("--").append(boundary).append(crlf)
            append("Content-Disposition: form-data; name=\"apk\"; filename=\"")
                .append(fileName).append("\"").append(crlf)
            append("Content-Type: application/octet-stream").append(crlf).append(crlf)
        }.toByteArray(Charsets.UTF_8)
        val epilogue = "$crlf--$boundary--$crlf".toByteArray(Charsets.UTF_8)
        val totalLength = if (size >= 0) preamble.size.toLong() + size + epilogue.size else -1L
        val uploadUrl = if (token.isNotBlank()) {
            "http://$host:$port/upload?token=$token"
        } else {
            "http://$host:$port/upload"
        }

        try {
            val connection = (URL(uploadUrl).openConnection() as HttpURLConnection).apply {
                requestMethod = "POST"
                doOutput = true
                connectTimeout = 15_000
                readTimeout = 120_000
                setRequestProperty("Content-Type", "multipart/form-data; boundary=$boundary")
                if (totalLength >= 0) setFixedLengthStreamingMode(totalLength)
                else setChunkedStreamingMode(64 * 1024)
            }
            try {
                val input = openStream()
                    ?: return@withContext Result.Failure("Could not read the file")
                DataOutputStream(connection.outputStream).use { output ->
                    output.write(preamble)
                    input.use { source ->
                        val buffer = ByteArray(32 * 1024)
                        var copied = 0L
                        var lastProgressMs = 0L
                        while (true) {
                            val read = source.read(buffer)
                            if (read < 0) break
                            if (read == 0) continue
                            output.write(buffer, 0, read)
                            copied += read
                            val now = System.currentTimeMillis()
                            if (now - lastProgressMs > 100L || copied == size) {
                                lastProgressMs = now
                                val percent = if (size > 0) {
                                    ((copied * 100) / size).toInt().coerceIn(0, 100)
                                } else 0
                                onProgress?.invoke(copied, size, percent)
                            }
                        }
                    }
                    output.write(epilogue)
                    output.flush()
                }
                val code = connection.responseCode
                if (code in 200..299) Result.Success
                else Result.Failure("TV rejected upload (HTTP $code)")
            } finally {
                connection.disconnect()
            }
        } catch (t: Exception) {
            Result.Failure(t.message ?: "Upload failed")
        }
    }
}
