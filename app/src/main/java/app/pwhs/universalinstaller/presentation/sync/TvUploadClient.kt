package app.pwhs.universalinstaller.presentation.sync

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.net.Uri
import app.pwhs.core.util.ApkContentAccessor
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import java.io.DataOutputStream
import java.io.FilterOutputStream
import java.io.OutputStream
import java.net.HttpURLConnection
import java.net.URL
import java.util.zip.CRC32
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlin.coroutines.coroutineContext

/**
 * Uploads APK content to a TV's receiver server without buffering whole packages in memory or on disk.
 */
object TvUploadClient {

    sealed interface Result {
        data object Success : Result
        data object Cancelled : Result
        data class Failure(val message: String) : Result
    }

    private data class ApkSource(val path: String, val size: Long, val crc32: Long = 0L) {
        val uri: Uri get() = Uri.fromFile(java.io.File(path))
    }

    /**
     * @param scanned the exact string from the TV QR, e.g. `http://192.168.1.5:8787/?token=ab12`.
     */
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

        uploadPayload(
            scanned = scanned,
            fileName = fileName,
            payloadSize = size,
            contentLengthKnown = size >= 0L,
            onProgress = onProgress,
        ) { output, report ->
            val input = resolver.openInputStream(apk) ?: error("Could not read the selected file")
            input.use { copyWithProgress(it, output, size, 0L, report) }
        }
    }

    /**
     * Streams an installed app directly from its package APK paths. Split packages are packaged as
     * an APKS zip while being uploaded; no extracted APK or archive is written to app storage.
     */
    suspend fun uploadInstalledPackage(
        context: Context,
        scanned: String,
        packageName: String,
        appLabel: String,
        contentAccessor: ApkContentAccessor,
        onProgress: ((bytesUploaded: Long, totalBytes: Long, percent: Int) -> Unit)? = null,
    ): Result = withContext(Dispatchers.IO) {
        try {
            val pm = context.packageManager
            val appInfo = getApplicationInfo(pm, packageName)
            val paths = listOfNotNull(appInfo.sourceDir) + appInfo.splitSourceDirs.orEmpty()
            if (paths.isEmpty() || paths.any(String::isBlank)) {
                return@withContext Result.Failure("Installed APK paths are unavailable")
            }

            val sources = paths.map { path ->
                val uri = Uri.fromFile(java.io.File(path))
                val size = contentAccessor.length(context, uri, path)
                    .takeIf { it > 0L }
                    ?: java.io.File(path).length().takeIf { it > 0L }
                    ?: return@withContext Result.Failure("Could not determine APK size: $path")
                ApkSource(path, size)
            }
            val totalSize = sources.sumOf { it.size }
            val entryNames = sources.mapIndexed { index, source ->
                if (index == 0) "base.apk" else java.io.File(source.path).name
            }
            val packagedSources = if (sources.size == 1) {
                sources
            } else {
                sources.map { source ->
                    val (size, crc32) = checksum(context, contentAccessor, source)
                    if (size != source.size) {
                        error("Installed APK changed while preparing transfer: ${source.path}")
                    }
                    source.copy(crc32 = crc32)
                }
            }
            val zipSize = if (sources.size == 1) {
                totalSize
            } else {
                storedZipSize(packagedSources, entryNames)
            }
            if (zipSize > 0xFFFF_FFFFL) {
                return@withContext Result.Failure("Installed package is too large to send as an APKS archive")
            }
            val versionName = getVersionName(pm, packageName)
            val baseName = listOf(appLabel, versionName)
                .filter { it.isNotBlank() }
                .joinToString("-")
                .replace(Regex("[\\\\/:*?\"<>|\\p{Cntrl}]"), "_")
                .trim()
                .ifBlank { packageName }
            val extension = if (sources.size == 1) "apk" else "apks"
            val fileName = "$baseName.$extension"

            uploadPayload(
                scanned = scanned,
                fileName = fileName,
                payloadSize = zipSize,
                contentLengthKnown = true,
                onProgress = onProgress,
            ) { output, report ->
                if (sources.size == 1) {
                    val source = packagedSources.single()
                    val input = contentAccessor.openStream(context, source.uri, source.path)
                        ?: error("Could not read installed APK: ${source.path}")
                    input.use { copyWithProgress(it, output, totalSize, 0L, report) }
                } else {
                    val zip = ZipOutputStream(NonClosingOutputStream(output))
                    try {
                        var copied = 0L
                        packagedSources.forEachIndexed { index, source ->
                            val entry = ZipEntry(entryNames[index]).apply {
                                method = ZipEntry.STORED
                                size = source.size
                                compressedSize = source.size
                                crc = source.crc32
                            }
                            zip.putNextEntry(entry)
                            val input = contentAccessor.openStream(context, source.uri, source.path)
                                ?: error("Could not read installed APK: ${source.path}")
                            input.use {
                                copied = copyWithProgress(it, zip, totalSize, copied, report)
                            }
                            zip.closeEntry()
                        }
                        zip.finish()
                    } finally {
                        zip.close()
                    }
                }
            }
        } catch (cancelled: CancellationException) {
            Result.Cancelled
        } catch (e: Exception) {
            Result.Failure(e.message ?: "Could not read installed package")
        }
    }

    private suspend fun checksum(
        context: Context,
        contentAccessor: ApkContentAccessor,
        source: ApkSource,
    ): Pair<Long, Long> {
        val input = contentAccessor.openStream(context, source.uri, source.path)
            ?: error("Could not read installed APK: ${source.path}")
        val crc = CRC32()
        var size = 0L
        val buffer = ByteArray(32 * 1024)
        input.use {
            while (true) {
                coroutineContext.ensureActive()
                val read = it.read(buffer)
                if (read < 0) break
                crc.update(buffer, 0, read)
                size += read
            }
        }
        return size to crc.value
    }

    private fun storedZipSize(sources: List<ApkSource>, entryNames: List<String>): Long =
        sources.indices.fold(22L) { total, index ->
            val nameLength = entryNames[index].toByteArray(Charsets.UTF_8).size.toLong()
            total + 30L + nameLength + sources[index].size + 46L + nameLength
        }

    private suspend fun uploadPayload(
        scanned: String,
        fileName: String,
        payloadSize: Long,
        contentLengthKnown: Boolean,
        onProgress: ((Long, Long, Int) -> Unit)?,
        writePayload: suspend (DataOutputStream, (Long, Long) -> Unit) -> Unit,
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
            append("Content-Disposition: form-data; name=\"apk\"; filename=\"").append(fileName).append("\"").append(crlf)
            append("Content-Type: application/octet-stream").append(crlf).append(crlf)
        }.toByteArray(Charsets.UTF_8)
        val epilogue = "$crlf--$boundary--$crlf".toByteArray(Charsets.UTF_8)
        val totalLength = if (contentLengthKnown && payloadSize >= 0L) {
            preamble.size.toLong() + payloadSize + epilogue.size
        } else {
            -1L
        }

        val uploadUrl = if (token.isNotBlank()) {
            "http://$host:$port/upload?token=$token"
        } else {
            "http://$host:$port/upload"
        }
        var connection: HttpURLConnection? = null
        try {
            connection = (URL(uploadUrl).openConnection() as HttpURLConnection).apply {
                requestMethod = "POST"
                doOutput = true
                connectTimeout = 15_000
                readTimeout = 120_000
                setRequestProperty("Content-Type", "multipart/form-data; boundary=$boundary")
                if (totalLength >= 0L) {
                    setFixedLengthStreamingMode(totalLength)
                } else {
                    setChunkedStreamingMode(64 * 1024)
                }
            }

            DataOutputStream(connection.outputStream).use { output ->
                output.write(preamble)
                writePayload(output) { copied, total ->
                    val percent = if (total > 0L) ((copied * 100) / total).toInt().coerceIn(0, 100) else 0
                    onProgress?.invoke(copied, total, percent)
                }
                output.write(epilogue)
                output.flush()
            }

            val responseCode = connection.responseCode
            if (responseCode in 200..299) Result.Success
            else Result.Failure("TV rejected upload (HTTP $responseCode)")
        } catch (cancelled: CancellationException) {
            Result.Cancelled
        } catch (e: Exception) {
            Result.Failure(e.message ?: "Upload failed")
        } finally {
            connection?.disconnect()
        }
    }

    private suspend fun copyWithProgress(
        input: java.io.InputStream,
        output: OutputStream,
        total: Long,
        startBytes: Long,
        report: (Long, Long) -> Unit,
    ): Long {
        val buffer = ByteArray(32 * 1024)
        var copied = startBytes
        while (true) {
            coroutineContext.ensureActive()
            val read = input.read(buffer)
            if (read < 0) break
            output.write(buffer, 0, read)
            copied += read
            report(copied, total)
        }
        return copied
    }

    private fun getApplicationInfo(pm: PackageManager, packageName: String): ApplicationInfo =
        if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.TIRAMISU) {
            pm.getApplicationInfo(packageName, PackageManager.ApplicationInfoFlags.of(0))
        } else {
            @Suppress("DEPRECATION")
            pm.getApplicationInfo(packageName, 0)
        }

    private fun getVersionName(pm: PackageManager, packageName: String): String =
        if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.TIRAMISU) {
            pm.getPackageInfo(packageName, PackageManager.PackageInfoFlags.of(0)).versionName.orEmpty()
        } else {
            @Suppress("DEPRECATION")
            pm.getPackageInfo(packageName, 0).versionName.orEmpty()
        }

    private class NonClosingOutputStream(output: OutputStream) : FilterOutputStream(output) {
        override fun close() = flush()
    }
}
