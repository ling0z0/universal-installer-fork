package app.pwhs.core.network

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.withContext
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody
import okio.BufferedSink
import timber.log.Timber
import java.io.EOFException
import java.io.File
import java.io.InputStream
import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.util.concurrent.TimeUnit
import kotlin.coroutines.coroutineContext

internal object BinaryUploadClient {
    private const val BUFFER_SIZE_BYTES = 128 * 1024
    private const val DEFAULT_CONTENT_TYPE = "application/vnd.android.package-archive"
    
    private val client: OkHttpClient by lazy {
        OkHttpClient.Builder()
        .connectTimeout(15, TimeUnit.SECONDS)
        .writeTimeout(5, TimeUnit.MINUTES)
        .readTimeout(60, TimeUnit.SECONDS)
        .callTimeout(0, TimeUnit.SECONDS)
        .build()
    }
    
    suspend fun putFile(
        uploadUrl: String,
        file: File,
        contentType: String = DEFAULT_CONTENT_TYPE,
        headers: Map<String, String> = emptyMap(),
        onProgress: (Int) -> Unit = {},
    ): Result<Unit> {
        val totalLength = file.length()
        var lastReportedPct = -1
        return putFileSlice(
            uploadUrl = uploadUrl,
            file = file,
            offset = 0L,
            length = totalLength,
            contentType = contentType,
            headers = headers,
            onBytesTransferred = { uploaded ->
                if (totalLength > 0L) {
                    val pct = ((uploaded * 100L) / totalLength).toInt().coerceIn(0, 100)
                    if (pct != lastReportedPct) {
                        lastReportedPct = pct
                        if (pct % 20 == 0 || pct == 1) {
                            Timber.d("BinaryUpload: progress=$pct% ($uploaded/${totalLength}B)")
                        }
                        onProgress(pct)
                    }
                }
            },
        ).map { }
    }
    
    suspend fun putFileSlice(
        uploadUrl: String,
        file: File,
        offset: Long,
        length: Long,
        contentType: String = DEFAULT_CONTENT_TYPE,
        headers: Map<String, String> = emptyMap(),
        onBytesTransferred: (Long) -> Unit = {},
    ): Result<String> = withContext(Dispatchers.IO) {
        runCatching {
            require(offset >= 0L) { "Upload slice offset must be >= 0 (was $offset)" }
            require(length >= 0L) { "Upload slice length must be >= 0 (was $length)" }
            val startMs = System.currentTimeMillis()
            Timber.d("BinaryUpload: starting PUT slice offset=$offset length=${length}B to ${uploadUrl.substringBefore('?')}")
            val mediaType = contentType.ifBlank { DEFAULT_CONTENT_TYPE }.toMediaType()
            val body = object : RequestBody() {
                override fun contentType() = mediaType
                override fun contentLength() = length
                override fun writeTo(sink: BufferedSink) {
                    if (length == 0L) {
                        onBytesTransferred(0L)
                        return
                    }
                    val buffer = ByteArray(BUFFER_SIZE_BYTES)
                    var remaining = length
                    var uploaded = 0L
                    RandomAccessFile(file, "r").use { raf ->
                        raf.seek(offset)
                        while (remaining > 0L) {
                            val toRead = minOf(buffer.size.toLong(), remaining).toInt()
                            val read = raf.read(buffer, 0, toRead)
                            if (read <= 0) {
                                throw EOFException("Unexpected EOF while streaming slice offset=$offset remaining=$remaining")
                            }
                            sink.write(buffer, 0, read)
                            remaining -= read
                            uploaded += read
                            onBytesTransferred(uploaded)
                        }
                    }
                }
            }
            val request = Request.Builder()
                .url(uploadUrl)
                .apply {
                    headers.forEach { (key, value) -> header(key, value) }
                }
                .put(body)
                .build()
            val call = client.newCall(request)
            val cancelHandle = coroutineContext[Job]?.invokeOnCompletion { cause ->
                if (cause != null) {
                    Timber.d("BinaryUpload: cancelled (${cause.javaClass.simpleName})")
                    call.cancel()
                }
            }
            try {
                call.execute().use { response ->
                    val elapsedMs = System.currentTimeMillis() - startMs
                    Timber.d("BinaryUpload: HTTP ${response.code} in ${elapsedMs}ms")
                    if (!response.isSuccessful) {
                        throw IllegalStateException("Binary upload failed with HTTP ${response.code}")
                    }
                    response.header("ETag")?.trim().orEmpty()
                }
            } finally {
                cancelHandle?.dispose()
            }
        }.onFailure { err ->
            Timber.w(err, "BinaryUpload: slice failed")
        }
    }
    
    /**
     * 零副本流式 PUT。每次 writeTo 时调用 [openStream] 拿新流，重试（OkHttp 内部不会重试 PUT）也安全。
     */
    suspend fun putStream(
        uploadUrl: String,
        length: Long,
        contentType: String = DEFAULT_CONTENT_TYPE,
        headers: Map<String, String> = emptyMap(),
        openStream: () -> InputStream?,
        onProgress: (Int) -> Unit = {},
    ): Result<Unit> = withContext(Dispatchers.IO) {
        runCatching {
            require(length >= 0L) { "Upload length must be >= 0 (was $length)" }
            val startMs = System.currentTimeMillis()
            Timber.d("BinaryUpload: starting PUT stream length=${length}B to ${uploadUrl.substringBefore('?')}")
            val mediaType = contentType.ifBlank { DEFAULT_CONTENT_TYPE }.toMediaType()
            val body = object : RequestBody() {
                override fun contentType() = mediaType
                override fun contentLength() = length
                override fun writeTo(sink: BufferedSink) {
                    if (length == 0L) {
                        onProgress(0)
                        return
                    }
                    val input = openStream()
                        ?: throw IllegalStateException("openStream() returned null — cannot upload stream")
                    var lastReportedPct = -1
                    input.use { stream ->
                        val buffer = ByteArray(BUFFER_SIZE_BYTES)
                        var uploaded = 0L
                        while (true) {
                            val read = stream.read(buffer)
                            if (read < 0) break
                            sink.write(buffer, 0, read)
                            uploaded += read
                            if (length > 0L) {
                                val pct = ((uploaded * 100L) / length).toInt().coerceIn(0, 100)
                                if (pct != lastReportedPct) {
                                    lastReportedPct = pct
                                    onProgress(pct)
                                }
                            }
                        }
                    }
                }
            }
            val request = Request.Builder().url(uploadUrl).put(body).build()
            val call = client.newCall(request)
            val cancelHandle = coroutineContext[Job]?.invokeOnCompletion { cause ->
                if (cause != null) {
                    Timber.d("BinaryUpload: stream cancelled (${cause.javaClass.simpleName})")
                    call.cancel()
                }
            }
            try {
                call.execute().use { response ->
                    val elapsedMs = System.currentTimeMillis() - startMs
                    Timber.d("BinaryUpload: stream HTTP ${response.code} in ${elapsedMs}ms")
                    if (!response.isSuccessful) {
                        throw IllegalStateException("Binary upload failed with HTTP ${response.code}")
                    }
                }
            } finally {
                cancelHandle?.dispose()
            }
        }.onFailure { err ->
            Timber.w(err, "BinaryUpload: stream failed")
        }.map { }
    }

    /**
     * 零副本 channel 式 PUT。每次 writeTo 时调用 [openChannel] 拿新 channel，
     * 因此重试（含 401 刷新、写超时）都安全。
     */
    suspend fun putChannel(
        uploadUrl: String,
        length: Long,
        contentType: String = DEFAULT_CONTENT_TYPE,
        openChannel: () -> FileChannel?,
        onProgress: (Int) -> Unit = {},
    ): Result<Unit> {
        var lastReportedPct = -1
        return putChannelSlice(
            uploadUrl = uploadUrl,
            offset = 0L,
            length = length,
            contentType = contentType,
            openChannel = openChannel,
            onBytesTransferred = { uploaded ->
                if (length > 0L) {
                    val pct = ((uploaded * 100L) / length).toInt().coerceIn(0, 100)
                    if (pct != lastReportedPct) {
                        lastReportedPct = pct
                        onProgress(pct)
                    }
                }
            },
        ).map { }
    }

    /**
     * channel 分片 PUT。`position(offset)` 直接定位，不需要先把前面的字节读掉，
     * 所以远程路径（拿不到 `RandomAccessFile`）也能做分片。
     */
    suspend fun putChannelSlice(
        uploadUrl: String,
        offset: Long,
        length: Long,
        contentType: String = DEFAULT_CONTENT_TYPE,
        openChannel: () -> FileChannel?,
        onBytesTransferred: (Long) -> Unit = {},
    ): Result<String> = withContext(Dispatchers.IO) {
        runCatching {
            require(offset >= 0L) { "Upload slice offset must be >= 0 (was $offset)" }
            require(length >= 0L) { "Upload slice length must be >= 0 (was $length)" }
            val startMs = System.currentTimeMillis()
            Timber.d(
                "BinaryUpload: starting PUT channel offset=$offset length=${length}B " +
                    "to ${uploadUrl.substringBefore('?')}",
            )
            val mediaType = contentType.ifBlank { DEFAULT_CONTENT_TYPE }.toMediaType()
            val body = object : RequestBody() {
                override fun contentType() = mediaType
                override fun contentLength() = length
                override fun writeTo(sink: BufferedSink) {
                    if (length == 0L) {
                        onBytesTransferred(0L)
                        return
                    }
                    val channel = openChannel()
                        ?: throw IllegalStateException("openChannel() returned null — cannot upload channel")
                    channel.use { ch ->
                        seekTo(ch, offset)
                        val bytes = ByteArray(BUFFER_SIZE_BYTES)
                        val buffer = ByteBuffer.wrap(bytes)
                        var remaining = length
                        var uploaded = 0L
                        while (remaining > 0L) {
                            val toRead = minOf(buffer.capacity().toLong(), remaining).toInt()
                            buffer.clear()
                            buffer.limit(toRead)
                            val read = ch.read(buffer)
                            if (read < 0) {
                                throw EOFException(
                                    "Unexpected EOF while streaming channel offset=$offset remaining=$remaining",
                                )
                            }
                            if (read == 0) {
                                Thread.yield()
                                continue
                            }
                            sink.write(bytes, 0, read)
                            remaining -= read
                            uploaded += read
                            onBytesTransferred(uploaded)
                        }
                    }
                }
            }
            val request = Request.Builder().url(uploadUrl).put(body).build()
            val call = client.newCall(request)
            val cancelHandle = coroutineContext[Job]?.invokeOnCompletion { cause ->
                if (cause != null) {
                    Timber.d("BinaryUpload: channel cancelled (${cause.javaClass.simpleName})")
                    call.cancel()
                }
            }
            try {
                call.execute().use { response ->
                    val elapsedMs = System.currentTimeMillis() - startMs
                    Timber.d("BinaryUpload: channel HTTP ${response.code} in ${elapsedMs}ms")
                    if (!response.isSuccessful) {
                        throw IllegalStateException("Binary upload failed with HTTP ${response.code}")
                    }
                    response.header("ETag")?.trim().orEmpty()
                }
            } finally {
                cancelHandle?.dispose()
            }
        }.onFailure { err ->
            Timber.w(err, "BinaryUpload: channel slice failed")
        }
    }

    /**
     * 定位到 [offset]。libsu 的远程 channel 支持 `position()`；
     * 万一某个实现不支持，再退化成读掉前面的字节（不常见，但不该让上传直接失败）。
     */
    private fun seekTo(channel: FileChannel, offset: Long) {
        if (offset <= 0L) return
        val positioned = runCatching { channel.position(offset) }.isSuccess
        if (positioned) return
        Timber.w("BinaryUpload: channel.position($offset) unsupported, falling back to skip-read")
        val scratch = ByteBuffer.allocate(BUFFER_SIZE_BYTES)
        var skipped = 0L
        while (skipped < offset) {
            val toRead = minOf(scratch.capacity().toLong(), offset - skipped).toInt()
            scratch.clear()
            scratch.limit(toRead)
            val read = channel.read(scratch)
            if (read < 0) throw EOFException("EOF while seeking to offset=$offset (skipped=$skipped)")
            if (read == 0) {
                Thread.yield()
                continue
            }
            skipped += read
        }
    }
}
