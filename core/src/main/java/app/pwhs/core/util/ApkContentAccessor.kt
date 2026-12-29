package app.pwhs.core.util

import android.content.Context
import android.net.Uri
import timber.log.Timber
import java.io.InputStream
import java.nio.ByteBuffer
import java.nio.channels.FileChannel

/** 一次哈希探测的结果：哈希值 + 命中的真实路径（可为 null，仅 content:// 时）。 */
data class ApkHashResult(
    val sha256: String,
    val realPath: String?,
)

/**
 * 文件（或 ZIP 条目解压后）末尾的一段字节窗口，用来零拷贝地摸到 ZIP 尾部结构：
 * EOCD → 中央目录 → APK Signing Block 全在文件末尾。
 *
 * [bytes] 是末尾的连续字节，[totalSize] 是完整长度，因此 `bytes[0]` 的绝对偏移是
 * `totalSize - bytes.size`（见 [startOffset]）。对 ZIP 条目而言 [totalSize] 是**解压后**长度，
 * 因为签名块与 EOCD 的偏移都是相对条目起点算的。
 */
class ApkTailWindow(
    val bytes: ByteArray,
    val totalSize: Long,
) {
    val startOffset: Long get() = totalSize - bytes.size.toLong()
}

/**
 * APK 内容访问抽象：hash / 流 / channel / 长度，全部零副本。
 * core 不依赖 libsu，具体实现由 app 侧注入（LibsuApkContentAccessor）。
 */
interface ApkContentAccessor {

    /**
     * 计算 APK 完整 SHA-256（64 位小写十六进制）。
     * 拿不到时返回 null。
     */
    fun sha256(context: Context, uri: Uri): ApkHashResult?

    /**
     * 打开可顺序读的流，供 uploadBinaryStream 等消费。
     * 每次调用返回新流（可重试），拿不到时返回 null。
     * @param preferPath sha256() 返回的 realPath，可省一次解析/探测
     */
    fun openStream(context: Context, uri: Uri, preferPath: String? = null): InputStream?

    /**
     * 打开可随机读的 channel，供上传（含分片）消费。
     *
     * 相比 [openStream] 多出 `position()` / `size()`：上传可以用真实偏移做分片、
     * 重试时直接 seek，不必重新读掉前面的字节。[openStream] 保留给必须用
     * `InputStream` 的消费者（`ZipInputStream` / `JarFile` 解析）。
     *
     * 每次调用返回新 channel，调用方负责 close；拿不到时返回 null。
     */
    fun openChannel(context: Context, uri: Uri, preferPath: String? = null): FileChannel?

    /**
     * 取文件准确长度；拿不到时返回 0（调用方须自行判断失败）。
     */
    fun length(context: Context, uri: Uri, preferPath: String? = null): Long

    /**
     * 读 [uri] 末尾最多 [maxBytes] 字节，供 ZIP 尾部结构解析使用。
     *
     * 默认实现优先 [openChannel]：真随机读，只读这一段，不扫前文；拿不到 channel 时退到
     * [openStream] 顺序读完并只保留尾部。两条都不落盘。
     */
    fun readTail(
        context: Context,
        uri: Uri,
        maxBytes: Int,
        preferPath: String? = null,
    ): ApkTailWindow? {
        if (maxBytes <= 0) return null
        runCatching { readTailViaChannel(this, context, uri, maxBytes, preferPath) }
            .getOrNull()?.let { return it }
        return runCatching { readTailViaStream(this, context, uri, maxBytes, preferPath) }.getOrNull()
    }

    /**
     * 读 ZIP 容器里某个条目（base / split APK）末尾最多 [maxBytes] 字节。
     *
     * 默认实现只能顺序读容器并跳过前面的条目；具体实现可以覆盖成随机读——解析中央目录后
     * 直接 seek 到条目数据区尾部（app 侧的 libsu 实现就是这么做的）。
     */
    fun readEntryTail(
        context: Context,
        container: Uri,
        entryName: String,
        entrySize: Long,
        maxBytes: Int,
    ): ApkTailWindow? {
        if (maxBytes <= 0 || entryName.isBlank()) return null
        return runCatching {
            val input = openStream(context, container) ?: return@runCatching null
            input.use {
                val zip = java.util.zip.ZipInputStream(it)
                val wanted = entryName.substringAfterLast('/')
                var entry = zip.nextEntry
                while (entry != null) {
                    if (entry.name == entryName || entry.name.substringAfterLast('/') == wanted) break
                    zip.closeEntry()
                    entry = zip.nextEntry
                }
                if (entry == null) null else readTailWindowFromStream(zip, maxBytes)
            }
        }.getOrNull()
    }

    /**
     * 读 ZIP 容器里某个条目内部的一段字节，[offsetInEntry] 相对该条目数据区起点。
     *
     * 只有"容器里的条目本身是 STORED、且实现能做随机读"时才有意义（.xapk/.apkm 里的
     * base.apk 就是这种），默认返回 null，调用方回退顺序读。zip 内部条目自己的压缩
     * （DEFLATED 的 res 下 png）由调用方用 Inflater 处理，这里只负责取原始字节。
     */
    fun readEntryRange(
        context: Context,
        container: Uri,
        entryName: String,
        offsetInEntry: Long,
        length: Int,
    ): ByteArray? = null

    companion object {
        /**
         * core 内部那些没有 accessor 参数的旧调用点（例如 bundle 图标解码）用它拿实现；
         * app 侧注册 Koin 单例时顺手写进来。没有注册就为 null，逻辑自动退回顺序读。
         */
        @Volatile
        var fallback: ApkContentAccessor? = null
    }
}

/** [ApkContentAccessor.readTail] 的随机读通路：只读末尾 [maxBytes] 字节。 */
private fun readTailViaChannel(
    accessor: ApkContentAccessor,
    context: Context,
    uri: Uri,
    maxBytes: Int,
    preferPath: String?,
): ApkTailWindow? {
    val channel = accessor.openChannel(context, uri, preferPath) ?: return null
    return channel.use { ch ->
        val total = ch.size()
        if (total <= 0L) return@use null
        val size = minOf(maxBytes.toLong(), total).toInt()
        ch.position(total - size)
        val buffer = ByteBuffer.allocate(size)
        while (buffer.hasRemaining()) {
            if (ch.read(buffer) < 0) break
        }
        if (buffer.position() != size) return@use null
        ApkTailWindow(buffer.array(), total)
    }
}

/** [ApkContentAccessor.readTail] 的兜底通路：顺序读完，只留尾部。 */
private fun readTailViaStream(
    accessor: ApkContentAccessor,
    context: Context,
    uri: Uri,
    maxBytes: Int,
    preferPath: String?,
): ApkTailWindow? {
    val input = accessor.openStream(context, uri, preferPath) ?: return null
    return input.use { readTailWindowFromStream(it, maxBytes) }
}

/** 顺序读完 [input]，用环形缓冲只保留最后 [maxBytes] 字节。 */
private fun readTailWindowFromStream(input: InputStream, maxBytes: Int): ApkTailWindow? {
    if (maxBytes <= 0) return null
    val ring = ByteArray(maxBytes)
    val chunk = ByteArray(64 * 1024)
    var total = 0L
    var pos = 0
    while (true) {
        val n = input.read(chunk)
        if (n < 0) break
        if (n == 0) continue
        total += n
        var off = 0
        while (off < n) {
            val c = minOf(n - off, maxBytes - pos)
            System.arraycopy(chunk, off, ring, pos, c)
            pos = (pos + c) % maxBytes
            off += c
        }
    }
    if (total <= 0L) return null
    val kept = minOf(total, maxBytes.toLong()).toInt()
    val out = ByteArray(kept)
    if (total <= maxBytes.toLong()) {
        System.arraycopy(ring, 0, out, 0, kept)
    } else {
        System.arraycopy(ring, pos, out, 0, maxBytes - pos)
        System.arraycopy(ring, 0, out, maxBytes - pos, pos)
    }
    return ApkTailWindow(out, total)
}

/**
 * 上传前的来源探测结果。
 *
 * 默认顺序：**channel → stream**，两条都不通时返回 null，由调用方落 tempFile 兜底。
 * channel 排在前面是因为它能给出可随机读的句柄（上传侧可用真实偏移、重试可 seek），
 * 而 stream 只是"能读到字节"；不支持 channel 的上传协议可关闭 channel 探测。
 *
 * @property length 上传要声明的字节数（`Content-Length`）
 * @property viaChannel true 表示命中的是 [ApkContentAccessor.openChannel]
 */
class ApkUploadSource private constructor(
    val length: Long,
    val viaChannel: Boolean,
) {
    companion object {
        /**
         * 探测一次。失败不抛异常，只返回 null 并打日志。
         *
         * @param tag 日志前缀，便于区分是哪个扫描器探测的
         * @param fallbackLength 元数据里的长度，accessor 拿不到长度时用
         * @param allowChannel Whether a random-access channel may be used for upload.
         */
        fun probe(
            accessor: ApkContentAccessor?,
            context: Context,
            uri: Uri,
            tag: String,
            allowChannel: Boolean = true,
            fallbackLength: () -> Long = { 0L },
        ): ApkUploadSource? {
            if (accessor == null) {
                Timber.d("$tag: upload probe skipped (no accessor)")
                return null
            }
            return runCatching {
                val length = accessor.length(context, uri).takeIf { it > 0L }
                    ?: fallbackLength().takeIf { it > 0L }
                if (length == null) {
                    Timber.w("$tag: upload probe miss=no_length uri=$uri")
                    return@runCatching null
                }

                if (allowChannel) {
                    accessor.openChannel(context, uri)?.let { channel ->
                        runCatching { channel.close() }
                            .onFailure { Timber.w(it, "$tag: channel probe close failed") }
                        Timber.d("$tag: upload probe hit=channel len=$length")
                        return@runCatching ApkUploadSource(length, viaChannel = true)
                    }
                }

                accessor.openStream(context, uri)?.let { stream ->
                    runCatching { stream.close() }
                        .onFailure { Timber.w(it, "$tag: stream probe close failed") }
                    Timber.d("$tag: upload probe hit=stream len=$length")
                    return@runCatching ApkUploadSource(length, viaChannel = false)
                }

                Timber.w("$tag: upload probe miss=all uri=$uri")
                null
            }.onFailure { Timber.w(it, "$tag: upload probe failed") }.getOrNull()
        }
    }
}
