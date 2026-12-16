package app.pwhs.core.util

import android.content.Context
import android.net.Uri
import timber.log.Timber
import java.io.InputStream
import java.nio.channels.FileChannel

/** 一次哈希探测的结果：哈希值 + 命中的真实路径（可为 null，仅 content:// 时）。 */
data class ApkHashResult(
    val sha256: String,
    val realPath: String?,
)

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