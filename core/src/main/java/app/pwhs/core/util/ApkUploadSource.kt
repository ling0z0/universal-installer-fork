package app.pwhs.core.util

import android.content.Context
import android.net.Uri
import timber.log.Timber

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
