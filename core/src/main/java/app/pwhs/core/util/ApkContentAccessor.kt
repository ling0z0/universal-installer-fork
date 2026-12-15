package app.pwhs.core.util

import android.content.Context
import android.net.Uri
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