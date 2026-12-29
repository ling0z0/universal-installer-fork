package app.pwhs.universalinstaller.util

import android.content.ContentProvider
import android.content.ContentResolver
import android.content.ContentValues
import android.content.Context
import android.database.Cursor
import android.database.MatrixCursor
import android.net.Uri
import android.os.Environment
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import android.provider.OpenableColumns
import app.pwhs.core.util.ApkContentAccessor
import app.pwhs.core.util.ApkHashResult
import app.pwhs.core.util.ApkTailWindow
import app.pwhs.universalinstaller.BuildConfig
import com.topjohnwu.superuser.Shell
import com.topjohnwu.superuser.nio.FileSystemManager
import timber.log.Timber
import java.io.File
import java.io.FileInputStream
import java.io.FilterInputStream
import java.io.InputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.channels.FileChannel
import java.security.MessageDigest
import java.util.zip.ZipFile
import java.util.zip.ZipInputStream

/**
 * 受限目录（别的应用的 `Android/data/...`）APK 的读取实现，全程不落盘。
 *
 * 读字节只有一条特权通路：libsu **nio**（[FileSystemManager.getRemote] → [app.pwhs.core.util.ApkContentAccessor]），
 * 由 [app.pwhs.universalinstaller.privileged.PrivilegedRootService] 暴露的 root 进程文件系统提供。
 * 哈希与长度额外有一条 `sha256sum` / `stat` 的 shell 通路，用于 nio 尚未 bind 好时的快速判定。
 *
 * 两个必须遵守的前提（早期版本就在这里踩坑，表现为“哈希算得出来、上传要不到流”）：
 *
 * 1. **nio 只能在非主线程取用**。[com.topjohnwu.superuser.ipc.RootService.bind] 是 `@MainThread`，
 *    而 [PrivilegedServiceClient.obtain] 会阻塞等待 bind 结果，它内部用 `check` 拒绝主线程调用；
 *    被拒绝后 `runCatching` 吞掉异常直接返回 null，看起来就像“nio 不可用”。
 *    调用方（扫描流、上传流）必须先切到 IO，本类也会在主线程直接判负并打日志，避免 ANR。
 * 2. **nio 与 shell 通路互不依赖**。nio 绑定失败不影响 `sha256sum`，反之亦然。
 */
class LibsuApkContentAccessor(
    private val fileSystemManagerProvider: () -> FileSystemManager? = { null },
) : ApkContentAccessor {

    private companion object {
        const val EOCD_SIG = 0x06054b50
        const val CD_HEADER_SIG = 0x02014b50
        const val LOCAL_HEADER_SIG = 0x04034b50
        const val MAX_EOCD_SEARCH = 65557L
        const val LOCAL_HEADER_SIZE = 30
        const val MAX_CENTRAL_DIRECTORY = 8L * 1024L * 1024L
    }

    @Volatile private var nioRetryAfter = 0L

    override fun sha256(context: Context, uri: Uri): ApkHashResult? {
        Timber.d("Accessor.sha256 enter uri=$uri scheme=${uri.scheme}")

        val fromResolver = runCatching {
            context.contentResolver.openInputStream(uri)?.use { digestStream(it) }
        }.onFailure { Timber.w(it, "Accessor.sha256 resolver failed uri=$uri") }.getOrNull()
        if (!fromResolver.isNullOrBlank()) {
            Timber.d("Accessor.sha256 hit=resolver")
            return ApkHashResult(fromResolver, resolveRealPathFromUri(context, uri))
        }

        val path = resolveRealPathFromUri(context, uri)
            ?: uri.takeIf { it.scheme == "file" }?.path
            ?: run {
            Timber.d("Accessor.sha256 miss=no_path uri=$uri")
            return null
        }
        Timber.d("Accessor.sha256 path=$path file.canRead=${File(path).canRead()}")

        val file = File(path)
        if (file.canRead()) {
            runCatching { digestStream(FileInputStream(file)) }
                .onFailure { Timber.w(it, "Accessor.sha256 FileInputStream failed path=$path") }
                .getOrNull()?.takeIf { it.isNotBlank() }?.let {
                    Timber.d("Accessor.sha256 hit=FileInputStream")
                    return ApkHashResult(it, path)
                }
        }

        // shell 通路：只要 su 可用就能跑，不依赖 RootService bind
        calcFileSha256RootShell(path)?.let {
            Timber.d("Accessor.sha256 hit=root_shell")
            return ApkHashResult(it, path)
        }

        remoteFileSystem()?.let { f ->
            runCatching {
                val ef = f.getFile(path)
                if (!ef.exists()) return@runCatching null
                ef.newInputStream().use { digestStream(it) }
            }.onFailure { Timber.w(it, "Accessor.sha256 nio failed path=$path") }
                .getOrNull()?.takeIf { it.isNotBlank() }?.let {
                    Timber.d("Accessor.sha256 hit=nio")
                    return ApkHashResult(it, path)
                }
        }

        Timber.w("Accessor.sha256 miss=all path=$path root=${Shell.rootAccess()}")
        return null
    }

    override fun openStream(context: Context, uri: Uri, preferPath: String?): InputStream? {
        Timber.d("Accessor.openStream enter uri=$uri preferPath=$preferPath")

        val path = preferPath ?: resolveRealPathFromUri(context, uri)
            ?: uri.takeIf { it.scheme == "file" }?.path
        if (path != null) {
            val file = File(path)
            Timber.d("Accessor.openStream path=$path canRead=${file.canRead()}")
            if (file.canRead()) {
                runCatching { FileInputStream(file) }.getOrNull()?.let {
                    Timber.d("Accessor.openStream hit=FileInputStream")
                    return it
                }
            }

            // 特权通路：root 进程的 RemoteFS，零拷贝、无缓存
            remoteFileSystem()?.let { f ->
                runCatching { f.getFile(path).newInputStream() }
                    .onFailure { Timber.w(it, "Accessor.openStream nio failed path=$path") }
                    .getOrNull()?.let {
                        Timber.d("Accessor.openStream hit=nio")
                        return it
                    }
            }
        } else {
            Timber.d("Accessor.openStream no_path")
        }

        runCatching { context.contentResolver.openInputStream(uri) }
            .onFailure { Timber.w(it, "Accessor.openStream resolver failed uri=$uri") }
            .getOrNull()?.let {
                Timber.d("Accessor.openStream hit=resolver")
                return it
            }
        Timber.w("Accessor.openStream miss=all uri=$uri root=${Shell.rootAccess()} mainThread=${isMainThread()}")
        return null
    }

    /**
     * 可随机读的特权通路。本地可读时给真 [FileChannel]，受限目录时给 root 进程的 RemoteFS channel。
     *
     * 远程 channel 唯一不支持的是 `map()` / `lock()`（libsu 文档明列），
     * `position()` / `size()` / `read()` 都可用——上传分片与断点重试就靠这个。
     * 用 `FileInputStream.channel` 而不是 `FileChannel.open(Path)`：`java.nio.file.Path` 是 API 26，
     * 本项目 minSdk 24。
     */
    override fun openChannel(context: Context, uri: Uri, preferPath: String?): FileChannel? {
        Timber.d("Accessor.openChannel enter uri=$uri preferPath=$preferPath")

        val path = preferPath ?: resolveRealPathFromUri(context, uri)
            ?: uri.takeIf { it.scheme == "file" }?.path
        if (path == null) {
            Timber.d("Accessor.openChannel no_path uri=$uri")
            return null
        }

        val file = File(path)
        if (file.canRead()) {
            runCatching { FileInputStream(file).channel }
                .onFailure { Timber.w(it, "Accessor.openChannel local failed path=$path") }
                .getOrNull()?.let {
                    Timber.d("Accessor.openChannel hit=local path=$path size=${it.size()}")
                    return it
                }
        }

        // 特权通路：root 进程的 RemoteFS，零拷贝、无缓存
        remoteFileSystem()?.let { f ->
            runCatching { f.openChannel(path, FileSystemManager.MODE_READ_ONLY) }
                .onFailure { Timber.w(it, "Accessor.openChannel nio failed path=$path") }
                .getOrNull()?.let {
                    Timber.d("Accessor.openChannel hit=nio path=$path size=${runCatching { it.size() }.getOrDefault(-1L)}")
                    return it
                }
        }

        Timber.w(
            "Accessor.openChannel miss=all path=$path root=${Shell.rootAccess()} " +
                "mainThread=${isMainThread()}",
        )
        return null
    }

    /**
     * 随机读一个 ZIP 条目的尾部（base/split APK 的签名块就在末尾）。
     *
     * 先解析容器中央目录拿到条目的 local header 偏移，只有 `STORED` 条目能直接 seek 到数据区
     * 尾部（几十 KB ~ 几 MB，读多少算多少）；`DEFLATED` 条目无法定位原始字节，交给
     * [ApkContentAccessor.readEntryTail] 的顺序兜底实现。两条路都不落盘。
     */
    override fun readEntryTail(
        context: Context,
        container: Uri,
        entryName: String,
        entrySize: Long,
        maxBytes: Int,
    ): ApkTailWindow? {
        if (maxBytes <= 0 || entryName.isBlank()) return null
        runCatching { readEntryTailByOffset(context, container, entryName, maxBytes) }
            .onFailure { Timber.w(it, "Accessor.readEntryTail offset path failed uri=$container entry=$entryName") }
            .getOrNull()?.let { return it }
        return super.readEntryTail(context, container, entryName, entrySize, maxBytes)
    }

    /** @return null 表示这条通路不适用（非 STORED / ZIP64 / 无 channel），由调用方回退。 */
    private fun readEntryTailByOffset(
        context: Context,
        container: Uri,
        entryName: String,
        maxBytes: Int,
    ): ApkTailWindow? {
        val channel = openChannel(context, container) ?: return null
        channel.use { ch ->
            val containerSize = runCatching { ch.size() }.getOrDefault(0L)
            if (containerSize < 22L) return null

            val eocd = findEocdFromChannel(ch, containerSize) ?: return null
            if (eocd.cdOffset <= 0L || eocd.cdSize <= 0L || eocd.cdSize > MAX_CENTRAL_DIRECTORY) return null

            val record = findCentralDirectoryRecord(ch, eocd, entryName) ?: return null
            // 只有 STORED（method 0）条目的数据区和落盘文件逐字节一致，才能靠偏移直读。
            if (record.method != 0 || record.compressedSize <= 0L) {
                Timber.d("Accessor.readEntryTail skip=not_stored entry=$entryName method=${record.method}")
                return null
            }

            val dataStart = localDataStart(ch, record) ?: return null
            if (dataStart + record.compressedSize > containerSize) return null

            val size = minOf(maxBytes.toLong(), record.compressedSize).toInt()
            val from = dataStart + record.compressedSize - size
            val bytes = ByteArray(size)
            if (!readFullyAt(ch, from, bytes)) return null
            Timber.d(
                "Accessor.readEntryTail hit=offset entry=%s size=%d window=%d",
                entryName,
                record.compressedSize,
                size,
            )
            return ApkTailWindow(bytes, record.compressedSize)
        }
    }

    /**
     * 读容器里某个 STORED 条目内部的一段原始字节。
     *
     * 给 bundle 图标这类"只想拿 base.apk 里几张图"的场景用：先按本地文件头算出数据区起点，
     * 再直接 seek 过去读，几 MB 的容器不用整包顺序扫。非 STORED / ZIP64 一律返回 null。
     */
    override fun readEntryRange(
        context: Context,
        container: Uri,
        entryName: String,
        offsetInEntry: Long,
        length: Int,
    ): ByteArray? {
        if (length <= 0 || offsetInEntry < 0L || entryName.isBlank()) return null
        return runCatching {
            val channel = openChannel(context, container) ?: return@runCatching null
            channel.use { ch ->
                val containerSize = runCatching { ch.size() }.getOrDefault(0L)
                if (containerSize < 22L) return@use null
                val eocd = findEocdFromChannel(ch, containerSize) ?: return@use null
                if (eocd.cdOffset <= 0L || eocd.cdSize <= 0L || eocd.cdSize > MAX_CENTRAL_DIRECTORY) {
                    return@use null
                }
                val record = findCentralDirectoryRecord(ch, eocd, entryName) ?: return@use null
                if (record.method != 0 || record.compressedSize <= 0L) return@use null
                if (offsetInEntry + length > record.compressedSize) return@use null
                val dataStart = localDataStart(ch, record) ?: return@use null
                val out = ByteArray(length)
                if (readFullyAt(ch, dataStart + offsetInEntry, out)) out else null
            }
        }.onFailure {
            Timber.w(it, "Accessor.readEntryRange failed uri=$container entry=$entryName")
        }.getOrNull()
    }

    /** 从中央目录记录跳到条目数据区起点（本地文件头 30 字节 + 文件名 + extra）。 */
    private fun localDataStart(channel: FileChannel, record: CentralDirectoryRecord): Long? {
        val localHeader = ByteArray(LOCAL_HEADER_SIZE)
        if (!readFullyAt(channel, record.localHeaderOffset, localHeader)) return null
        val headerBuf = ByteBuffer.wrap(localHeader).order(ByteOrder.LITTLE_ENDIAN)
        if (headerBuf.getInt(0) != LOCAL_HEADER_SIG) return null
        val nameLen = headerBuf.getShort(26).toInt() and 0xFFFF
        val extraLen = headerBuf.getShort(28).toInt() and 0xFFFF
        return record.localHeaderOffset + LOCAL_HEADER_SIZE + nameLen + extraLen
    }

    private class CentralDirectoryInfo(val cdOffset: Long, val cdSize: Long, val entryCount: Int)

    private class CentralDirectoryRecord(
        val method: Int,
        val compressedSize: Long,
        val localHeaderOffset: Long,
    )

    private fun findEocdFromChannel(channel: FileChannel, containerSize: Long): CentralDirectoryInfo? {
        val searchLen = minOf(containerSize, MAX_EOCD_SEARCH).toInt()
        val tail = ByteArray(searchLen)
        if (!readFullyAt(channel, containerSize - searchLen, tail)) return null
        val buf = ByteBuffer.wrap(tail).order(ByteOrder.LITTLE_ENDIAN)
        for (i in searchLen - 22 downTo 0) {
            if (buf.getInt(i) != EOCD_SIG) continue
            val entryCount = buf.getShort(i + 10).toInt() and 0xFFFF
            val cdSize = buf.getInt(i + 12).toLong() and 0xFFFFFFFFL
            val cdOffset = buf.getInt(i + 16).toLong() and 0xFFFFFFFFL
            val commentLen = buf.getShort(i + 20).toInt() and 0xFFFF
            if (i + 22 + commentLen > searchLen) continue
            // 0xFFFF/0xFFFFFFFF 是 ZIP64 的转义值，这里不处理，交给顺序兜底。
            if (cdOffset == 0xFFFFFFFFL || cdSize == 0xFFFFFFFFL) return null
            if (cdOffset + cdSize > containerSize) continue
            return CentralDirectoryInfo(cdOffset, cdSize, entryCount)
        }
        return null
    }

    private fun findCentralDirectoryRecord(
        channel: FileChannel,
        eocd: CentralDirectoryInfo,
        entryName: String,
    ): CentralDirectoryRecord? {
        val cdBytes = ByteArray(eocd.cdSize.toInt())
        if (!readFullyAt(channel, eocd.cdOffset, cdBytes)) return null
        val buf = ByteBuffer.wrap(cdBytes).order(ByteOrder.LITTLE_ENDIAN)
        val wanted = entryName.substringAfterLast('/')
        var pos = 0
        var scanned = 0
        while (pos + 46 <= cdBytes.size && scanned < eocd.entryCount) {
            if (buf.getInt(pos) != CD_HEADER_SIG) return null
            val method = buf.getShort(pos + 10).toInt() and 0xFFFF
            val compressedSize = buf.getInt(pos + 20).toLong() and 0xFFFFFFFFL
            val nameLen = buf.getShort(pos + 28).toInt() and 0xFFFF
            val extraLen = buf.getShort(pos + 30).toInt() and 0xFFFF
            val commentLen = buf.getShort(pos + 32).toInt() and 0xFFFF
            val localOffset = buf.getInt(pos + 42).toLong() and 0xFFFFFFFFL
            if (pos + 46 + nameLen > cdBytes.size) return null
            val name = String(cdBytes, pos + 46, nameLen, Charsets.UTF_8)
            scanned++
            if (name == entryName || name.substringAfterLast('/') == wanted) {
                if (localOffset == 0xFFFFFFFFL || compressedSize == 0xFFFFFFFFL) return null
                return CentralDirectoryRecord(method, compressedSize, localOffset)
            }
            pos += 46 + nameLen + extraLen + commentLen
        }
        return null
    }

    private fun readFullyAt(channel: FileChannel, position: Long, target: ByteArray): Boolean {
        if (position < 0L) return false
        return runCatching {
            channel.position(position)
            val buffer = ByteBuffer.wrap(target)
            while (buffer.hasRemaining()) {
                if (channel.read(buffer) < 0) return false
            }
            true
        }.getOrDefault(false)
    }

    override fun length(context: Context, uri: Uri, preferPath: String?): Long {
        Timber.d("Accessor.length enter uri=$uri preferPath=$preferPath")

        runCatching {
            context.contentResolver.openFileDescriptor(uri, "r")?.use { it.statSize }
        }.getOrNull()?.takeIf { it > 0L }?.let {
            Timber.d("Accessor.length hit=resolver value=$it")
            return it
        }

        val path = preferPath ?: resolveRealPathFromUri(context, uri)
            ?: uri.takeIf { it.scheme == "file" }?.path
        if (path != null) {
            val file = File(path)
            if (file.canRead() && file.length() > 0L) {
                Timber.d("Accessor.length hit=File value=${file.length()}")
                return file.length()
            }

            // 先走 shell stat：快且不依赖 RootService bind（bind 失败要等 15s 超时）
            rootShellLength(path)?.let {
                Timber.d("Accessor.length hit=root_stat value=$it")
                return it
            }

            remoteFileSystem()?.let { f ->
                runCatching { f.getFile(path).length() }.getOrNull()
                    ?.takeIf { it > 0L }?.let {
                        Timber.d("Accessor.length hit=nio value=$it")
                        return it
                    }
            }
        }
        Timber.w("Accessor.length miss=all uri=$uri root=${Shell.rootAccess()}")
        return 0L
    }

    // ---------------- 特权通路 ----------------

    /**
     * RootService 绑定一次拿到的 RemoteFS。
     *
     * - 主线程一律判负：[PrivilegedServiceClient.obtain] 内部 `check` 会拒绝主线程，
     *   静默返回 null 只会让上层以为“nio 不支持”，这里显式打错误日志。
     * - bind 失败会阻塞到 15s 超时，失败后 60s 内不再重试，避免上传重试时反复卡顿。
     */
    private fun remoteFileSystem(): FileSystemManager? {
        if (isMainThread()) {
            Timber.e("Accessor: nio requested on main thread — call accessor from Dispatchers.IO, skipped")
            return null
        }
        if (SystemClock.elapsedRealtime() < nioRetryAfter) return null
        val fs = runCatching { fileSystemManagerProvider() }
            .onFailure { Timber.w(it, "Accessor: fileSystemManagerProvider failed") }
            .getOrNull()
        if (fs == null) {
            nioRetryAfter = SystemClock.elapsedRealtime() + 60_000L
            Timber.w("Accessor: remote file system unavailable (RootService not bound), skip nio for 60s")
        }
        return fs
    }

    private fun isMainThread(): Boolean = Looper.myLooper() == Looper.getMainLooper()

    private fun rootShellLength(path: String): Long? {
        if (!Shell.rootAccess()) return null
        val quoted = shQuote(path)
        return runCatching {
            val res = Shell.cmd("stat -c %s $quoted 2>/dev/null || wc -c < $quoted").exec()
            if (!res.isSuccess) return@runCatching null
            res.out.firstOrNull()?.trim()?.toLongOrNull()
        }.getOrNull()?.takeIf { it > 0L }
    }

    private fun calcFileSha256RootShell(path: String): String? {
        if (!Shell.rootAccess()) return null
        for (candidate in buildPathCandidates(path)) {
            val quoted = shQuote(candidate)
            for (cmd in listOf(
                "sha256sum $quoted",
                "toybox sha256sum $quoted",
                "busybox sha256sum $quoted",
                "cat $quoted | sha256sum",
            )) {
                val hash = runCatching {
                    val res = Shell.cmd(cmd).exec()
                    if (!res.isSuccess || res.out.isEmpty()) return@runCatching null
                    extractHex64(res.out.first())
                }.onFailure { Timber.w(it, "calcFileSha256RootShell failed cmd=$cmd") }.getOrNull()
                if (!hash.isNullOrBlank()) return hash
            }
        }
        return null
    }

    private fun buildPathCandidates(path: String): List<String> {
        val out = LinkedHashSet<String>()
        out += path
        val n = path.removeSuffix("/")
        for ((prefix, replacement) in listOf(
            "/storage/emulated/0" to "/mnt/pass_through/0/emulated/0",
            "/sdcard" to "/mnt/pass_through/0/emulated/0",
        )) {
            if (n.startsWith(prefix)) out += replacement + n.removePrefix(prefix)
        }
        return out.toList()
    }

    private fun extractHex64(line: String): String? {
        val t = line.trim()
        if (t.matches(Regex("[0-9a-fA-F]{64}"))) return t.lowercase()
        return Regex("[0-9a-fA-F]{64}").find(t)?.value?.lowercase()
    }

    private fun resolveRealPathFromUri(context: Context, uri: Uri): String? {
        if (uri.scheme == "file") return uri.path
        if (uri.scheme != ContentResolver.SCHEME_CONTENT) return null
        if (uri.authority == "${BuildConfig.APPLICATION_ID}.fileprovider") {
            // A FileProvider URI carries a document id (`/external_files/Download/x.apk`), not a
            // filesystem path. Passing it to nio/shell fails with ENOENT (see the
            // `Accessor.openStream nio failed path=/external_files/...` log lines), so resolve it
            // back through the same roots declared in res/xml/file_paths.xml first.
            fileProviderPath(context, uri)?.let { return it }
        }
        runCatching {
            context.contentResolver.query(uri, arrayOf("_data"), null, null, null)?.use { c ->
                if (c.moveToFirst()) {
                    val idx = c.getColumnIndexOrThrow("_data")
                    val p = c.getString(idx)
                    if (!p.isNullOrBlank()) return p
                }
            }
        }.onFailure { Timber.w(it, "resolveRealPathFromUri failed uri=$uri") }
        return null
    }

    /** Maps `content://<app>.fileprovider/<root>/<segments>` back to an absolute filesystem path. */
    private fun fileProviderPath(context: Context, uri: Uri): String? {
        val segments = uri.pathSegments.takeIf { it.isNotEmpty() } ?: return null
        val base = when (segments.first()) {
            "external_files" -> Environment.getExternalStorageDirectory()
            "root" -> File("/")
            "cache" -> context.cacheDir
            "downloads" -> File(context.cacheDir, "downloads")
            "share" -> File(context.cacheDir, "share")
            "apk_parse_fallback" -> File(context.cacheDir, "apk_parse_fallback")
            "external_cache" -> context.externalCacheDir
            else -> null
        } ?: return null
        val relative = segments.drop(1)
        if (relative.any { it == ".." }) return null
        return if (relative.isEmpty()) {
            base.absolutePath
        } else {
            File(base, relative.joinToString(File.separator)).absolutePath
        }
    }

    private fun digestStream(input: InputStream): String {
        input.use {
            val md = MessageDigest.getInstance("SHA-256")
            val buf = ByteArray(8192)
            var n = it.read(buf)
            while (n >= 0) {
                md.update(buf, 0, n)
                n = it.read(buf)
            }
            return md.digest().joinToString("") { "%02x".format(it) }
        }
    }

    private fun shQuote(value: String): String = "'" + value.replace("'", "'\\''") + "'"
}

/**
 * URI for **one APK inside a split container** (`.xapk` / `.apkm` / zip-of-APKs).
 *
 * The container holds the payloads already; extracting them into `cacheDir` just to hand the
 * installer a `file://` path doubles the disk cost of the install (and leaves the copies behind on
 * failure). These URIs name the entry instead: [SplitEntryProvider] streams that entry straight out
 * of the ZIP, so every consumer that already opens APKs through `ContentResolver` — ackpine
 * sessions, `pm install-write -` on stdin, Shizuku shell — reads the bytes without a temp file.
 */
object SplitEntryUris {

    /** Must match the `android:authorities` of [SplitEntryProvider] in AndroidManifest.xml. */
    const val AUTHORITY_SUFFIX = ".splitentry"

    private const val PATH_ENTRY = "entry"
    private const val KEY_CONTAINER = "c"
    private const val KEY_ENTRY = "n"
    private const val KEY_SIZE = "s"

    fun authority(context: Context): String = BuildConfig.APPLICATION_ID + AUTHORITY_SUFFIX

    fun forEntry(context: Context, container: Uri, entryName: String, size: Long): Uri =
        Uri.Builder()
            .scheme(ContentResolver.SCHEME_CONTENT)
            .authority(authority(context))
            .appendPath(PATH_ENTRY)
            .appendQueryParameter(KEY_CONTAINER, container.toString())
            .appendQueryParameter(KEY_ENTRY, entryName)
            .appendQueryParameter(KEY_SIZE, size.coerceAtLeast(0L).toString())
            .build()

    fun isSplitEntry(uri: Uri?): Boolean =
        uri != null &&
            uri.scheme == ContentResolver.SCHEME_CONTENT &&
            uri.authority?.endsWith(AUTHORITY_SUFFIX) == true

    fun containerOf(uri: Uri): Uri? = uri.getQueryParameter(KEY_CONTAINER)?.let { runCatching { Uri.parse(it) }.getOrNull() }

    fun entryNameOf(uri: Uri): String? = uri.getQueryParameter(KEY_ENTRY)?.takeIf { it.isNotBlank() }

    fun sizeOf(uri: Uri): Long = uri.getQueryParameter(KEY_SIZE)?.toLongOrNull() ?: 0L
}

/**
 * Serves one ZIP entry of a split container as a readable `content://` stream.
 *
 * `openFile` hands out the read end of a pipe; a short-lived thread pumps the entry into the write
 * end. Nothing is unpacked and nothing is cached — the bytes exist only in the pipe buffer while the
 * installer is consuming them.
 */
class SplitEntryProvider : ContentProvider() {

    override fun onCreate(): Boolean = true

    override fun getType(uri: Uri): String? = "application/vnd.android.package-archive"

    override fun query(
        uri: Uri,
        projection: Array<out String>?,
        selection: String?,
        selectionArgs: Array<out String>?,
        sortOrder: String?,
    ): Cursor {
        val name = SplitEntryUris.entryNameOf(uri)?.substringAfterLast('/').orEmpty()
        val size = SplitEntryUris.sizeOf(uri).coerceAtLeast(0L)
        val columns = projection?.takeIf { it.isNotEmpty() }
            ?: arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE)
        val cursor = MatrixCursor(columns)
        val row = cursor.newRow()
        for (column in columns) {
            when (column) {
                OpenableColumns.DISPLAY_NAME -> row.add(name)
                OpenableColumns.SIZE -> row.add(size)
                else -> row.add(null as Any?)
            }
        }
        return cursor
    }

    override fun openFile(uri: Uri, mode: String): ParcelFileDescriptor? {
        val ctx = context ?: return null
        val container = SplitEntryUris.containerOf(uri) ?: return null
        val entry = SplitEntryUris.entryNameOf(uri) ?: return null
        val pipe = ParcelFileDescriptor.createPipe()
        val read = pipe[0]
        val write = pipe[1]
        // The client may close early (install cancelled); the copy then fails and the thread exits.
        Thread({
            val source = runCatching { openEntryStream(ctx, container, entry) }.getOrNull()
            if (source == null) {
                Timber.w("SplitEntryProvider: entry %s not readable in %s", entry, container)
                runCatching { write.close() }
            } else {
                try {
                    source.use { input ->
                        ParcelFileDescriptor.AutoCloseOutputStream(write).use { out ->
                            input.copyTo(out, bufferSize = 64 * 1024)
                        }
                    }
                } catch (t: Throwable) {
                    Timber.w(t, "SplitEntryProvider: streaming %s failed", entry)
                    runCatching { write.close() }
                }
            }
        }, "split-entry-stream").start()
        return read
    }

    override fun insert(uri: Uri, values: ContentValues?): Uri? =
        throw UnsupportedOperationException("SplitEntryProvider is read-only")

    override fun delete(uri: Uri, selection: String?, selectionArgs: Array<out String>?): Int =
        throw UnsupportedOperationException("SplitEntryProvider is read-only")

    override fun update(
        uri: Uri,
        values: ContentValues?,
        selection: String?,
        selectionArgs: Array<out String>?,
    ): Int = throw UnsupportedOperationException("SplitEntryProvider is read-only")

    /**
     * A readable container is read through [ZipFile] (central directory, no scanning); otherwise the
     * container is streamed and the reader walks entries until it reaches the wanted one.
     */
    private fun openEntryStream(context: Context, container: Uri, entryName: String): InputStream? {
        val path = container.takeIf { it.scheme == ContentResolver.SCHEME_FILE }?.path
        if (path != null && File(path).canRead()) {
            val zip = ZipFile(path)
            val zipEntry = zip.getEntry(entryName)
            if (zipEntry == null) {
                runCatching { zip.close() }
                return null
            }
            return object : FilterInputStream(zip.getInputStream(zipEntry)) {
                override fun close() {
                    runCatching { super.close() }
                    runCatching { zip.close() }
                }
            }
        }

        // 受限目录：本 uid 打不开容器，先走 root 特权流（RemoteFS）顺序扫到目标条目，容器不落盘；
        // 特权流也拿不到时再退回 ContentResolver。
        val raw = runCatching { ApkContentAccessor.fallback?.openStream(context, container) }.getOrNull()
            ?: runCatching { context.contentResolver.openInputStream(container) }.getOrNull()
            ?: return null
        val zip = ZipInputStream(raw.buffered())
        var current = zip.nextEntry
        while (current != null) {
            if (!current.isDirectory && current.name == entryName) {
                return object : FilterInputStream(zip) {
                    override fun close() {
                        runCatching { super.close() }
                        runCatching { raw.close() }
                    }
                }
            }
            zip.closeEntry()
            current = zip.nextEntry
        }
        runCatching { zip.close() }
        return null
    }
}
