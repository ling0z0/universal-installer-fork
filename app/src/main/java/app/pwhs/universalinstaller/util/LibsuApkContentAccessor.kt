package app.pwhs.universalinstaller.util

import android.content.ContentResolver
import android.content.Context
import android.net.Uri
import android.os.Environment
import android.os.Looper
import android.os.SystemClock
import app.pwhs.core.util.ApkContentAccessor
import app.pwhs.core.util.ApkHashResult
import app.pwhs.universalinstaller.BuildConfig
import com.topjohnwu.superuser.Shell
import com.topjohnwu.superuser.nio.FileSystemManager
import timber.log.Timber
import java.io.File
import java.io.FileInputStream
import java.io.InputStream
import java.nio.channels.FileChannel
import java.security.MessageDigest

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
