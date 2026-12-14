package app.pwhs.universalinstaller.util

import android.content.ContentResolver
import android.content.Context
import android.net.Uri
import app.pwhs.core.util.ApkContentAccessor
import app.pwhs.core.util.ApkHashResult
import com.topjohnwu.superuser.Shell
import com.topjohnwu.superuser.nio.FileSystemManager
import timber.log.Timber
import java.io.File
import java.io.FileInputStream
import java.io.InputStream
import java.security.MessageDigest

/**
 * root 文件读取的 nio 实现。
 *
 * @param fileSystemManagerProvider 每次需要 root 文件访问时调用，返回当前可用的远程文件系统；
 *        返回 null 表示本次跳过 nio 策略。用 provider 而非直接值，是为了在 root 进程重启、
 *        PrivilegedServiceClient 重连后自动拿到新的 FileSystemManager，而不必重建本 accessor。
 *
 * 注意：本类所有方法都可能被 IO 线程调用；provider 内部若调用 PrivilegedServiceClient.obtain()
 * 会阻塞，务必确保调用方不在主线程。
 */
class LibsuApkContentAccessor(
    private val fileSystemManagerProvider: () -> FileSystemManager? = { null },
) : ApkContentAccessor {

    // ---------------- SHA-256：零副本多策略 ----------------

    override fun sha256(context: Context, uri: Uri): ApkHashResult? {
        // 1. content:// 或 file:// 交给 resolver（provider 代开 fd，零副本）
        val fromResolver = runCatching {
            context.contentResolver.openInputStream(uri)?.use { digestStream(it) }
        }.onFailure { Timber.w(it, "ApkContentAccessor resolver hash failed uri=$uri") }
            .getOrNull()
        if (!fromResolver.isNullOrBlank()) {
            return ApkHashResult(fromResolver, resolveRealPathFromUri(context, uri))
        }

        val path = resolveRealPathFromUri(context, uri) ?: uri.path ?: return null
        val file = File(path)

        // 2a. 进程本身可读（普通目录）
        if (file.canRead()) {
            runCatching { digestStream(FileInputStream(file)) }
                .onFailure { Timber.w(it, "ApkContentAccessor FileInputStream hash failed path=$path") }
                .getOrNull()
                ?.takeIf { it.isNotBlank() }
                ?.let { return ApkHashResult(it, path) }
        }

        // 2b. root sha256sum 原路径（零副本，只回传哈希字符串）
        // 大文件顺序读时这是最快的 root 路径：在 root 进程内算完只回 64 字符。
        if (Shell.rootAccess()) {
            calcFileSha256RootShell(path)?.let { return ApkHashResult(it, path) }

            // 2c. nio 远程流兜底（替代原 SuFileInputStream）
            fileSystemManagerProvider()?.let { fs ->
                runCatching {
                    val extendedFile = fs.getFile(path)
                    if (!extendedFile.exists()) return@runCatching null
                    extendedFile.newInputStream().use { digestStream(it) }
                }.onFailure { Timber.w(it, "ApkContentAccessor remoteFS hash failed path=$path") }
                    .getOrNull()
                    ?.takeIf { it.isNotBlank() }
                    ?.let { return ApkHashResult(it, path) }
            }
        }
        return null
    }

    // ---------------- 流：上传用 ----------------

    override fun openStream(context: Context, uri: Uri, preferPath: String?): InputStream? {
        // 1. preferPath 是 sha256 阶段验证过的真实路径，优先走它
        val path = preferPath ?: resolveRealPathFromUri(context, uri) ?: uri.path
        if (path != null) {
            val file = File(path)
            if (file.canRead()) {
                runCatching { FileInputStream(file) }.getOrNull()?.let { return it }
            }
            // 2. nio 远程流（替代 SuFileInputStream）
            fileSystemManagerProvider()?.let { fs ->
                runCatching { fs.getFile(path).newInputStream() }.getOrNull()?.let { return it }
            }
        }
        // 3. 回退 resolver（content:// 的 provider 通道）
        runCatching { context.contentResolver.openInputStream(uri) }.getOrNull()?.let { return it }
        return null
    }

    // ---------------- 长度 ----------------

    override fun length(context: Context, uri: Uri, preferPath: String?): Long {
        // 1. resolver statSize（content:// 最可靠）
        runCatching {
            context.contentResolver.openFileDescriptor(uri, "r")?.use { it.statSize }
        }.getOrNull()?.takeIf { it > 0L }?.let { return it }

        // 2. 真实路径长度
        val path = preferPath ?: resolveRealPathFromUri(context, uri) ?: uri.path
        if (path != null) {
            val file = File(path)
            if (file.canRead() && file.length() > 0L) return file.length()

            // 3. nio 远程 length（替代 SuFile.length()）
            fileSystemManagerProvider()?.let { fs ->
                runCatching { fs.getFile(path).length() }.getOrNull()
                    ?.takeIf { it > 0L }?.let { return it }
            }

            // 4. 最后用 root shell stat 兜底
            if (Shell.rootAccess()) {
                runCatching {
                    val res = Shell.cmd("stat -c %s ${shQuote(path)}").exec()
                    if (res.isSuccess) res.out.firstOrNull()?.trim()?.toLongOrNull() else null
                }.getOrNull()?.takeIf { it > 0L }?.let { return it }
            }
        }
        return 0L
    }

    // ---------------- 内部工具（从 SignatureCheck 抽出来） ----------------

    private fun calcFileSha256RootShell(path: String): String? {
        if (!Shell.rootAccess()) return null
        for (candidate in buildPathCandidates(path)) {
            val quoted = shQuote(candidate)
            for (cmd in listOf(
                "sha256sum $quoted",
                "toybox sha256sum $quoted",
                "busybox sha256sum $quoted",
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