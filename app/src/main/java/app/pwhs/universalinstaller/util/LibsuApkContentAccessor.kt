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

class LibsuApkContentAccessor(
    private val fileSystemManagerProvider: () -> FileSystemManager? = { null },
) : ApkContentAccessor {

    override fun sha256(context: Context, uri: Uri): ApkHashResult? {
        Timber.d("Accessor.sha256 enter uri=$uri scheme=${uri.scheme}")

        val fromResolver = runCatching {
            context.contentResolver.openInputStream(uri)?.use { digestStream(it) }
        }.onFailure { Timber.w(it, "Accessor.sha256 resolver failed uri=$uri") }.getOrNull()
        if (!fromResolver.isNullOrBlank()) {
            Timber.d("Accessor.sha256 hit=resolver")
            return ApkHashResult(fromResolver, resolveRealPathFromUri(context, uri))
        }

        val path = resolveRealPathFromUri(context, uri) ?: uri.path ?: run {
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

        if (Shell.rootAccess()) {
            calcFileSha256RootShell(path)?.let {
                Timber.d("Accessor.sha256 hit=root_shell")
                return ApkHashResult(it, path)
            }

            Timber.d("Accessor.sha256 invoking provider for nio")
            val fs = fileSystemManagerProvider()
            Timber.d("Accessor.sha256 provider returned fs=${fs != null}")
            fs?.let { f ->
                runCatching {
                    val ef = f.getFile(path)
                    val exists = ef.exists()
                    Timber.d("Accessor.sha256 nio exists=$exists path=$path")
                    if (!exists) return@runCatching null
                    ef.newInputStream().use { digestStream(it) }
                }.onFailure { Timber.w(it, "Accessor.sha256 nio failed path=$path") }
                    .getOrNull()?.takeIf { it.isNotBlank() }?.let {
                        Timber.d("Accessor.sha256 hit=nio")
                        return ApkHashResult(it, path)
                    }
            }
        } else {
            Timber.d("Accessor.sha256 no_root_access")
        }
        Timber.d("Accessor.sha256 miss=all")
        return null
    }

    override fun openStream(context: Context, uri: Uri, preferPath: String?): InputStream? {
        Timber.d("Accessor.openStream enter uri=$uri preferPath=$preferPath")

        val path = preferPath ?: resolveRealPathFromUri(context, uri) ?: uri.path
        if (path != null) {
            val file = File(path)
            Timber.d("Accessor.openStream path=$path canRead=${file.canRead()}")
            if (file.canRead()) {
                runCatching { FileInputStream(file) }.getOrNull()?.let {
                    Timber.d("Accessor.openStream hit=FileInputStream")
                    return it
                }
            }
            Timber.d("Accessor.openStream invoking provider for nio")
            val fs = fileSystemManagerProvider()
            Timber.d("Accessor.openStream provider returned fs=${fs != null}")
            fs?.let { f ->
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
        Timber.d("Accessor.openStream miss=all")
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

        val path = preferPath ?: resolveRealPathFromUri(context, uri) ?: uri.path
        if (path != null) {
            val file = File(path)
            if (file.canRead() && file.length() > 0L) {
                Timber.d("Accessor.length hit=File value=${file.length()}")
                return file.length()
            }

            Timber.d("Accessor.length invoking provider for nio")
            val fs = fileSystemManagerProvider()
            Timber.d("Accessor.length provider returned fs=${fs != null}")
            fs?.let { f ->
                runCatching { f.getFile(path).length() }.getOrNull()
                    ?.takeIf { it > 0L }?.let {
                        Timber.d("Accessor.length hit=nio value=$it")
                        return it
                    }
            }

            if (Shell.rootAccess()) {
                runCatching {
                    val res = Shell.cmd("stat -c %s ${shQuote(path)}").exec()
                    if (res.isSuccess) res.out.firstOrNull()?.trim()?.toLongOrNull() else null
                }.getOrNull()?.takeIf { it > 0L }?.let {
                    Timber.d("Accessor.length hit=root_stat value=$it")
                    return it
                }
            }
        }
        Timber.d("Accessor.length miss=all")
        return 0L
    }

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
