package app.pwhs.universalinstaller.util

import android.content.Context
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import com.topjohnwu.superuser.Shell
import com.topjohnwu.superuser.io.SuFile
import com.topjohnwu.superuser.io.SuFileInputStream
import timber.log.Timber
import java.io.ByteArrayInputStream
import java.io.File
import java.io.FileInputStream
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.jar.JarFile
import java.util.zip.ZipFile

object SignatureCheck {
    val archiveFlag: Int
        @Suppress("DEPRECATION")
        get() = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            PackageManager.GET_SIGNING_CERTIFICATES
        } else {
            PackageManager.GET_SIGNATURES
        }

    fun isMismatch(context: Context, packageName: String, archive: PackageInfo?): Boolean? {
        if (packageName.isBlank() || archive == null) return null
        val pm = context.packageManager
        if (!isInstalled(pm, packageName)) return false
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                val signers = archive.signingInfo?.apkContentsSigners
                if (signers.isNullOrEmpty()) return null
                val accepted = signers.any { signature ->
                    pm.hasSigningCertificate(
                        packageName,
                        signature.toByteArray(),
                        PackageManager.CERT_INPUT_RAW_X509,
                    )
                }
                !accepted
            } else {
                @Suppress("DEPRECATION")
                val archiveSigs = archive.signatures?.map { it.toCharsString() }?.toSet()
                @Suppress("DEPRECATION")
                val installedSigs = pm.getPackageInfo(packageName, PackageManager.GET_SIGNATURES)
                    .signatures?.map { it.toCharsString() }?.toSet()
                if (archiveSigs.isNullOrEmpty() || installedSigs.isNullOrEmpty()) return null
                archiveSigs != installedSigs
            }
        } catch (e: Exception) {
            Timber.w(e, "Could not compare signatures for $packageName")
            null
        }
    }

    fun isInstalled(context: Context, packageName: String): Boolean =
        packageName.isNotBlank() && isInstalled(context.packageManager, packageName)

    fun extractCertSha256(archive: PackageInfo?): String {
        return try {
            val signers = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                archive?.signingInfo?.apkContentsSigners
            } else {
                @Suppress("DEPRECATION")
                archive?.signatures
            }
            val rawCert = signers?.firstOrNull()?.toByteArray() ?: return ""
            sha256Hex(rawCert)
        } catch (e: Exception) {
            Timber.w(e, "Could not extract cert SHA-256")
            ""
        }
    }

    /**
     * 证书SHA256：受系统PackageManager API限制，受限目录+root场景会cp临时副本，无法做到无缓存
     */
    fun extractCertSha256FromApkFile(context: Context, apkFile: File): String {
        if (!apkFile.exists()) return ""

        var workFile: File? = null
        val targetFile = if (apkFile.canRead()) {
            apkFile
        } else if (Shell.rootAccess()) {
            workFile = createTempApkCacheFile(context, apkFile.absolutePath)
            val copyOk = stageApkViaRootToCache(apkFile.absolutePath, workFile)
            if (!copyOk) return ""
            workFile
        } else {
            return ""
        }

        return try {
            if (!targetFile.exists() || !targetFile.canRead()) return ""
            val fromPm = runCatching {
                val pm = context.packageManager
                val flags = (PackageManager.GET_META_DATA or archiveFlag).toLong()
                val info = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    pm.getPackageArchiveInfo(
                        targetFile.absolutePath,
                        PackageManager.PackageInfoFlags.of(flags),
                    )
                } else {
                    @Suppress("DEPRECATION")
                    pm.getPackageArchiveInfo(targetFile.absolutePath, flags.toInt())
                }
                extractCertSha256(info)
            }.getOrDefault("")
            if (fromPm.isNotBlank()) return fromPm

            val fromJar = runCatching { certSha256FromJar(targetFile) }.getOrDefault("")
            if (fromJar.isNotBlank()) return fromJar

            runCatching { certSha256FromMetaInf(targetFile) }.getOrDefault("")
        } finally {
            workFile?.let { temp -> runCatching { if (temp.exists()) temp.delete() } }
        }
    }

    private fun certSha256FromJar(apkFile: File): String {
        JarFile(apkFile, true).use { jar ->
            val entries = jar.entries()
            while (entries.hasMoreElements()) {
                val entry = entries.nextElement()
                if (entry.isDirectory) continue
                jar.getInputStream(entry).use { input ->
                    val buf = ByteArray(8192)
                    while (input.read(buf) != -1) {
                        // drain stream to populate certs
                    }
                }
                val certs = entry.certificates ?: continue
                if (certs.isEmpty()) continue
                return sha256Hex(certs[0].encoded)
            }
        }
        return ""
    }

    private fun certSha256FromMetaInf(apkFile: File): String {
        ZipFile(apkFile).use { zip ->
            val certEntry = zip.entries().asSequence().firstOrNull { e ->
                val n = e.name
                n.startsWith("META-INF/", ignoreCase = true) &&
                    (
                            n.endsWith(".RSA", ignoreCase = true) ||
                                    n.endsWith(".DSA", ignoreCase = true) ||
                                    n.endsWith(".EC", ignoreCase = true)
                            )
            } ?: return ""
            val bytes = zip.getInputStream(certEntry).use { it.readBytes() }
            val factory = CertificateFactory.getInstance("X.509")
            val certs = factory.generateCertificates(ByteArrayInputStream(bytes))
            val cert = certs.filterIsInstance<X509Certificate>().firstOrNull() ?: return ""
            return sha256Hex(cert.encoded)
        }
    }

    private fun sha256Hex(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        return digest.joinToString("") { b -> "%02x".format(b) }
    }

    private fun isInstalled(pm: PackageManager, packageName: String): Boolean = try {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getPackageInfo(packageName, PackageManager.PackageInfoFlags.of(0L))
        } else {
            @Suppress("DEPRECATION")
            pm.getPackageInfo(packageName, 0)
        }
        true
    } catch (_: PackageManager.NameNotFoundException) {
        false
    }

    // ---------------- 文件完整SHA256 对外主入口【四级降级 FreeFile SuFileInputStream优先无磁盘副本】 ----------------
    /**
     * 获取APK完整文件SHA256（用于VirusTotal）
     * 优先级：
     * 1.普通IO直接读取（文件可读）
     * 2.SuFileInputStream root管道流【FreeFile同款，完全不生成APK磁盘副本，优先】
     * 3.Root shell sha256sum，仅返回哈希字符串，不传输完整文件字节
     * 4.兜底 root‑cp复制cache临时副本
     */
    fun calcWholeFileSha256AutoFallback(context: Context, apkFile: File): String? {
        if (!apkFile.exists()) return null

        // 1.普通可读直接本地IO
        if (apkFile.canRead()) {
            return runCatching { calcSha256Normal(apkFile) }
                .onFailure { Timber.w(it, "calcSha256Normal failed ${apkFile.path}") }
                .getOrNull()
        }

        if (Shell.rootAccess()) {
            // 2.FreeFile方案 SuFileInputStream root管道流，无磁盘APK副本
            val pipeHash = calcSha256BySuPipe(apkFile.absolutePath)
            if (!pipeHash.isNullOrBlank()) return pipeHash
            Timber.d("SuFileInputStream pipe failed, fallback to sha256sum shell")

            // 3.shell sha256sum
            val shellHash = calcFileSha256RootShell(apkFile.absolutePath)
            if (!shellHash.isNullOrBlank()) return shellHash
            Timber.d("sha256sum shell failed, fallback to cp‑cache")

            // 4.兜底复制临时cache副本
            var workFile: File? = null
            return try {
                workFile = createTempApkCacheFile(context, apkFile.absolutePath)
                if (!stageApkViaRootToCache(apkFile.absolutePath, workFile)) return null
                calcSha256Normal(workFile)
            } catch (ex: Exception) {
                Timber.w(ex, "fallback cp‑cache sha256 fail ${apkFile.path}")
                null
            } finally {
                workFile?.run { runCatching { if (exists()) delete() } }
            }
        }
        return null
    }

    /** 普通进程IO计算sha256 */
    private fun calcSha256Normal(file: File): String? {
        FileInputStream(file).use { fis ->
            val digest = MessageDigest.getInstance("SHA-256")
            val buf = ByteArray(8192)
            var read: Int
            while (fis.read(buf).also { read = it } != -1) {
                digest.update(buf, 0, read)
            }
            return digest.digest().joinToString("") { "%02x".format(it) }
        }
    }

    /**
     * FreeFile同款实现：SuFileInputStream root shell管道读取原始路径
     * ✅完全不在磁盘生成APK副本；通过su cat管道输出二进制流，app流式计算哈希
     * ⚠️大APK全部字节流经app进程；部分root环境管道会断开，失败返回null自动降级
     */
    private fun calcSha256BySuPipe(rootRawPath: String): String? {
        if (!Shell.rootAccess()) return null
        return runCatching {
            val suFile = SuFile.open(rootRawPath)
            SuFileInputStream(suFile).use { inputStream ->
                val digest = MessageDigest.getInstance("SHA-256")
                val buf = ByteArray(8192)
                var read: Int
                while (inputStream.read(buf).also { read = it } != -1) {
                    digest.update(buf, 0, read)
                }
                digest.digest().joinToString("") { "%02x".format(it) }
            }
        }.onFailure {
            Timber.w(it, "calcSha256BySuPipe pipe IO failed path=$rootRawPath")
        }.getOrNull()
    }

    /** Root shell sha256sum，仅输出哈希字符串，不传输完整文件 */
    private fun calcFileSha256RootShell(originalFilePath: String): String? {
        if (!Shell.rootAccess()) return null
        return runCatching {
            val quotedPath = shQuote(originalFilePath)
            val execResult = Shell.cmd("sha256sum $quotedPath").exec()
            if (!execResult.isSuccess || execResult.out.isEmpty()) return@runCatching null
            val outputLine = execResult.out.first().trim()
            outputLine.split("\\s+".toRegex()).firstOrNull()
        }.onFailure {
            Timber.w(it, "calcFileSha256RootShell path=$originalFilePath")
        }.getOrNull()
    }

    // -------- 内部辅助工具（同RootApkMetadata实现） --------
    private fun createTempApkCacheFile(context: Context, originalPath: String): File {
        return File(
            context.cacheDir,
            "sigcheck_${originalPath.hashCode().toUInt()}_${Thread.currentThread().id}.apk"
        )
    }

    private fun stageApkViaRootToCache(srcPath: String, dest: File): Boolean {
        dest.parentFile?.mkdirs()
        val src = shQuote(srcPath)
        val dst = shQuote(dest.absolutePath)
        val result = Shell.cmd("cp $src $dst && chmod 644 $dst").exec()
        if (!result.isSuccess || !dest.exists()) {
            val detail = (result.out + result.err).joinToString("\n").ifBlank { "exit=${result.code}" }
            Timber.w("SignatureCheck root cp failed: $detail")
            return false
        }
        return true
    }

    /** shell单引号转义，处理空格、特殊字符，防止shell注入 */
    private fun shQuote(value: String): String =
        "'" + value.replace("'", "'\\''") + "'"
}
