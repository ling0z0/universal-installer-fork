package app.pwhs.universalinstaller.util

import android.content.Context
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import com.topjohnwu.superuser.Shell
import com.topjohnwu.superuser.io.SuFileInputStream
import timber.log.Timber
import java.io.ByteArrayInputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.nio.ByteOrder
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

            // APK Signing Block only needs a handful of seeks, so it runs before the JAR
            // path — that one has to drain every entry just to populate certificates.
            val fromBlock = runCatching { certSha256FromApkSigningBlock(targetFile) }.getOrDefault("")
            if (fromBlock.isNotBlank()) return fromBlock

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

    // ---------------- APK Signature Scheme v2 证书提取 ----------------
    //
    // PackageManager 拿不到、JAR 验签也取不到证书时，直接读 APK Signing Block。
    // 结构（小端）: [区块长度 8][键值对…][区块长度 8]["APK Sig Block 42" 16]
    // 区块紧挨着中央目录之前，定位到 EOCD 后只要几次 seek，不必读整个 APK。

    private const val EOCD_SIG = 0x06054b50
    private const val V2_BLOCK_ID = 0x7109871a
    private const val MAX_PAIRS_BYTES = 64 * 1024 * 1024
    private val apkSigMagic = "APK Sig Block 42".toByteArray(Charsets.UTF_8)

    private fun certSha256FromApkSigningBlock(apk: File): String {
        RandomAccessFile(apk, "r").use { raf ->
            val cdOffset = findCentralDirectoryOffset(raf) ?: return ""
            if (cdOffset < 32L) return ""

            raf.seek(cdOffset - 16L)
            val magic = ByteArray(16)
            raf.readFully(magic)
            if (!magic.contentEquals(apkSigMagic)) return ""

            raf.seek(cdOffset - 24L)
            val sizeOfBlock = readUInt64LE(raf)
            if (sizeOfBlock < 32L || sizeOfBlock > apk.length()) return ""

            val blockStart = cdOffset - sizeOfBlock - 8L
            if (blockStart < 0L) return ""
            raf.seek(blockStart)
            if (readUInt64LE(raf) != sizeOfBlock) return ""

            val pairsLength = (sizeOfBlock - 24L).toInt()
            if (pairsLength <= 0 || pairsLength > MAX_PAIRS_BYTES) return ""
            val pairs = ByteArray(pairsLength)
            raf.readFully(pairs)
            return parseSigningBlockPairs(pairs)
        }
    }

    private fun parseSigningBlockPairs(pairs: ByteArray): String {
        val buf = ByteBuffer.wrap(pairs).order(ByteOrder.LITTLE_ENDIAN)
        while (buf.remaining() >= 12) {
            val pairLength = buf.long
            if (pairLength < 4L || pairLength > buf.remaining()) break
            val id = buf.int
            val valueLength = (pairLength - 4L).toInt()
            if (valueLength < 0 || valueLength > buf.remaining()) break
            val value = ByteArray(valueLength)
            buf.get(value)
            if (id == V2_BLOCK_ID) {
                val cert = firstCertificateFromV2Value(value) ?: continue
                return sha256Hex(cert)
            }
        }
        return ""
    }

    /**
     * v2 块内容: signers（长度前缀序列）→ 首个 signer → signed data（长度前缀）→
     * 依次是 digests 与 certificates（都是长度前缀序列）。
     */
    private fun firstCertificateFromV2Value(block: ByteArray): ByteArray? {
        val buf = ByteBuffer.wrap(block).order(ByteOrder.LITTLE_ENDIAN)
        if (buf.remaining() < 4) return null
        val signersLength = buf.int
        if (signersLength <= 0 || signersLength > buf.remaining()) return null

        if (buf.remaining() < 4) return null
        val signerLength = buf.int
        if (signerLength <= 0 || signerLength > buf.remaining()) return null

        if (buf.remaining() < 4) return null
        val signedDataLength = buf.int
        if (signedDataLength <= 0 || signedDataLength > buf.remaining()) return null
        val signedData = ByteArray(signedDataLength)
        buf.get(signedData)
        return firstCertificateFromSignedData(signedData)
    }

    private fun firstCertificateFromSignedData(signedData: ByteArray): ByteArray? {
        val buf = ByteBuffer.wrap(signedData).order(ByteOrder.LITTLE_ENDIAN)
        if (buf.remaining() < 4) return null
        val digestsLength = buf.int
        if (digestsLength < 0 || digestsLength > buf.remaining()) return null
        buf.position(buf.position() + digestsLength)

        if (buf.remaining() < 4) return null
        val certsLength = buf.int
        if (certsLength <= 0 || certsLength > buf.remaining()) return null
        if (buf.remaining() < 4) return null
        val certLength = buf.int
        if (certLength <= 0 || certLength > buf.remaining()) return null
        val cert = ByteArray(certLength)
        buf.get(cert)
        // 首字节是 X.509 SEQUENCE 标签，用来挡掉明显错位的数据
        if (cert.isEmpty() || cert[0] != 0x30.toByte()) return null
        return cert
    }

    /** 从文件尾部向前找 EOCD，返回中央目录的偏移。 */
    private fun findCentralDirectoryOffset(raf: RandomAccessFile): Long? {
        val length = raf.length()
        val searchStart = (length - 22L - 0xFFFFL).coerceAtLeast(0L)
        var pos = length - 22L
        while (pos >= searchStart) {
            raf.seek(pos)
            if (readUInt32LE(raf) == EOCD_SIG) {
                raf.seek(pos + 16L)
                return readUInt32LE(raf).toLong() and 0xffffffffL
            }
            pos--
        }
        return null
    }

    private fun readUInt32LE(raf: RandomAccessFile): Int {
        val b0 = raf.read() and 0xff
        val b1 = raf.read() and 0xff
        val b2 = raf.read() and 0xff
        val b3 = raf.read() and 0xff
        return b0 or (b1 shl 8) or (b2 shl 16) or (b3 shl 24)
    }

    private fun readUInt64LE(raf: RandomAccessFile): Long {
        val lo = readUInt32LE(raf).toLong() and 0xffffffffL
        val hi = readUInt32LE(raf).toLong() and 0xffffffffL
        return lo or (hi shl 32)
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

    // ---------------- Uri 入口：受限目录 / content:// 兜底 ----------------
    /**
     * 供 InstallVirusTotalHelper.computeSha256 在 ContentResolver 直接读流失败时回落。
     * 顺序：
     *  1. file:// → 直接拿 path 走 [calcWholeFileSha256AutoFallback]
     *  2. content:// 解析真实路径(_data / DocumentsProvider docId) → 同上
     *  3. 拿不到真实路径但 Resolver 仍能开流 → 落盘 cache 再算
     * 全失败返回 null，由上层显示"无法读取"。
     */
    fun calcWholeFileSha256AutoFallback(context: Context, uri: Uri): String? {
        // 1. file://
        if (uri.scheme == "file") {
            uri.path?.let { path ->
                if (File(path).exists()) {
                    calcWholeFileSha256AutoFallback(context, File(path))?.let { return it }
                }
            }
        }

        // 2. content:// 解析真实路径
        val realPath = resolveRealPathFromUri(context, uri)
        if (realPath != null && File(realPath).exists()) {
            calcWholeFileSha256AutoFallback(context, File(realPath))?.let { return it }
        }

        // 3. Resolver 落盘 cache 兜底（Resolver 尚能开流时用）
        var cacheFile: File? = null
        return try {
            cacheFile = File(
                context.cacheDir,
                "sigcheck_uri_${uri.toString().hashCode().toUInt()}_${Thread.currentThread().id}.apk"
            )
            if (!stageUriViaResolverToCache(context, uri, cacheFile)) return null
            calcWholeFileSha256AutoFallback(context, cacheFile)
        } catch (e: Exception) {
            Timber.w(e, "calcWholeFileSha256AutoFallback(uri) failed uri=$uri")
            null
        } finally {
            cacheFile?.run { runCatching { if (exists()) delete() } }
        }
    }

    /** content:// → 文件系统真实路径，解析不到返回 null */
    private fun resolveRealPathFromUri(context: Context, uri: Uri): String? {
        if (uri.scheme == "file") return uri.path
        if (uri.scheme != "content") return null

        // 2a. FileProvider / 部分 provider 暴露 _data
        runCatching {
            context.contentResolver.query(uri, arrayOf("_data"), null, null, null)?.use { c ->
                if (c.moveToFirst()) {
                    val idx = c.getColumnIndexOrThrow("_data")
                    val p = c.getString(idx)
                    if (!p.isNullOrBlank()) return p
                }
            }
        }.onFailure { Timber.w(it, "resolveRealPathFromUri _data query failed uri=$uri") }

        // 2b. ExternalStorageProvider: documentId 形如 "primary:Download/x.apk" / "XXXX-XXXX:..."
        runCatching {
            val docId = uri.lastPathSegment ?: return null
            val sep = docId.indexOf(':')
            if (sep > 0) {
                val vol = docId.substring(0, sep)
                val rel = docId.substring(sep + 1)
                val base = when (vol) {
                    "primary", "home" -> "/sdcard"
                    else -> "/storage/$vol"
                }
                return "$base/$rel"
            }
        }.onFailure { Timber.w(it, "resolveRealPathFromUri docId parse failed uri=$uri") }

        return null
    }

    /** 通过 ContentResolver 把 URI 落盘到 cache（Resolver 能读时用），失败返回 false */
    private fun stageUriViaResolverToCache(context: Context, uri: Uri, dest: File): Boolean {
        dest.parentFile?.mkdirs()
        return runCatching {
            context.contentResolver.openInputStream(uri)?.use { input ->
                FileOutputStream(dest).use { out -> input.copyTo(out) }
            } ?: return false
            dest.exists() && dest.length() > 0L
        }.onFailure {
            Timber.w(it, "stageUriViaResolverToCache failed uri=$uri")
            false
        }.getOrNull() ?: false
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
     * ✅完全不在磁盘生成APK副本，优先于 sha256sum / cp-cache。
     */
    private fun calcSha256BySuPipe(originalFilePath: String): String? {
        if (!Shell.rootAccess()) return null
        return runCatching {
            SuFileInputStream.open(originalFilePath).use { input ->
                val digest = MessageDigest.getInstance("SHA-256")
                val buf = ByteArray(8192)
                var read: Int
                while (input.read(buf).also { read = it } != -1) {
                    digest.update(buf, 0, read)
                }
                digest.digest().joinToString("") { "%02x".format(it) }
            }
        }.onFailure {
            Timber.w(it, "calcSha256BySuPipe pipe IO failed path=$originalFilePath")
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
