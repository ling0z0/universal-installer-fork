package app.pwhs.universalinstaller.util

import android.content.Context
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.content.ContentResolver
import android.net.Uri
import android.os.Build
import com.topjohnwu.superuser.Shell
import com.topjohnwu.superuser.io.SuFile
import com.topjohnwu.superuser.io.SuFileInputStream
import timber.log.Timber
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.InputStream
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
            PackageManager.GET_SIGNING_CERTIFICATES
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
            val signers = if (Build.VERSION_CODES.P <= Build.VERSION.SDK_INT) {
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
     * 证书SHA256：受限目录场景优先【零副本】——root 精确区间读取 APK Signing Block
     * 解析 v2 证书；仅 v1 / getPackageArchiveInfo 这类只能吃 File 的兜底路径才做
     * 一份用后即删的临时副本。整文件 SHA-256 主路径完全不走这里。
     */
    fun extractCertSha256FromApkFile(context: Context, apkFile: File): String {
        if (apkFile.canRead()) {
            return extractCertSha256FromLocalFile(context, apkFile)
        }

        if (Shell.rootAccess()) {
            val fromBlockRoot = runCatching {
                certSha256FromApkSigningBlockRoot(apkFile.absolutePath)
            }.getOrDefault("")
            if (fromBlockRoot.isNotBlank()) return fromBlockRoot

            val temp = copyApkToCacheForParsing(context, apkFile.absolutePath) ?: return ""
            return try {
                extractCertSha256FromLocalFile(context, temp)
            } finally {
                runCatching { if (temp.exists()) temp.delete() }
            }
        }

        return ""
    }

    /** 本地可读文件的证书提取：PM → v2 → v1(Jar) → v1(META-INF) */
    private fun extractCertSha256FromLocalFile(context: Context, file: File): String {
        if (!file.exists() || !file.canRead()) return ""
        val fromPm = runCatching {
            val pm = context.packageManager
            val flags = (PackageManager.GET_META_DATA or archiveFlag).toLong()
            val info = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getPackageArchiveInfo(
                    file.absolutePath,
                    PackageManager.PackageInfoFlags.of(flags),
                )
            } else {
                @Suppress("DEPRECATION")
                pm.getPackageArchiveInfo(file.absolutePath, flags.toInt())
            }
            extractCertSha256(info)
        }.getOrDefault("")
        if (fromPm.isNotBlank()) return fromPm

        val fromBlock = runCatching { certSha256FromApkSigningBlock(file) }.getOrDefault("")
        if (fromBlock.isNotBlank()) return fromBlock

        val fromJar = runCatching { certSha256FromJar(file) }.getOrDefault("")
        if (fromJar.isNotBlank()) return fromJar

        return runCatching { certSha256FromMetaInf(file) }.getOrDefault("")
    }

    /**
     * 仅用于证书解析：root shell 把受限路径 APK 复制到 cache，返回该文件；失败返回 null。
     * 调用方负责用后删除。SHA-256 计算不走这里（那条路径是零副本的）。
     */
    private fun copyApkToCacheForParsing(context: Context, originalPath: String): File? {
        val dest = File(
            context.cacheDir,
            "sigcheck_cert_${originalPath.hashCode().toUInt()}_${Thread.currentThread().id}.apk"
        )
        dest.parentFile?.mkdirs()
        val src = shQuote(originalPath)
        val dst = shQuote(dest.absolutePath)
        // 修正：不再依赖 Shell.cmd(...).exec() 在管道/多命令下的返回类型，
        // 拆成两条独立同步命令，逐条检查 Shell.Result。
        val cpResult = Shell.cmd("cp $src $dst").exec()
        if (!cpResult.isSuccess) {
            Timber.w("SignatureCheck copyApkToCacheForParsing cp failed: ${(cpResult.out + cpResult.err).joinToString("\n")}")
            runCatching { if (dest.exists()) dest.delete() }
            return null
        }
        val chmodResult = Shell.cmd("chmod 644 $dst").exec()
        if (!chmodResult.isSuccess) {
            Timber.w("SignatureCheck copyApkToCacheForParsing chmod failed: ${(chmodResult.out + chmodResult.err).joinToString("\n")}")
            runCatching { if (dest.exists()) dest.delete() }
            return null
        }
        if (dest.exists() && dest.length() > 0L) return dest
        runCatching { if (dest.exists()) dest.delete() }
        return null
    }

    // ---------------- v2 证书：root 精确区间读取（零副本） ----------------

    private fun fileSizeRootShell(path: String): Long? {
        if (!Shell.rootAccess()) return null
        return runCatching {
            val res = Shell.cmd("stat -c %s ${shQuote(path)}").exec()
            if (!res.isSuccess) return null
            res.out.firstOrNull()?.trim()?.toLongOrNull()
        }.getOrNull()
    }

    /**
     * 读取 [offset, offset + length) 的原始字节；不落盘、不整文件传输。
     * 修正：用 dd 单独完成精确区间读取，不再把 tail | head 管道塞进 Shell.cmd，
     * 避免管道命令导致 .exec() 返回类型不符合预期。
     */
    private fun readRangeRootShell(path: String, offset: Long, length: Int): ByteArray? {
        if (!Shell.rootAccess() || offset < 0L || length <= 0) return null
        val cmd = "dd if=${shQuote(path)} bs=1 skip=$offset count=$length 2>/dev/null"
        return runCatching {
            val bos = ByteArrayOutputStream()
            Shell.cmd(cmd).to(bos).exec()
            bos.toByteArray().takeIf { it.isNotEmpty() }
        }.getOrNull()
    }

    /** 受限目录下零副本解析 v2 证书；不生成任何磁盘副本 */
    private fun certSha256FromApkSigningBlockRoot(path: String): String {
        val size = fileSizeRootShell(path) ?: return ""
        if (size < 32L) return ""

        val tailLen = minOf(size, 0xFFFFL + 22L).toInt()
        val tail = readRangeRootShell(path, size - tailLen, tailLen) ?: return ""
        val cdOffset = findEocdCdOffset(tail) ?: return ""
        if (cdOffset < 32L || cdOffset > size) return ""

        val trailer = readRangeRootShell(path, cdOffset - 24L, 24) ?: return ""
        if (trailer.size < 24) return ""
        val tb = ByteBuffer.wrap(trailer).order(ByteOrder.LITTLE_ENDIAN)
        val sizeOfBlock = tb.long
        if (sizeOfBlock < 32L || sizeOfBlock > size) return ""
        val magic = ByteArray(16)
        tb.get(magic)
        if (!magic.contentEquals(apkSigMagic)) return ""

        val blockStart = cdOffset - sizeOfBlock - 8L
        if (blockStart < 0L) return ""
        val total = sizeOfBlock + 8L
        if (total > Int.MAX_VALUE || total > MAX_PAIRS_BYTES + 32L) return ""
        val block = readRangeRootShell(path, blockStart, total.toInt()) ?: return ""
        if (block.size.toLong() < total) return ""

        val bb = ByteBuffer.wrap(block).order(ByteOrder.LITTLE_ENDIAN)
        if (bb.long != sizeOfBlock) return ""
        val pairsLength = (sizeOfBlock - 24L).toInt()
        if (pairsLength <= 0 || pairsLength > MAX_PAIRS_BYTES) return ""
        if (bb.remaining() < pairsLength) return ""
        val pairs = ByteArray(pairsLength)
        bb.get(pairs)
        return parseSigningBlockPairs(pairs)
    }

    private fun findEocdCdOffset(buf: ByteArray): Long? {
        var i = buf.size - 22
        while (i >= 0) {
            if (buf[i] == 0x50.toByte() && buf[i + 1] == 0x4b.toByte() &&
                buf[i + 2] == 0x05.toByte() && buf[i + 3] == 0x06.toByte()
            ) {
                val p = i + 16
                if (p + 4 <= buf.size) {
                    return (buf[p].toLong() and 0xff) or
                            ((buf[p + 1].toLong() and 0xff) shl 8) or
                            ((buf[p + 2].toLong() and 0xff) shl 16) or
                            ((buf[p + 3].toLong() and 0xff) shl 24)
                }
            }
            i--
        }
        return null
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
        if (cert.isEmpty() || cert[0] != 0x30.toByte()) return null
        return cert
    }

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

    // ---------------- 完整文件 SHA-256：零副本读流方案 ----------------

    fun calcWholeFileSha256(context: Context, uri: Uri): String? {
        if (uri.scheme == ContentResolver.SCHEME_CONTENT) {
            val t0 = System.currentTimeMillis()
            val hash = runCatching {
                context.contentResolver.openInputStream(uri)?.use { digestStream(it) }
            }.onFailure { Timber.w(it, "calcWholeFileSha256 resolver open failed uri=$uri") }
                .getOrNull()
            if (!hash.isNullOrBlank()) {
                Timber.d("calcWholeFileSha256 hit=strategy1_content cost=${System.currentTimeMillis() - t0}ms uri=$uri")
                return hash
            }
            Timber.d("calcWholeFileSha256 miss=strategy1_content cost=${System.currentTimeMillis() - t0}ms uri=$uri")
        }

        val path = when (uri.scheme) {
            "file" -> uri.path
            ContentResolver.SCHEME_CONTENT -> resolveRealPathFromUri(context, uri)
            else -> null
        }
        if (path != null) {
            val file = File(path)
            if (file.canRead()) {
                val t0 = System.currentTimeMillis()
                val hash = runCatching { digestStream(FileInputStream(file)) }
                    .onFailure { Timber.w(it, "calcWholeFileSha256 normal read failed path=$path") }
                    .getOrNull()
                if (!hash.isNullOrBlank()) {
                    Timber.d("calcWholeFileSha256 hit=strategy2a_normal cost=${System.currentTimeMillis() - t0}ms path=$path")
                    return hash
                }
            }
            if (Shell.rootAccess()) {
                val t0 = System.currentTimeMillis()
                val shellHash = calcFileSha256RootShell(path)
                if (!shellHash.isNullOrBlank()) {
                    Timber.d("calcWholeFileSha256 hit=strategy2b_root_shell cost=${System.currentTimeMillis() - t0}ms path=$path")
                    return shellHash
                }
                Timber.d("calcWholeFileSha256 miss=strategy2b_root_shell cost=${System.currentTimeMillis() - t0}ms path=$path")

                // 修正：SuFileInputStream 构造函数在 libsu 6.0.0 已移除，
                // 必须改用静态 open() 方法；它返回 InputStream，直接可用于 digestStream。
                val t1 = System.currentTimeMillis()
                val pipeHash = runCatching {
                    SuFileInputStream.open(SuFile(path)).use { digestStream(it) }
                }.onFailure { Timber.w(it, "calcWholeFileSha256 su pipe failed path=$path") }
                    .getOrNull()
                if (!pipeHash.isNullOrBlank()) {
                    Timber.d("calcWholeFileSha256 hit=strategy2c_su_pipe cost=${System.currentTimeMillis() - t1}ms path=$path")
                    return pipeHash
                }
                Timber.d("calcWholeFileSha256 miss=strategy2c_su_pipe cost=${System.currentTimeMillis() - t1}ms path=$path")
            }
        }

        return null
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

    private fun shQuote(value: String): String =
        "'" + value.replace("'", "'\\''") + "'"
}
