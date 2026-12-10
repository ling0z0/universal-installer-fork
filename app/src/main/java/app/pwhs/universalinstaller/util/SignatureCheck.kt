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
        // A. 进程本身可读：本地文件直读，原逻辑不变
        if (apkFile.canRead()) {
            return extractCertSha256FromLocalFile(context, apkFile)
        }
        
        // B. 不可读 + 有 root：先零副本解析 v2（现代 APK 99% 覆盖）
        if (Shell.rootAccess()) {
            val fromBlockRoot = runCatching {
                certSha256FromApkSigningBlockRoot(apkFile.absolutePath)
            }.getOrDefault("")
            if (fromBlockRoot.isNotBlank()) return fromBlockRoot
            
            // C. v2 拿不到（纯 v1 / PM-only）→ 临时副本兜底，用完即删
            val temp = copyApkToCacheForParsing(context, apkFile.absolutePath) ?: return ""
            return try {
                extractCertSha256FromLocalFile(context, temp)
            } finally {
                runCatching { if (temp.exists()) temp.delete() }
            }
        }
        
        // D. 无 root 且不可读：无法读取，绝不造副本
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
        val result = Shell.cmd("cp $src $dst && chmod 644 $dst").exec()
        if (result.isSuccess && dest.exists() && dest.length() > 0L) return dest
        val detail = (result.out + result.err).joinToString("\n").ifBlank { "exit=${result.code}" }
        Timber.w("SignatureCheck copyApkToCacheForParsing failed: $detail")
        runCatching { if (dest.exists()) dest.delete() }
        return null
    }
    
    // ---------------- v2 证书：root 精确区间读取（零副本） ----------------
    //
    // 受限目录下 /storage/emulated/0/Android/data/<pkg>/... 普通进程无法 open，
    // 但 root shell 可以 stat/cat。这里只按精确 offset/length 读小块区间：
    //   - 末尾 ≤64KB+22B（找 EOCD）
    //   - Sig Block 尾部 24B（sizeOfBlock + magic）
    //   - 整个 Sig Block（通常几 KB）
    // 全程只回传这几段原始字节，不整文件传输、不落盘。
    // v1（JarFile/ZipFile）与 getPackageArchiveInfo 只吃 File 路径，无法零副本，
    // 由 extractCertSha256FromApkFile 用临时副本兜底。
    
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
     * 依赖 toybox/busybox 的 `tail -c +N`（1-based）与 `head -c L`。
     * libsu 的 Job.to(OutputStream) 只捕获 stdout（原始字节），stderr 不会混入。
     */
    private fun readRangeRootShell(path: String, offset: Long, length: Int): ByteArray? {
        if (!Shell.rootAccess() || offset < 0L || length <= 0) return null
        val cmd = "tail -c +${offset + 1} ${shQuote(path)} | head -c $length"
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
        
        // 1) 末尾 max(size, 64KB+22B) 找 EOCD（EOCD 后最多 0xFFFF 字节注释）
        val tailLen = minOf(size, 0xFFFFL + 22L).toInt()
        val tail = readRangeRootShell(path, size - tailLen, tailLen) ?: return ""
        val cdOffset = findEocdCdOffset(tail) ?: return ""
        if (cdOffset < 32L || cdOffset > size) return ""
        
        // 2) Sig Block 尾部 24B：sizeOfBlock(8) + magic(16)
        val trailer = readRangeRootShell(path, cdOffset - 24L, 24) ?: return ""
        if (trailer.size < 24) return ""
        val tb = ByteBuffer.wrap(trailer).order(ByteOrder.LITTLE_ENDIAN)
        val sizeOfBlock = tb.long
        if (sizeOfBlock < 32L || sizeOfBlock > size) return ""
        val magic = ByteArray(16)
        tb.get(magic)
        if (!magic.contentEquals(apkSigMagic)) return ""
        
        // 3) 整个 Sig Block：[blockStart, cdOffset)，长度 = sizeOfBlock + 8
        val blockStart = cdOffset - sizeOfBlock - 8L
        if (blockStart < 0L) return ""
        val total = sizeOfBlock + 8L
        if (total > Int.MAX_VALUE || total > MAX_PAIRS_BYTES + 32L) return ""
        val block = readRangeRootShell(path, blockStart, total.toInt()) ?: return ""
        if (block.size.toLong() < total) return ""
        
        val bb = ByteBuffer.wrap(block).order(ByteOrder.LITTLE_ENDIAN)
        if (bb.long != sizeOfBlock) return "" // 校验 leading size
        val pairsLength = (sizeOfBlock - 24L).toInt()
        if (pairsLength <= 0 || pairsLength > MAX_PAIRS_BYTES) return ""
        if (bb.remaining() < pairsLength) return ""
        val pairs = ByteArray(pairsLength)
        bb.get(pairs)
        return parseSigningBlockPairs(pairs) // 复用现有解析
    }
    
    /** 从尾部缓冲定位 EOCD，返回 central directory offset */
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
    //
    // Android 11+ 起，普通应用对自己之外的 Android/data/<pkg>/... 没有执行权限，
    // 连 stat/open 都被内核拒绝（libcore BlockGuardOs.open EACCES）。任何基于
    // 路径的 exists()/canRead()/FileInputStream 都会失败；cp/dd 到 cache 既产生
    // 全量磁盘副本、也常被同样的权限拒绝。
    //
    // 可行且不落盘的两条路：
    //   A. content:// + 已授予的 URI 权限（SAF / 系统选择器 / 外部 App 分享 /
    //      MediaStore）——由 provider 代开 fd，绕过本应用的路径权限检查。
    //   B. file:// 且进程本身可读 → 本地流；不可读但有 root → root shell sha256sum
    //      管道流（root fd 读原路径），全程不生成磁盘副本。
    // 两条都走不通时返回 null，由上层显示“无法读取”，绝不造副本。
    
    /**
     * 计算 APK 完整 SHA-256（用于 VirusTotal）。
     * @return 64 位小写十六进制；无法读取时返回 null
     */
    fun calcWholeFileSha256(context: Context, uri: Uri): String? {
        // 策略 1（优先）：content:// + 已授予的 URI 权限，由 provider 代开 fd。
        // 分享/SAF/系统选择器拿到的 URI 走这条，效果最好——不依赖 root、不依赖路径权限，
        // 也是“分享能读到哈希、应用自扫读不到”的本质差异，故排在最前。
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
        
        // 策略 2：file:// 或 content:// 解析出的真实路径
        val path = when (uri.scheme) {
            "file" -> uri.path
            ContentResolver.SCHEME_CONTENT -> resolveRealPathFromUri(context, uri)
            else -> null
        }
        if (path != null) {
            val file = File(path)
            // 2a. 进程本身可读（普通目录）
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
                // 2b. root shell sha256sum 读原路径：adb 实测对 /storage/emulated/0/Android/data
                // 受限路径可直接出哈希，零副本、只回传哈希字符串（含 pass_through 重写兜底）。
                // 只依赖 Shell.cmd（libsu 6.0.0 稳定 API），是受限目录唯一确定可行的零副本路径。
                val t0 = System.currentTimeMillis()
                val shellHash = calcFileSha256RootShell(path)
                if (!shellHash.isNullOrBlank()) {
                    Timber.d("calcWholeFileSha256 hit=strategy2b_root_shell cost=${System.currentTimeMillis() - t0}ms path=$path")
                    return shellHash
                }
                Timber.d("calcWholeFileSha256 miss=strategy2b_root_shell cost=${System.currentTimeMillis() - t0}ms path=$path")
                // 2c. 再退一步：SuFileInputStream root 管道流（同样不落盘）
                val t1 = System.currentTimeMillis()
                val pipeHash = runCatching { digestStream(SuFileInputStream(SuFile(path))) }
                .onFailure { Timber.w(it, "calcWholeFileSha256 su pipe failed path=$path") }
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
    
    /**
     * Root shell 直接 sha256sum 原路径，仅回传哈希字符串，不传输/不落盘任何文件副本。
     * 先试原路径，再对 /storage/emulated/0 与 /sdcard 前缀做 pass_through 重写兜底
     * （个别 ROM 的 FUSE 连 root 都拦 /storage 时，改走 /mnt/pass_through/0/emulated/0）。
     */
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
    
    /** 原路径 + pass_through 重写变体，去重保序 */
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
    
    /** 从 sha256sum 输出行捡首个 64 位十六进制 token，兼容 "hash  path" 与纯 hash */
    private fun extractHex64(line: String): String? {
        val t = line.trim()
        if (t.matches(Regex("[0-9a-fA-F]{64}"))) return t.lowercase()
        return Regex("[0-9a-fA-F]{64}").find(t)?.value?.lowercase()
    }
    
    /** content:// → 真实路径；仅作为 root 管道流的路径输入，绝不据此造副本 */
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
