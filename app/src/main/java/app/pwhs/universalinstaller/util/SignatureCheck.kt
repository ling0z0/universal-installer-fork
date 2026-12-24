package app.pwhs.universalinstaller.util

import android.content.Context
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import com.topjohnwu.superuser.Shell
import timber.log.Timber
import java.io.ByteArrayInputStream
import java.io.File
import java.io.RandomAccessFile
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.jar.JarFile
import java.util.zip.ZipFile
import java.security.interfaces.DSAPublicKey
import java.security.interfaces.ECPublicKey
import java.security.interfaces.RSAPublicKey

data class SignatureCertInfo(
    val subject: String,
    val issuer: String,
    val sha256: String,
    val sha1: String,
    val algorithm: String,
    val validFromMs: Long,
    val validUntilMs: Long,
    val md5: String = "",
    val serialNumber: String = "",
    val publicKeyAlgorithm: String = "",
    val publicKeyBitLength: Int = 0,
    val version: Int = 0,
    val signingSchemes: List<String> = emptyList(),
    val isSelfSigned: Boolean = false,
    val isDebugCertificate: Boolean = false,
) {
    val formattedSha256: String
        get() = sha256.uppercase().chunked(2).joinToString(":")

    val formattedSha1: String
        get() = sha1.uppercase().chunked(2).joinToString(":")

    val formattedMd5: String
        get() = md5.uppercase().chunked(2).joinToString(":")
}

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

    /** Parses detailed X.509 metadata from raw DER certificate bytes. */
    fun extractCertInfoFromBytes(
        rawCert: ByteArray,
        signingSchemes: List<String> = emptyList(),
    ): SignatureCertInfo? {
        if (rawCert.isEmpty()) return null
        return try {
            val factory = CertificateFactory.getInstance("X.509")
            val x509 = factory.generateCertificate(ByteArrayInputStream(rawCert)) as? X509Certificate
                ?: return null
            val sha256 = MessageDigest.getInstance("SHA-256")
                .digest(rawCert)
                .joinToString("") { "%02x".format(it) }
            val sha1 = MessageDigest.getInstance("SHA-1")
                .digest(rawCert)
                .joinToString("") { "%02x".format(it) }
            val md5 = MessageDigest.getInstance("MD5")
                .digest(rawCert)
                .joinToString("") { "%02x".format(it) }
            val subject = x509.subjectX500Principal?.name.orEmpty()
            val issuer = x509.issuerX500Principal?.name.orEmpty()
            val pubKey = x509.publicKey
            val keyBitLength = when (pubKey) {
                is RSAPublicKey -> pubKey.modulus.bitLength()
                is ECPublicKey -> pubKey.params?.order?.bitLength() ?: 0
                is DSAPublicKey -> pubKey.params?.p?.bitLength() ?: 0
                else -> 0
            }
            val serialHex = x509.serialNumber?.toString(16)?.uppercase().orEmpty()
            val isSelfSigned = subject.isNotBlank() && subject == issuer
            val isDebug = subject.contains("CN=Android Debug", ignoreCase = true) &&
                subject.contains("O=Android", ignoreCase = true)
            SignatureCertInfo(
                subject = subject,
                issuer = issuer,
                sha256 = sha256,
                sha1 = sha1,
                algorithm = x509.sigAlgName.orEmpty(),
                validFromMs = x509.notBefore?.time ?: 0L,
                validUntilMs = x509.notAfter?.time ?: 0L,
                md5 = md5,
                serialNumber = serialHex,
                publicKeyAlgorithm = pubKey?.algorithm.orEmpty(),
                publicKeyBitLength = keyBitLength,
                version = x509.version,
                signingSchemes = signingSchemes,
                isSelfSigned = isSelfSigned,
                isDebugCertificate = isDebug,
            )
        } catch (e: Exception) {
            Timber.w(e, "Could not parse X.509 certificate info")
            null
        }
    }

    /** Parses detailed X.509 metadata from the first signing certificate of [archive]. */
    fun extractCertInfo(
        archive: PackageInfo?,
        signingSchemes: List<String> = emptyList(),
    ): SignatureCertInfo? {
        return try {
            val rawCert = firstSignerBytes(archive) ?: return null
            extractCertInfoFromBytes(rawCert, signingSchemes)
        } catch (e: Exception) {
            Timber.w(e, "Could not extract certificate bytes")
            null
        }
    }

    /** Extracts X.509 certificate metadata for the currently installed [packageName], if present. */
    fun extractInstalledCertInfo(context: Context, packageName: String): SignatureCertInfo? {
        if (packageName.isBlank()) return null
        return try {
            val pm = context.packageManager
            val pkgInfo = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getPackageInfo(packageName, PackageManager.PackageInfoFlags.of(archiveFlag.toLong()))
            } else {
                @Suppress("DEPRECATION")
                pm.getPackageInfo(packageName, archiveFlag)
            }
            extractCertInfo(pkgInfo)
        } catch (e: Exception) {
            Timber.w(e, "Could not extract installed cert info for $packageName")
            null
        }
    }

    /**
     * 受限目录 APK → 证书 SHA-256。
     * 证书解析需要随机寻址（PackageManager / JarFile / RandomAccessFile），
     * 只能做一份用后即删的 cache 副本，这是 API 硬约束，不是设计选择。
     */
    fun extractCertSha256FromApkFile(context: Context, apkFile: File): String {
        val targetFile = if (apkFile.canRead()) {
            apkFile
        } else if (Shell.rootAccess()) {
            copyApkToCacheForParsing(context, apkFile.absolutePath)
        } else {
            return ""
        }
        if (targetFile == null || !targetFile.exists() || !targetFile.canRead()) return ""
        val workFile = if (targetFile == apkFile) null else targetFile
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
            val fromBlock = runCatching { certSha256FromApkSigningBlock(targetFile) }.getOrDefault("")
            if (fromBlock.isNotBlank()) return fromBlock
            val fromJar = runCatching { certSha256FromJar(targetFile) }.getOrDefault("")
            if (fromJar.isNotBlank()) return fromJar
            runCatching { certSha256FromMetaInf(targetFile) }.getOrDefault("")
        } finally {
            workFile?.let { temp -> runCatching { if (temp.exists()) temp.delete() } }
        }
    }

    /**
     * 仅用于证书解析：root shell 把受限路径 APK 复制到 cache，返回该文件；失败返回 null。
     * 这是全项目唯一保留的"全文件复制"路径——证书解析无法流式，API 硬约束。
     */
    private fun copyApkToCacheForParsing(context: Context, originalPath: String): File? {
        val dest = File(
            context.cacheDir,
            "sigcheck_cert_${originalPath.hashCode().toUInt()}_${Thread.currentThread().id}.apk",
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
        val buf = java.nio.ByteBuffer.wrap(pairs).order(java.nio.ByteOrder.LITTLE_ENDIAN)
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
        val buf = java.nio.ByteBuffer.wrap(block).order(java.nio.ByteOrder.LITTLE_ENDIAN)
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
        val buf = java.nio.ByteBuffer.wrap(signedData).order(java.nio.ByteOrder.LITTLE_ENDIAN)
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

    private fun firstSignerBytes(archive: PackageInfo?): ByteArray? {
        val signers = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            archive?.signingInfo?.apkContentsSigners
        } else {
            @Suppress("DEPRECATION")
            archive?.signatures
        }
        return signers?.firstOrNull()?.toByteArray()
    }

    private fun sha1Hex(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-1").digest(bytes)
        return digest.joinToString("") { b -> "%02x".format(b) }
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

    // ---------------- 完整文件 SHA-256：改调 accessor ----------------

    /**
     * 计算 APK 完整 SHA-256 —— 零副本。
     * 实际逻辑全在 [app.pwhs.core.util.ApkContentAccessor] 里（resolver → FileInputStream → root → SuFile 管道），
     * SignatureCheck 只做薄封装，避免和 LibsuApkContentAccessor 各维护一份 root 逻辑。
     */
    fun calcWholeFileSha256(
        context: Context,
        uri: Uri,
        contentAccessor: app.pwhs.core.util.ApkContentAccessor? = null,
    ): String? {
        // 优先用注入的 accessor（DI 单例，root 探测只做一次）
        contentAccessor?.let { return it.sha256(context, uri)?.sha256 }
        // 调用方没注入时，懒创建一个（只 hash 一次的场景，可接受）
        return app.pwhs.universalinstaller.util.LibsuApkContentAccessor()
            .sha256(context, uri)?.sha256
    }

    private fun shQuote(value: String): String =
        "'" + value.replace("'", "'\\''") + "'"
}
