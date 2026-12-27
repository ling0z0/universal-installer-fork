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
        // 受限路径（别的应用的 Android/data、/data/data）：不落盘，走 accessor 尾部窗口读签名块。
        if (!apkFile.canRead()) {
            return RestrictedApkReader.certSha256(context, Uri.fromFile(apkFile))
        }
        val targetFile = apkFile
        if (!targetFile.exists() || !targetFile.canRead()) return ""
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
        } catch (t: Throwable) {
            Timber.w(t, "extractCertSha256FromApkFile failed for %s", apkFile.absolutePath)
            ""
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

/**
 * 受限目录（别的应用的 Android/data、/data/data）里的安装包，本 uid 一个字节都读不到、
 * PackageManager / ZipFile / JarFile 全部不可用。
 *
 * 这里只用 [app.pwhs.core.util.ApkContentAccessor]（root 通道）在内存里取两块东西：
 * 1. `AndroidManifest.xml` 条目 → [BinaryXmlDecoder] 反编译成文本 → 正则取包名/版本/权限等；
 * 2. 文件尾部窗口 → APK Signing Block v2/v3 → 证书。
 *
 * 全程不产生临时文件，替换掉原来 `root_meta_*` / `sigcheck_cert_*` 的整包复制。
 */
internal object RestrictedApkReader {

    private val TAIL_WINDOWS = intArrayOf(
        64 * 1024,
        512 * 1024,
        4 * 1024 * 1024,
        16 * 1024 * 1024,
    )

    data class Meta(
        val packageName: String = "",
        val appLabel: String = "",
        val versionName: String = "",
        val versionCode: Long = 0L,
        val minSdk: Int = 0,
        val targetSdk: Int = 0,
        val compileSdk: Int = 0,
        val permissions: List<String> = emptyList(),
        val isDebuggable: Boolean = false,
        val allowBackup: Boolean = true,
        val usesCleartextTraffic: Boolean = false,
        val isTestOnly: Boolean = false,
        val extractNativeLibs: Boolean = false,
        val hasNetworkSecurityConfig: Boolean = false,
        val manifestXml: String = "",
    )

    fun contentAccessor(): app.pwhs.core.util.ApkContentAccessor? =
        runCatching { org.koin.core.context.GlobalContext.get().get<app.pwhs.core.util.ApkContentAccessor>() }
            .getOrNull()
            ?: runCatching { LibsuApkContentAccessor() }.getOrNull()

    fun manifestXml(context: Context, uri: Uri): String? {
        val accessor = contentAccessor() ?: return null
        return runCatching {
            accessor.openStream(context, uri)?.use { input ->
                val zip = java.util.zip.ZipInputStream(input)
                var entry = zip.nextEntry
                while (entry != null && entry.name != "AndroidManifest.xml") {
                    zip.closeEntry()
                    entry = zip.nextEntry
                }
                if (entry == null) {
                    null
                } else {
                    val bytes = zip.readBytes()
                    if (bytes.size >= 8 && bytes[0].toInt() and 0xFF == 0x03 && bytes[1].toInt() == 0) {
                        app.pwhs.universalinstaller.presentation.manage.inspector.BinaryXmlDecoder
                            .decode(bytes)
                    } else {
                        String(bytes, Charsets.UTF_8).takeIf { it.trimStart().startsWith("<") }
                    }
                }
            }
        }.getOrNull()
    }

    fun meta(context: Context, uri: Uri): Meta? {
        val xml = manifestXml(context, uri) ?: return null
        fun attr(name: String): String? =
            Regex(name + "\\s*=\\s*\"([^\"]*)\"").find(xml)?.groupValues?.getOrNull(1)

        fun boolAttr(name: String, fallback: Boolean): Boolean =
            when (attr(name)?.lowercase()) {
                "true" -> true
                "false" -> false
                else -> fallback
            }

        val packageName = attr("package").orEmpty().let {
            if (it.isNotBlank()) it else Regex("<manifest[^>]*package=\"([^\"]+)\"")
                .find(xml)?.groupValues?.getOrNull(1).orEmpty()
        }
        if (packageName.isBlank()) return null

        val permissions = Regex("<uses-permission[^>]*?name\\s*=\\s*\"([^\"]+)\"")
            .findAll(xml).mapNotNull { it.groupValues.getOrNull(1) }.distinct().toList()
        val label = Regex("<application[^>]*?label\\s*=\\s*\"([^\"]+)\"")
            .find(xml)?.groupValues?.getOrNull(1).orEmpty()
            .let { if (it.startsWith("@")) "" else it }

        return Meta(
            packageName = packageName,
            appLabel = label,
            versionName = attr("versionName").orEmpty(),
            versionCode = attr("versionCode")?.toLongOrNull() ?: 0L,
            minSdk = attr("minSdkVersion")?.toIntOrNull() ?: 0,
            targetSdk = attr("targetSdkVersion")?.toIntOrNull() ?: 0,
            compileSdk = attr("compileSdkVersion")?.toIntOrNull() ?: 0,
            permissions = permissions,
            isDebuggable = boolAttr("debuggable", false),
            allowBackup = boolAttr("allowBackup", true),
            usesCleartextTraffic = boolAttr("usesCleartextTraffic", false),
            isTestOnly = boolAttr("testOnly", false),
            extractNativeLibs = boolAttr("extractNativeLibs", false),
            hasNetworkSecurityConfig = Regex("networkSecurityConfig\\s*=\\s*\"([^\"]+)\"")
                .containsMatchIn(xml),
            manifestXml = xml,
        )
    }

    /**
     * v2 / v3 / v3.1 签名块里的证书；v1 的 `META-INF` 证书本身需要可读文件，但它的**存在性**可以
     * 从中央目录的条目名看出来，所以这里连签名方案一起补全（以前写死 `listOf("v2")`，方案徽章
     * 永远只显示 v2）。
     */
    fun certs(context: Context, uri: Uri): List<SignatureCertInfo> {
        val accessor = contentAccessor() ?: return emptyList()
        for (windowSize in TAIL_WINDOWS) {
            val window = runCatching { accessor.readTail(context, uri, windowSize) }.getOrNull() ?: break
            val pairs = runCatching {
                apkMetadata().signingBlockPairsFromWindow(window.bytes, window.startOffset, window.totalSize)
            }.getOrNull() ?: continue
            if (pairs.isEmpty()) continue
            val names = runCatching {
                apkMetadata().centralDirectoryNames(window.bytes, window.startOffset, window.totalSize)
            }.getOrNull().orEmpty()
            val hasV1 = names.any { isJarSignatureEntry(it) }
            val schemes = apkMetadata().detectSigningSchemesFromPairs(pairs, hasV1)
            val raw = apkMetadata().extractSigningBlockCertsFromPairs(pairs)
            val mapped = raw.mapNotNull { SignatureCheck.extractCertInfoFromBytes(it, schemes) }
            if (mapped.isNotEmpty()) return mapped
        }
        return emptyList()
    }

    /** 支持架构：只看中央目录里的 `lib/<abi>/` 条目名，不需要可读文件。 */
    fun abis(context: Context, uri: Uri): List<String> {
        val accessor = contentAccessor() ?: return emptyList()
        for (windowSize in TAIL_WINDOWS) {
            val window = runCatching { accessor.readTail(context, uri, windowSize) }.getOrNull() ?: break
            val names = runCatching {
                apkMetadata().centralDirectoryNames(window.bytes, window.startOffset, window.totalSize)
            }.getOrNull() ?: continue
            val found = names.asSequence()
                .filter { it.startsWith("lib/") }
                .map { it.removePrefix("lib/").substringBefore('/') }
                .filter { it.isNotBlank() }
                .distinct()
                .sorted()
                .toList()
            if (found.isNotEmpty()) return found
        }
        return emptyList()
    }

    private fun isJarSignatureEntry(name: String): Boolean {
        val upper = name.uppercase()
        if (!upper.startsWith("META-INF/")) return false
        return upper.endsWith(".RSA") || upper.endsWith(".DSA") || upper.endsWith(".EC")
    }

    private fun apkMetadata(): app.pwhs.universalinstaller.presentation.manage.inspector.ApkBinaryMetadataReader =
        app.pwhs.universalinstaller.presentation.manage.inspector.ApkBinaryMetadataReader

    fun certSha256(context: Context, uri: Uri): String =
        certs(context, uri).firstOrNull { it.sha256.isNotBlank() }?.sha256.orEmpty()
}
