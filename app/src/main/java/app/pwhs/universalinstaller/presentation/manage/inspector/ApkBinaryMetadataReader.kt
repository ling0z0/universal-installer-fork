package app.pwhs.universalinstaller.presentation.manage.inspector

import java.io.File
import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.Locale

internal object ApkBinaryMetadataReader {

    private const val PAGE_SIZE_16KB = 16384L
    private const val EOCD_SIG = 0x06054b50
    private const val CD_HEADER_SIG = 0x02014b50
    private const val LOCAL_HEADER_SIG = 0x04034b50
    private const val MAX_EOCD_SEARCH = 65557L
    private const val SIG_BLOCK_FOOTER_SIZE = 24L
    private const val MAX_SIG_BLOCK_PAIRS = 16L * 1024L * 1024L
    private val SIG_BLOCK_MAGIC = "APK Sig Block 42".toByteArray(Charsets.US_ASCII)

    private const val APK_SIG_V2_ID = 0x7109871a
    private const val APK_SIG_V3_ID = 0xf05368c0.toInt()
    private const val APK_SIG_V31_ID = 0x1b93ad61

    private val BIT_64_PREFIXES = arrayOf("lib/arm64-v8a/", "lib/x86_64/")

    internal data class EocdInfo(
        val entryCount: Int,
        val cdSize: Long,
        val cdOffset: Long,
    )

    internal fun findEocd(raf: RandomAccessFile): EocdInfo? {
        val fileLen = raf.length()
        if (fileLen < 22L) return null
        val searchLen = minOf(fileLen, MAX_EOCD_SEARCH).toInt()
        val startPos = fileLen - searchLen
        val tail = ByteArray(searchLen)
        raf.seek(startPos)
        raf.readFully(tail)

        val buf = ByteBuffer.wrap(tail).order(ByteOrder.LITTLE_ENDIAN)
        for (i in searchLen - 22 downTo 0) {
            if (buf.getInt(i) == EOCD_SIG) {
                val entryCount = buf.getShort(i + 10).toInt() and 0xFFFF
                val cdSize = buf.getInt(i + 12).toLong() and 0xFFFFFFFFL
                val cdOffset = buf.getInt(i + 16).toLong() and 0xFFFFFFFFL
                val commentLen = buf.getShort(i + 20).toInt() and 0xFFFF
                if (i + 22 + commentLen <= searchLen && cdOffset + cdSize <= fileLen) {
                    return EocdInfo(entryCount = entryCount, cdSize = cdSize, cdOffset = cdOffset)
                }
            }
        }
        return null
    }

    private fun readSigningBlockPairs(apkFile: File): List<Pair<Int, ByteArray>> {
        if (!apkFile.exists() || !apkFile.isFile || !apkFile.canRead()) return emptyList()
        return runCatching {
            RandomAccessFile(apkFile, "r").use { raf ->
                val eocd = findEocd(raf) ?: return@use emptyList()
                val footerOffset = eocd.cdOffset - SIG_BLOCK_FOOTER_SIZE
                if (footerOffset < 8L) return@use emptyList()

                raf.seek(footerOffset)
                val footer = ByteArray(SIG_BLOCK_FOOTER_SIZE.toInt())
                raf.readFully(footer)
                val magic = footer.copyOfRange(8, 24)
                if (!magic.contentEquals(SIG_BLOCK_MAGIC)) return@use emptyList()

                val footerBuf = ByteBuffer.wrap(footer).order(ByteOrder.LITTLE_ENDIAN)
                val blockSizeFooter = footerBuf.getLong(0)
                if (blockSizeFooter < SIG_BLOCK_FOOTER_SIZE || blockSizeFooter > eocd.cdOffset) return@use emptyList()

                val blockStart = eocd.cdOffset - blockSizeFooter - 8L
                if (blockStart < 0L) return@use emptyList()

                raf.seek(blockStart)
                val sizeHeaderBytes = ByteArray(8)
                raf.readFully(sizeHeaderBytes)
                val blockSizeHeader = ByteBuffer.wrap(sizeHeaderBytes).order(ByteOrder.LITTLE_ENDIAN).getLong(0)
                if (blockSizeHeader != blockSizeFooter) return@use emptyList()

                val pairsSize = blockSizeFooter - SIG_BLOCK_FOOTER_SIZE
                if (pairsSize <= 0L || pairsSize > 16L * 1024L * 1024L) return@use emptyList()

                val pairsBytes = ByteArray(pairsSize.toInt())
                raf.readFully(pairsBytes)
                parseSigningBlockPairs(pairsBytes)
            }
        }.getOrDefault(emptyList())
    }

    /** Parses the `(length, id, value)` records of an APK Signing Block value area. */
    private fun parseSigningBlockPairs(pairsBytes: ByteArray): List<Pair<Int, ByteArray>> {
        val pairsBuf = ByteBuffer.wrap(pairsBytes).order(ByteOrder.LITTLE_ENDIAN)
        val result = mutableListOf<Pair<Int, ByteArray>>()
        var pos = 0
        while (pos + 12 <= pairsBytes.size) {
            val entryLen = pairsBuf.getLong(pos)
            pos += 8
            if (entryLen < 4L || entryLen > (pairsBytes.size - pos).toLong()) break
            val id = pairsBuf.getInt(pos)
            val valueLen = (entryLen - 4L).toInt()
            val value = pairsBytes.copyOfRange(pos + 4, pos + 4 + valueLen)
            result.add(id to value)
            pos += entryLen.toInt()
        }
        return result
    }

    /** APK Signing Block 在 value 区里的固定魔术字，紧跟在 footer 的 size 字段之后。 */
    private fun isSigningBlockMagic(bytes: ByteArray): Boolean = bytes.contentEquals(SIG_BLOCK_MAGIC)

    /**
     * 在一个"文件尾部窗口"里找并解析 APK Signing Block（v2 / v3 / v3.1 记录）。
     *
     * 只吃内存窗口，不碰磁盘：窗口由 [app.pwhs.core.util.ApkContentAccessor.readTail] /
     * `readEntryTail` 提供（channel 随机读或流式尾窗），这里负责 EOCD → 中央目录 → 签名块
     * 三段定位。
     *
     * @param window 文件（或 ZIP 条目解压后）末尾的连续字节
     * @param startOffset `window[0]` 在虚拟文件里的绝对偏移
     * @param totalSize 虚拟文件完整长度
     * @return null 表示窗口不够（需要更大的窗口），空列表表示确实没有签名块
     */
    internal fun signingBlockPairsFromWindow(
        window: ByteArray,
        startOffset: Long,
        totalSize: Long,
    ): List<Pair<Int, ByteArray>>? {
        if (window.size < 22 || totalSize <= 0L) return null
        val buf = ByteBuffer.wrap(window).order(ByteOrder.LITTLE_ENDIAN)
        var cdOffset = 0L
        var cdSize = 0L
        var found = false
        for (i in window.size - 22 downTo 0) {
            if (buf.getInt(i) != EOCD_SIG) continue
            val size = buf.getInt(i + 12).toLong() and 0xFFFFFFFFL
            val offset = buf.getInt(i + 16).toLong() and 0xFFFFFFFFL
            val commentLen = buf.getShort(i + 20).toInt() and 0xFFFF
            if (i + 22 + commentLen > window.size) continue
            if (offset <= 0L || size <= 0L || offset + size > totalSize) continue
            cdOffset = offset
            cdSize = size
            found = true
            break
        }
        if (!found) return null

        val footerAbs = cdOffset - SIG_BLOCK_FOOTER_SIZE
        if (footerAbs < 0L) return emptyList()
        if (footerAbs < startOffset) return null
        val footerIdx = (footerAbs - startOffset).toInt()
        if (footerIdx + SIG_BLOCK_FOOTER_SIZE > window.size) return null
        if (!isSigningBlockMagic(window.copyOfRange(footerIdx + 8, footerIdx + 24))) return emptyList()

        val blockSizeFooter = buf.getLong(footerIdx)
        if (blockSizeFooter < SIG_BLOCK_FOOTER_SIZE || blockSizeFooter > cdOffset) return emptyList()
        val blockStartAbs = cdOffset - blockSizeFooter - 8L
        if (blockStartAbs < 0L) return emptyList()
        if (blockStartAbs < startOffset) return null
        val blockStartIdx = (blockStartAbs - startOffset).toInt()
        if (blockStartIdx + 8 > window.size) return null
        if (buf.getLong(blockStartIdx) != blockSizeFooter) return emptyList()

        val pairsSize = blockSizeFooter - SIG_BLOCK_FOOTER_SIZE
        if (pairsSize <= 0L || pairsSize > MAX_SIG_BLOCK_PAIRS) return emptyList()
        val pairsStart = blockStartIdx + 8
        if (pairsStart + pairsSize > window.size) return null
        return parseSigningBlockPairs(window.copyOfRange(pairsStart, pairsStart + pairsSize.toInt()))
    }

    internal fun detectSigningSchemes(apkFile: File, hasV1JarSignature: Boolean): List<String> {
        val schemes = linkedSetOf<String>()
        if (hasV1JarSignature) schemes.add("v1")
        if (apkFile.exists() && apkFile.isFile && apkFile.canRead()) {
            for ((id, _) in readSigningBlockPairs(apkFile)) {
                when (id) {
                    APK_SIG_V2_ID -> schemes.add("v2")
                    APK_SIG_V3_ID -> schemes.add("v3")
                    APK_SIG_V31_ID -> schemes.add("v3.1")
                }
            }
            if (File("${apkFile.path}.idsig").exists()) {
                schemes.add("v4")
            }
        }
        return schemes.toList()
    }

    /** 同 [detectSigningSchemes]，但签名块记录已经解析好了（受限目录走内存窗口时用）。 */
    internal fun detectSigningSchemesFromPairs(
        pairs: List<Pair<Int, ByteArray>>,
        hasV1JarSignature: Boolean,
    ): List<String> {
        val schemes = linkedSetOf<String>()
        if (hasV1JarSignature) schemes.add("v1")
        for ((id, _) in pairs) {
            when (id) {
                APK_SIG_V2_ID -> schemes.add("v2")
                APK_SIG_V3_ID -> schemes.add("v3")
                APK_SIG_V31_ID -> schemes.add("v3.1")
            }
        }
        return schemes.toList()
    }

    /**
     * 从"文件尾部窗口"里读出中央目录的条目名表。
     *
     * 只吃内存窗口，不碰磁盘：META-INF 下的 .RSA（v1 签名方案）和 `lib/<abi>/`（支持架构）都只
     * 在条目名里，而受限目录下拿不到可读文件、只有 [app.pwhs.core.util.ApkContentAccessor] 的
     * 尾部窗口。窗口没覆盖整个中央目录时返回 null，调用方换更大的窗口重试。
     */
    internal fun centralDirectoryNames(
        window: ByteArray,
        startOffset: Long,
        totalSize: Long,
    ): List<String>? {
        if (window.size < 22 || totalSize <= 0L) return null
        val buf = ByteBuffer.wrap(window).order(ByteOrder.LITTLE_ENDIAN)
        var cdOffset = -1L
        var cdSize = 0L
        for (i in window.size - 22 downTo 0) {
            if (buf.getInt(i) != EOCD_SIG) continue
            val size = buf.getInt(i + 12).toLong() and 0xFFFFFFFFL
            val offset = buf.getInt(i + 16).toLong() and 0xFFFFFFFFL
            val commentLen = buf.getShort(i + 20).toInt() and 0xFFFF
            if (i + 22 + commentLen > window.size) continue
            if (offset <= 0L || size <= 0L || offset + size > totalSize) continue
            cdOffset = offset
            cdSize = size
            break
        }
        if (cdOffset < 0L || cdOffset < startOffset) return null
        val start = (cdOffset - startOffset).toInt()
        if (start < 0 || start.toLong() + cdSize > window.size.toLong()) return null

        val end = start + cdSize.toInt()
        val names = ArrayList<String>()
        var pos = start
        while (pos + 46 <= end) {
            if (buf.getInt(pos) != CD_HEADER_SIG) break
            val nameLen = buf.getShort(pos + 28).toInt() and 0xFFFF
            val extraLen = buf.getShort(pos + 30).toInt() and 0xFFFF
            val entryCommentLen = buf.getShort(pos + 32).toInt() and 0xFFFF
            if (pos + 46 + nameLen > end) break
            names.add(String(window, pos + 46, nameLen, Charsets.UTF_8))
            pos += 46 + nameLen + extraLen + entryCommentLen
        }
        return names.ifEmpty { null }
    }

    /**
     * Extracts raw X.509 DER certificate bytes from APK Signature Scheme v3.1 / v3 / v2 blocks
     * (highest priority present) without relying on `PackageManager.getPackageArchiveInfo()`.
     */
    internal fun extractSigningBlockCerts(apkFile: File): List<ByteArray> {
        val pairs = readSigningBlockPairs(apkFile)
        if (pairs.isEmpty()) return emptyList()
        return extractSigningBlockCertsFromPairs(pairs)
    }

    internal fun extractSigningBlockCertsFromPairs(pairs: List<Pair<Int, ByteArray>>): List<ByteArray> {
        val priority = intArrayOf(APK_SIG_V31_ID, APK_SIG_V3_ID, APK_SIG_V2_ID)
        for (targetId in priority) {
            val block = pairs.firstOrNull { it.first == targetId }?.second ?: continue
            val certs = parseSignerCertificatesFromBlock(block)
            if (certs.isNotEmpty()) return certs
        }
        return emptyList()
    }

    private fun parseSignerCertificatesFromBlock(blockBytes: ByteArray): List<ByteArray> {
        val buf = ByteBuffer.wrap(blockBytes).order(ByteOrder.LITTLE_ENDIAN)
        val signersSlice = readLengthPrefixedSlice(buf) ?: return emptyList()
        val certs = mutableListOf<ByteArray>()
        while (signersSlice.remaining() >= 4) {
            val signer = readLengthPrefixedSlice(signersSlice) ?: break
            val signedData = readLengthPrefixedSlice(signer) ?: continue
            // signedData: digests (lp), certificates (lp), ...
            readLengthPrefixedSlice(signedData) ?: continue
            val certsSlice = readLengthPrefixedSlice(signedData) ?: continue
            while (certsSlice.remaining() >= 4) {
                val certSlice = readLengthPrefixedSlice(certsSlice) ?: break
                val raw = ByteArray(certSlice.remaining())
                certSlice.get(raw)
                if (raw.isNotEmpty() && certs.none { it.contentEquals(raw) }) {
                    certs.add(raw)
                }
            }
        }
        return certs
    }

    private fun readLengthPrefixedSlice(buf: ByteBuffer): ByteBuffer? {
        if (buf.remaining() < 4) return null
        val len = buf.int
        if (len < 0 || len > buf.remaining()) return null
        val slice = buf.slice().order(ByteOrder.LITTLE_ENDIAN)
        slice.limit(len)
        buf.position(buf.position() + len)
        return slice
    }

    internal fun findUnalignedStored64BitLibs(apkFile: File): Set<String> {
        if (!apkFile.exists() || !apkFile.isFile || !apkFile.canRead()) return emptySet()
        val unaligned = mutableSetOf<String>()
        runCatching {
            RandomAccessFile(apkFile, "r").use { raf ->
                val eocd = findEocd(raf) ?: return@use
                var pos = eocd.cdOffset
                val cdEnd = eocd.cdOffset + eocd.cdSize
                val cdFixed = ByteArray(46)
                val localFixed = ByteArray(30)

                repeat(eocd.entryCount) {
                    if (pos + 46L > cdEnd) return@use
                    raf.seek(pos)
                    raf.readFully(cdFixed)
                    val cdBuf = ByteBuffer.wrap(cdFixed).order(ByteOrder.LITTLE_ENDIAN)
                    if (cdBuf.getInt(0) != CD_HEADER_SIG) return@use

                    val method = cdBuf.getShort(10).toInt() and 0xFFFF
                    val nameLen = cdBuf.getShort(28).toInt() and 0xFFFF
                    val extraLen = cdBuf.getShort(30).toInt() and 0xFFFF
                    val commentLen = cdBuf.getShort(32).toInt() and 0xFFFF
                    val localHeaderOffset = cdBuf.getInt(42).toLong() and 0xFFFFFFFFL

                    if (method == 0 && nameLen in 1..1024 && pos + 46L + nameLen <= cdEnd) {
                        val nameBytes = ByteArray(nameLen)
                        raf.readFully(nameBytes)
                        val name = String(nameBytes, Charsets.UTF_8)
                        if (name.endsWith(".so") && BIT_64_PREFIXES.any { name.startsWith(it) }) {
                            if (localHeaderOffset + 30L <= raf.length()) {
                                raf.seek(localHeaderOffset)
                                raf.readFully(localFixed)
                                val lhBuf = ByteBuffer.wrap(localFixed).order(ByteOrder.LITTLE_ENDIAN)
                                if (lhBuf.getInt(0) == LOCAL_HEADER_SIG) {
                                    val lhNameLen = lhBuf.getShort(26).toInt() and 0xFFFF
                                    val lhExtraLen = lhBuf.getShort(28).toInt() and 0xFFFF
                                    val dataOffset = localHeaderOffset + 30L + lhNameLen + lhExtraLen
                                    if (dataOffset % PAGE_SIZE_16KB != 0L) {
                                        unaligned.add(name)
                                    }
                                }
                            }
                        }
                    }
                    pos += 46L + nameLen + extraLen + commentLen
                }
            }
        }
        return unaligned
    }

    internal fun parseAgpVersion(propertiesText: String): String? {
        propertiesText.lineSequence().forEach { line ->
            val trimmed = line.trim()
            if (trimmed.startsWith("androidGradlePluginVersion=")) {
                return trimmed.substringAfter('=').trim().takeIf { it.isNotEmpty() }
            }
        }
        return null
    }

    internal fun prettifyMetaInfVersionName(entryName: String): String {
        val raw = entryName
            .removePrefix("META-INF/")
            .removeSuffix(".version")
            .trim()
        val lower = raw.lowercase(Locale.US)
        return when {
            lower == "com.google.android.material_material" -> "Material Components"
            lower.startsWith("androidx.compose.material3_") -> "Compose Material3"
            lower.startsWith("androidx.compose.foundation_") -> "Compose Foundation"
            lower.startsWith("androidx.compose.ui_") -> "Compose UI"
            lower.startsWith("androidx.compose.runtime_") -> "Compose Runtime"
            lower.startsWith("androidx.room_") -> "Room"
            lower.startsWith("androidx.work_") -> "WorkManager"
            lower.startsWith("androidx.lifecycle_") -> "Lifecycle"
            lower.startsWith("androidx.navigation_") -> "Navigation"
            lower.startsWith("androidx.datastore_") -> "DataStore"
            lower.startsWith("androidx.camera_") -> "CameraX"
            lower.startsWith("androidx.media3_") -> "Media3"
            lower.startsWith("androidx.core_") -> "AndroidX Core"
            lower.startsWith("androidx.activity_") -> "Activity"
            lower.startsWith("androidx.fragment_") -> "Fragment"
            lower.startsWith("androidx.appcompat_") -> "AppCompat"
            lower.startsWith("androidx.recyclerview_") -> "RecyclerView"
            lower.startsWith("androidx.biometric_") -> "Biometric"
            lower.startsWith("androidx.browser_") -> "Browser Tabs"
            lower.startsWith("com.google.firebase_") -> "Firebase " + raw.substringAfter('_').replace('-', ' ').titleCase()
            lower.contains('_') -> raw.substringAfter('_').replace('-', ' ').titleCase()
            else -> raw.replace('.', ' ').replace('-', ' ').titleCase()
        }
    }

    private fun String.titleCase(): String = split(' ')
        .filter { it.isNotBlank() }
        .joinToString(" ") { part ->
            part.replaceFirstChar { if (it.isLowerCase()) it.titlecase(Locale.US) else it.toString() }
        }
}
