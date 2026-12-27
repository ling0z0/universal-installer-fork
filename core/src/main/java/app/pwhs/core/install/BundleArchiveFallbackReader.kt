package app.pwhs.core.install

import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.net.Uri
import app.pwhs.core.util.ApkContentAccessor
import org.json.JSONObject
import timber.log.Timber
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.InputStream
import java.util.Locale
import java.util.zip.Inflater
import java.util.zip.ZipFile
import java.util.zip.ZipInputStream

data class BundleManifestMetadata(
    val appName: String? = null,
    val packageName: String? = null,
    val versionName: String? = null,
    val versionCode: Long? = null,
    val minSdk: Int? = null,
    val targetSdk: Int? = null,
)

/**
 * Reads bundle-level metadata (`info.json` from APKM, `manifest.json` from XAPK) and root
 * icon images (`icon.png` / `icon.webp` / `icon.jpg`) directly from zip archives so apps
 * targeting newer Android versions still show accurate names, icons, and SDK levels even
 * when `PackageManager.getPackageArchiveInfo()` returns null on older ROMs.
 */
object BundleArchiveFallbackReader {

    private const val MAX_STREAM_ENTRIES = 500

    /** 顺序扫 base.apk 时的条目上限，防病态 zip。 */
    private const val MAX_ICON_SCAN_ENTRIES = 30000
    private const val MAX_ICON_CANDIDATES = 4
    private const val BASE_APK_TAIL_WINDOW = 256 * 1024
    private const val MAX_NESTED_CENTRAL_DIRECTORY = 4 * 1024 * 1024
    private const val MAX_NESTED_ICON_BYTES = 8 * 1024 * 1024
    private const val LOCAL_HEADER_SIZE = 30
    private const val EOCD_SIG = 0x06054b50
    private const val CD_HEADER_SIG = 0x02014b50
    private const val LOCAL_HEADER_SIG = 0x04034b50

    /** 密度权重，按从高到低匹配（`-xxxhdpi` 必须排在 `-xxhdpi` 前面）。 */
    private val DENSITY_WEIGHT = listOf(
        "xxxhdpi" to 6,
        "xxhdpi" to 5,
        "xhdpi" to 4,
        "hdpi" to 3,
        "mdpi" to 2,
        "ldpi" to 1,
        "nodpi" to 2,
    )

    /** 名字里带这些的明显不是桌面图标，给负分（仍然可选中，只是排在后面）。 */
    private val ICON_NAME_BLOCK = listOf(
        "notification", "ic_stat", "small_icon", "splash", "banner", "background",
        "monochrome", "shadow", "_round", "round_", "circle", "adaptive", "foreground",
        "screenshot", "splashscreen",
    )

    /** xxxhdpi + launcher 名的得分，够好就不再往下扫。 */
    private const val BEST_ICON_SCORE = 6100

    private val ICON_FILE_NAMES = setOf("icon.png", "icon.webp", "icon.jpg", "icon.jpeg")

    fun readBundleMetadata(file: File): BundleManifestMetadata? {
        if (!file.exists() || !file.canRead()) return null
        return runCatching {
            ZipFile(file).use { zip ->
                val infoEntry = zip.getEntry("info.json")
                    ?: zip.entries().asSequence().firstOrNull {
                        it.name.equals("info.json", ignoreCase = true)
                    }
                if (infoEntry != null) {
                    val json = zip.getInputStream(infoEntry).use { it.readBytes().toString(Charsets.UTF_8) }
                    parseInfoJson(json)?.let { return@use it }
                }
                val manifestEntry = zip.getEntry("manifest.json")
                    ?: zip.entries().asSequence().firstOrNull {
                        it.name.equals("manifest.json", ignoreCase = true)
                    }
                if (manifestEntry != null) {
                    val json = zip.getInputStream(manifestEntry).use { it.readBytes().toString(Charsets.UTF_8) }
                    parseXapkManifestJson(json)?.let { return@use it }
                }
                null
            }
        }.onFailure {
            Timber.d(it, "Failed to read bundle metadata from %s", file.name)
        }.getOrNull()
    }

    fun readBundleMetadata(context: Context, uri: Uri): BundleManifestMetadata? {
        if (uri.scheme == "file" && !uri.path.isNullOrBlank()) {
            val file = File(uri.path!!)
            if (file.exists() && file.canRead()) return readBundleMetadata(file)
        }
        return runCatching {
            context.contentResolver.openInputStream(uri)?.use { stream ->
                readBundleMetadataFromStream(stream)
            }
        }.onFailure {
            Timber.d(it, "Failed to stream bundle metadata from %s", uri)
        }.getOrNull()
    }

    private fun readBundleMetadataFromStream(stream: InputStream): BundleManifestMetadata? {
        var xapkFallback: BundleManifestMetadata? = null
        var count = 0
        ZipInputStream(stream.buffered()).use { zip ->
            var entry = zip.nextEntry
            while (entry != null && count < MAX_STREAM_ENTRIES) {
                count++
                if (!entry.isDirectory) {
                    val name = entry.name
                    if (name.equals("info.json", ignoreCase = true)) {
                        val json = zip.readBytes().toString(Charsets.UTF_8)
                        parseInfoJson(json)?.let { return it }
                    } else if (name.equals("manifest.json", ignoreCase = true)) {
                        val json = zip.readBytes().toString(Charsets.UTF_8)
                        xapkFallback = parseXapkManifestJson(json)
                    }
                }
                zip.closeEntry()
                entry = zip.nextEntry
            }
        }
        return xapkFallback
    }

    /**
     * bundle 图标：先看容器里自带的 `icon.png/webp/jpg`（xapk 常见），拿不到再去 `base.apk`
     * 的 `res/mipmap-*` 里挑一张位图（apkm 基本只有这条出路）。
     */
    fun decodeBundleIcon(file: File, maxSizePx: Int = 256): Bitmap? {
        if (!file.exists() || !file.canRead()) return null
        rootLevelIcon(file, maxSizePx)?.let { return it }
        return runCatching {
            ZipFile(file).use { zip ->
                val names = zip.entries().asSequence()
                    .filterNot { it.isDirectory }
                    .map { it.name }
                    .toList()
                val baseName = pickBaseEntry(names) ?: return@use null
                val baseEntry = zip.getEntry(baseName) ?: return@use null
                zip.getInputStream(baseEntry).use { scanIconFromApkStream(it, maxSizePx) }
            }
        }.onFailure {
            Timber.d(it, "Failed to read base.apk icon from %s", file.name)
        }.getOrNull()
    }

    fun decodeBundleIcon(context: Context, uri: Uri, maxSizePx: Int = 256): Bitmap? {
        rootLevelIcon(context, uri, maxSizePx)?.let { return it }
        return iconFromBaseApk(context, uri, maxSizePx)
    }

    private fun rootLevelIcon(file: File, maxSizePx: Int): Bitmap? {
        if (!file.exists() || !file.canRead()) return null
        return runCatching {
            ZipFile(file).use { zip ->
                val entries = zip.entries().asSequence().filterNot { it.isDirectory }.toList()
                val preferred = entries.firstOrNull {
                    !it.name.contains('/') && it.name.lowercase(Locale.US) in ICON_FILE_NAMES
                } ?: entries.firstOrNull {
                    it.name.substringAfterLast('/').lowercase(Locale.US) in ICON_FILE_NAMES
                } ?: return@use null
                val bytes = zip.getInputStream(preferred).use { it.readBytes() }
                decodeSampledBitmap(bytes, maxSizePx)
            }
        }.onFailure {
            Timber.d(it, "Failed to decode bundle icon from %s", file.name)
        }.getOrNull()
    }

    private fun rootLevelIcon(context: Context, uri: Uri, maxSizePx: Int): Bitmap? {
        if (uri.scheme == "file" && !uri.path.isNullOrBlank()) {
            val file = File(uri.path!!)
            if (file.exists() && file.canRead()) return rootLevelIcon(file, maxSizePx)
        }
        return runCatching {
            openContainerStream(context, uri, ApkContentAccessor.fallback)?.use { stream ->
                val iconBytes: ByteArray? = ZipInputStream(stream.buffered()).use { zip ->
                    var nestedBytes: ByteArray? = null
                    var count = 0
                    var entry = zip.nextEntry
                    while (entry != null && count < MAX_STREAM_ENTRIES) {
                        count++
                        if (!entry.isDirectory) {
                            val name = entry.name
                            val base = name.substringAfterLast('/').lowercase(Locale.US)
                            if (base in ICON_FILE_NAMES) {
                                val bytes = zip.readBytes()
                                if (!name.contains('/')) {
                                    return@use bytes
                                }
                                if (nestedBytes == null) nestedBytes = bytes
                            }
                        }
                        zip.closeEntry()
                        entry = zip.nextEntry
                    }
                    nestedBytes
                }
                iconBytes?.let { decodeSampledBitmap(it, maxSizePx) }
            }
        }.onFailure {
            Timber.d(it, "Failed to stream bundle icon from %s", uri)
        }.getOrNull()
    }

    // ---- base.apk 里的 mipmap 图标：能用偏移就不整包顺序读 ----------------------------

    private fun iconFromBaseApk(context: Context, uri: Uri, maxSizePx: Int): Bitmap? {
        val accessor = ApkContentAccessor.fallback
        val baseName = findBaseEntryName(context, uri, accessor) ?: return null
        if (accessor != null) {
            iconFromBaseApkByOffset(context, uri, baseName, accessor, maxSizePx)?.let { return it }
        }
        return runCatching {
            val stream = openContainerStream(context, uri, accessor) ?: return@runCatching null
            stream.use { input ->
                val zip = ZipInputStream(input.buffered())
                var result: Bitmap? = null
                var entry = zip.nextEntry
                var count = 0
                while (entry != null && count < MAX_STREAM_ENTRIES) {
                    count++
                    if (!entry.isDirectory && entry.name == baseName) {
                        result = scanIconFromApkStream(zip, maxSizePx)
                        break
                    }
                    zip.closeEntry()
                    entry = zip.nextEntry
                }
                result
            }
        }.onFailure {
            Timber.d(it, "Failed to scan base.apk icon from %s", uri)
        }.getOrNull()
    }

    /**
     * 偏移直读：只读 base.apk 的中央目录和两三张候选图（压缩态），通常不到 1 MB，
     * 不会把几十 MB 的 base.apk 整个顺序读一遍。base 条目本身不是 STORED 时返回 null，
     * 由调用方回退单次顺序扫描。
     */
    private fun iconFromBaseApkByOffset(
        context: Context,
        container: Uri,
        baseName: String,
        accessor: ApkContentAccessor,
        maxSizePx: Int,
    ): Bitmap? = runCatching {
        val probe = accessor.readEntryRange(context, container, baseName, 0L, 4)
            ?: return@runCatching null
        if (probe.size < 4) return@runCatching null
        val window = accessor.readEntryTail(context, container, baseName, 0L, BASE_APK_TAIL_WINDOW)
            ?: return@runCatching null
        val cd = findNestedCentralDirectory(window) ?: return@runCatching null
        val cdBytes = accessor.readEntryRange(
            context,
            container,
            baseName,
            cd.cdOffset,
            cd.cdSize.toInt(),
        ) ?: return@runCatching null
        val candidates = parseNestedCentralDirectory(cdBytes, cd.entryCount)
            .mapNotNull { entry -> scoreIconEntry(entry.name)?.let { score -> entry to score } }
            .sortedByDescending { it.second }
            .take(MAX_ICON_CANDIDATES)
        for ((entry, _) in candidates) {
            val bytes = readNestedEntry(accessor, context, container, baseName, entry) ?: continue
            if (!looksLikeImage(bytes)) continue
            decodeSampledBitmap(bytes, maxSizePx)?.let { return@runCatching it }
        }
        null
    }.onFailure {
        Timber.d(it, "Offset icon read failed for %s", container)
    }.getOrNull()

    private fun findBaseEntryName(
        context: Context,
        uri: Uri,
        accessor: ApkContentAccessor?,
    ): String? {
        runCatching { ZipPackageInspector.inspect(context, uri) }.getOrNull()
            ?.baseApkEntry()
            ?.let { return it }
        val names = runCatching {
            val stream = openContainerStream(context, uri, accessor) ?: return@runCatching emptyList()
            stream.use { input ->
                val list = ArrayList<String>()
                ZipInputStream(input.buffered()).use { zip ->
                    var entry = zip.nextEntry
                    var count = 0
                    while (entry != null && count < MAX_STREAM_ENTRIES) {
                        count++
                        if (!entry.isDirectory && entry.name.lowercase(Locale.US).endsWith(".apk")) {
                            list.add(entry.name)
                        }
                        zip.closeEntry()
                        entry = zip.nextEntry
                    }
                }
                list
            }
        }.getOrDefault(emptyList())
        return pickBaseEntry(names)
    }

    /** 单次顺序扫描：只保留当前得分最高的一张，内存里最多压着一张图。 */
    private fun scanIconFromApkStream(stream: InputStream, maxSizePx: Int): Bitmap? {
        val zip = ZipInputStream(stream.buffered())
        var bestScore = Int.MIN_VALUE
        var bestBytes: ByteArray? = null
        var count = 0
        var entry = zip.nextEntry
        while (entry != null && count < MAX_ICON_SCAN_ENTRIES) {
            count++
            if (!entry.isDirectory) {
                val score = scoreIconEntry(entry.name)
                if (score != null && score > bestScore) {
                    val bytes = runCatching { zip.readBytes() }.getOrNull()
                    if (bytes != null && looksLikeImage(bytes)) {
                        bestScore = score
                        bestBytes = bytes
                    }
                }
                // 已经拿到 xxxhdpi 的 launcher 图标，就没必要再把整包读完了。
                if (bestScore >= BEST_ICON_SCORE) break
            }
            zip.closeEntry()
            entry = zip.nextEntry
        }
        return bestBytes?.let { decodeSampledBitmap(it, maxSizePx) }
    }

    /**
     * 候选打分：密度权重最高，其次看文件名像不像 launcher，最后对明显不是应用图标的
     * 名字（通知、圆形、启动图、adaptive 的前景/背景层等）扣分。
     * 返回 null 表示这个条目压根不参与比较。
     */
    private fun scoreIconEntry(name: String): Int? {
        val lower = name.lowercase(Locale.US)
        if (!lower.startsWith("res/") && !lower.startsWith("assets/")) return null
        if (lower.endsWith(".9.png") || lower.endsWith(".xml")) return null
        val isImage = lower.endsWith(".png") || lower.endsWith(".webp") ||
            lower.endsWith(".jpg") || lower.endsWith(".jpeg")
        if (!isImage) return null

        val leaf = lower.substringAfterLast('/')
        val density = DENSITY_WEIGHT.firstOrNull { lower.contains("-" + it.first) }?.second ?: 0
        val base = when {
            leaf.contains("ic_launcher") || leaf.contains("app_icon") || leaf.contains("appicon") -> 100
            leaf.startsWith("ic_") || leaf.startsWith("icon") -> 60
            lower.startsWith("assets/") -> 40
            else -> 20
        }
        val penalty = if (ICON_NAME_BLOCK.any { lower.contains(it) }) -120 else 0
        return density * 1000 + base + penalty
    }

    private fun pickBaseEntry(names: List<String>): String? {
        if (names.isEmpty()) return null
        names.firstOrNull { it.substringAfterLast('/').equals("base.apk", ignoreCase = true) }
            ?.let { return it }
        names.firstOrNull { it.contains("base", ignoreCase = true) }?.let { return it }
        return names.firstOrNull()
    }

    private fun openContainerStream(
        context: Context,
        uri: Uri,
        accessor: ApkContentAccessor?,
    ): InputStream? {
        if (uri.scheme == "file" && !uri.path.isNullOrBlank()) {
            val file = File(uri.path!!)
            if (file.exists() && file.canRead()) {
                runCatching { file.inputStream() }.getOrNull()?.let { return it }
            }
        }
        runCatching { context.contentResolver.openInputStream(uri) }.getOrNull()?.let { return it }
        return runCatching { accessor?.openStream(context, uri) }.getOrNull()
    }

    private class NestedCentralDirectoryInfo(
        val cdOffset: Long,
        val cdSize: Long,
        val entryCount: Int,
    )

    private class NestedEntry(
        val name: String,
        val method: Int,
        val compressedSize: Long,
        val localHeaderOffset: Long,
    )

    private fun findNestedCentralDirectory(window: app.pwhs.core.util.ApkTailWindow): NestedCentralDirectoryInfo? {
        val bytes = window.bytes
        if (bytes.size < 22) return null
        val buf = java.nio.ByteBuffer.wrap(bytes).order(java.nio.ByteOrder.LITTLE_ENDIAN)
        val totalSize = window.startOffset + bytes.size
        for (i in bytes.size - 22 downTo 0) {
            if (buf.getInt(i) != EOCD_SIG) continue
            val entryCount = buf.getShort(i + 10).toInt() and 0xFFFF
            val cdSize = buf.getInt(i + 12).toLong() and 0xFFFFFFFFL
            val cdOffset = buf.getInt(i + 16).toLong() and 0xFFFFFFFFL
            val commentLen = buf.getShort(i + 20).toInt() and 0xFFFF
            if (i + 22 + commentLen > bytes.size) continue
            if (cdOffset <= 0L || cdSize <= 0L) continue
            if (cdSize > MAX_NESTED_CENTRAL_DIRECTORY) continue
            if (cdOffset + cdSize > totalSize) continue
            return NestedCentralDirectoryInfo(cdOffset, cdSize, entryCount)
        }
        return null
    }

    private fun parseNestedCentralDirectory(bytes: ByteArray, entryCount: Int): List<NestedEntry> {
        val buf = java.nio.ByteBuffer.wrap(bytes).order(java.nio.ByteOrder.LITTLE_ENDIAN)
        val out = ArrayList<NestedEntry>(minOf(entryCount.coerceAtLeast(16), 4096))
        var pos = 0
        var scanned = 0
        while (pos + 46 <= bytes.size && scanned < entryCount) {
            if (buf.getInt(pos) != CD_HEADER_SIG) break
            val method = buf.getShort(pos + 10).toInt() and 0xFFFF
            val compressedSize = buf.getInt(pos + 20).toLong() and 0xFFFFFFFFL
            val nameLen = buf.getShort(pos + 28).toInt() and 0xFFFF
            val extraLen = buf.getShort(pos + 30).toInt() and 0xFFFF
            val commentLen = buf.getShort(pos + 32).toInt() and 0xFFFF
            val localOffset = buf.getInt(pos + 42).toLong() and 0xFFFFFFFFL
            if (pos + 46 + nameLen > bytes.size) break
            val name = String(bytes, pos + 46, nameLen, Charsets.UTF_8)
            scanned++
            if (!name.endsWith("/")) {
                out.add(NestedEntry(name, method, compressedSize, localOffset))
            }
            pos += 46 + nameLen + extraLen + commentLen
        }
        return out
    }

    private fun readNestedEntry(
        accessor: ApkContentAccessor,
        context: Context,
        container: Uri,
        baseName: String,
        entry: NestedEntry,
    ): ByteArray? {
        if (entry.compressedSize <= 0L || entry.compressedSize > MAX_NESTED_ICON_BYTES) return null
        val header = accessor.readEntryRange(
            context,
            container,
            baseName,
            entry.localHeaderOffset,
            LOCAL_HEADER_SIZE,
        ) ?: return null
        val buf = java.nio.ByteBuffer.wrap(header).order(java.nio.ByteOrder.LITTLE_ENDIAN)
        if (buf.getInt(0) != LOCAL_HEADER_SIG) return null
        val nameLen = buf.getShort(26).toInt() and 0xFFFF
        val extraLen = buf.getShort(28).toInt() and 0xFFFF
        val dataStart = entry.localHeaderOffset + LOCAL_HEADER_SIZE + nameLen + extraLen
        val raw = accessor.readEntryRange(
            context,
            container,
            baseName,
            dataStart,
            entry.compressedSize.toInt(),
        ) ?: return null
        if (entry.method == 0) return raw
        if (entry.method != 8) return null
        return runCatching {
            val inflater = Inflater(true)
            try {
                inflater.setInput(raw)
                val out = ByteArrayOutputStream(raw.size.coerceAtMost(64 * 1024))
                val chunk = ByteArray(16 * 1024)
                while (!inflater.finished()) {
                    val read = inflater.inflate(chunk)
                    if (read == 0) {
                        if (inflater.needsInput() || inflater.needsDictionary()) break
                        continue
                    }
                    out.write(chunk, 0, read)
                    if (out.size() > MAX_NESTED_ICON_BYTES) return@runCatching null
                }
                out.toByteArray()
            } finally {
                inflater.end()
            }
        }.getOrNull()
    }

    private fun looksLikeImage(bytes: ByteArray): Boolean {
        if (bytes.size < 12) return false
        val png = bytes[0].toInt() == 0x89 && bytes[1].toInt() == 0x50 && bytes[2].toInt() == 0x4E
        val jpeg = bytes[0].toInt() == 0xFF && bytes[1].toInt() == 0xD8
        val webp = bytes[0].toInt() == 0x52 && bytes[8].toInt() == 0x57
        return png || jpeg || webp
    }

    internal fun parseInfoJson(json: String): BundleManifestMetadata? = runCatching {
        val obj = JSONObject(json)
        val appName = obj.optString("app_name").trim().takeIf { it.isNotEmpty() }
            ?: obj.optString("apk_title").trim().takeIf { it.isNotEmpty() }
        val pkg = obj.optString("pname").trim().takeIf { it.isNotEmpty() }
            ?: obj.optString("package_name").trim().takeIf { it.isNotEmpty() }
        val verName = obj.optString("release_version").trim().takeIf { it.isNotEmpty() }
            ?: obj.optString("version_name").trim().takeIf { it.isNotEmpty() }
        val verCode = parseLong(obj, "versioncode") ?: parseLong(obj, "version_code")
        val minSdk = parseInt(obj, "min_api") ?: parseInt(obj, "min_sdk_version")
        val targetSdk = parseInt(obj, "target_api") ?: parseInt(obj, "target_sdk_version")
        if (appName == null && pkg == null && verName == null && verCode == null && minSdk == null) {
            null
        } else {
            BundleManifestMetadata(
                appName = appName,
                packageName = pkg,
                versionName = verName,
                versionCode = verCode,
                minSdk = minSdk,
                targetSdk = targetSdk,
            )
        }
    }.getOrNull()

    internal fun parseXapkManifestJson(json: String): BundleManifestMetadata? = runCatching {
        val obj = JSONObject(json)
        val pkg = obj.optString("package_name").trim().takeIf { it.isNotEmpty() } ?: return@runCatching null
        val appName = obj.optString("name").trim().takeIf { it.isNotEmpty() }
        val verName = obj.optString("version_name").trim().takeIf { it.isNotEmpty() }
        val verCode = parseLong(obj, "version_code")
        val minSdk = parseInt(obj, "min_sdk_version")
        val targetSdk = parseInt(obj, "target_sdk_version")
        BundleManifestMetadata(
            appName = appName,
            packageName = pkg,
            versionName = verName,
            versionCode = verCode,
            minSdk = minSdk,
            targetSdk = targetSdk,
        )
    }.getOrNull()

    private fun parseLong(obj: JSONObject, key: String): Long? {
        if (!obj.has(key) || obj.isNull(key)) return null
        return obj.optString(key).trim().toLongOrNull()
    }

    private fun parseInt(obj: JSONObject, key: String): Int? {
        if (!obj.has(key) || obj.isNull(key)) return null
        return obj.optString(key).trim().toIntOrNull()
    }

    private fun decodeSampledBitmap(bytes: ByteArray, maxSizePx: Int): Bitmap? {
        if (bytes.isEmpty()) return null
        val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        BitmapFactory.decodeByteArray(bytes, 0, bytes.size, bounds)
        if (bounds.outWidth <= 0 || bounds.outHeight <= 0) return null
        var sample = 1
        while (bounds.outWidth / (sample * 2) >= maxSizePx && bounds.outHeight / (sample * 2) >= maxSizePx) {
            sample *= 2
        }
        return BitmapFactory.decodeByteArray(
            bytes,
            0,
            bytes.size,
            BitmapFactory.Options().apply { inSampleSize = sample },
        )
    }
}
