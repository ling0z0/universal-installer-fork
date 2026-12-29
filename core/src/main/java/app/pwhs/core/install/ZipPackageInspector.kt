package app.pwhs.core.install

import android.content.Context
import android.net.Uri
import app.pwhs.core.util.ApkContentAccessor
import org.json.JSONObject
import timber.log.Timber
import java.io.File
import java.io.InputStream
import java.util.zip.ZipFile
import java.util.zip.ZipInputStream

sealed interface ZipPackageType {
    /** The ZIP is directly an APK (contains AndroidManifest.xml at root). */
    data object SingleApk : ZipPackageType

    /** The ZIP contains split APKs (*.apk entries inside), or manifest.json / toc.pb. */
    data class SplitBundle(val apkEntries: List<String>) : ZipPackageType

    /** Not an installable Android package archive (no AndroidManifest, no APKs inside). */
    data object NotAPackage : ZipPackageType
}

/**
 * @param splitApkIds XAPK `manifest.json` → `split_apks[].file` → `split_apks[].id`
 *   (`"base"` or `"config.arm64_v8a"` …). This is the authoritative way to tell the base APK from
 *   the config splits, instead of guessing from file names.
 * @param readError true when the archive could not be opened at all (restricted path, truncated
 *   file). Distinguishes "unreadable" from "readable but not an installable package" so the caller
 *   never reports the latter for a file it simply cannot see.
 */
data class ZipInspectionResult(
    val type: ZipPackageType,
    val hasRootManifest: Boolean = false,
    val apkEntries: List<String> = emptyList(),
    val hasManifestJson: Boolean = false,
    val hasTocPb: Boolean = false,
    val manifestPackageName: String? = null,
    val manifestVersionName: String? = null,
    val manifestVersionCode: Long? = null,
    val splitApkIds: Map<String, String> = emptyMap(),
    val manifestPermissions: List<String> = emptyList(),
    val manifestMinSdk: Int? = null,
    val manifestTargetSdk: Int? = null,
    val readError: Boolean = false,
) {
    val isInstallable: Boolean
        get() = type !is ZipPackageType.NotAPackage

    /**
     * True when the archive is a split bundle that ackpine cannot enumerate: `.xapk` / `.apkm` /
     * plain zip-of-APKs have no `toc.pb`, which [ru.solrudev.ackpine.splits.ZippedApkSplits]
     * requires. Such bundles must be unpacked before installation.
     */
    val needsUnpack: Boolean
        get() = type is ZipPackageType.SplitBundle && !hasTocPb

    /** Entry name of the base APK, from `manifest.json` first, then a name-based guess. */
    fun baseApkEntry(): String? {
        if (apkEntries.isEmpty()) return null
        splitApkIds.entries.firstOrNull { it.value.equals("base", ignoreCase = true) }?.let { return it.key }
        // Delegated so that `config.*` splits (dpi / abi / language) never masquerade as the base —
        // on `.apks` the old "name contains base" rule picked `splits/base-af.apk`.
        return BaseEntryPicker.pick(apkEntries)
    }
}

object ZipPackageInspector {

    private const val MAX_STREAM_ENTRIES = 500

    /**
     * Inspects a local [file] by reading its central directory headers.
     */
    fun inspect(file: File): ZipInspectionResult {
        if (!file.exists() || !file.canRead() || file.length() < 22) {
            return ZipInspectionResult(ZipPackageType.NotAPackage, readError = !file.exists() || !file.canRead())
        }

        val acc = Accumulator()
        try {
            ZipFile(file).use { zip ->
                val entries = zip.entries()
                while (entries.hasMoreElements()) {
                    val entry = entries.nextElement()
                    acc.onEntry(entry.name, entry.isDirectory) {
                        zip.getInputStream(entry).use { it.readBytes() }
                    }
                }
            }
        } catch (e: Exception) {
            Timber.w(e, "Failed to read zip central directory for %s", file.name)
            return ZipInspectionResult(ZipPackageType.NotAPackage, readError = true)
        }
        return acc.toResult()
    }

    /**
     * Inspects a [uri] by checking if it's a file or streaming its zip entry headers.
     */
    fun inspect(context: Context, uri: Uri): ZipInspectionResult {
        if (uri.scheme == "file" && !uri.path.isNullOrBlank()) {
            val file = File(uri.path!!)
            if (file.exists() && file.canRead()) {
                return inspect(file)
            }
        }

        val fromResolver = try {
            context.contentResolver.openInputStream(uri)
        } catch (e: Exception) {
            Timber.w(e, "Cannot open stream for %s", uri)
            null
        }
        // 受限目录（Android/data、/data/app 等）本 uid 打不开：优先走 root 特权流顺序巡检，
        // 只读流、不复制容器；拿不到特权流时才按“读不了”处理，由调用方决定是否回退到 staging。
        val stream = fromResolver
            ?: runCatching { ApkContentAccessor.fallback?.openStream(context, uri) }.getOrNull()
        if (stream == null) {
            // Distinguish "cannot read it" from "read it, not a package": a container behind a
            // restricted path this uid cannot open must never be reported as invalid.
            return ZipInspectionResult(ZipPackageType.NotAPackage, readError = true)
        }
        return try {
            stream.use { inspectStream(it) }
        } catch (e: Exception) {
            Timber.w(e, "Failed to inspect zip stream from %s", uri)
            ZipInspectionResult(ZipPackageType.NotAPackage)
        }
    }

    fun isZipPackage(file: File): Boolean = inspect(file).isInstallable

    fun isZipPackage(context: Context, uri: Uri): Boolean = inspect(context, uri).isInstallable

    private fun inspectStream(stream: InputStream): ZipInspectionResult {
        val acc = Accumulator()
        var count = 0
        ZipInputStream(stream.buffered()).use { zip ->
            var entry = zip.nextEntry
            while (entry != null && count < MAX_STREAM_ENTRIES) {
                count++
                val current = entry
                acc.onEntry(current.name, current.isDirectory) { zip.readBytes() }
                zip.closeEntry()
                entry = zip.nextEntry
            }
        }
        return acc.toResult()
    }

    /**
     * Shared entry classification for both the [ZipFile] (central directory, random access) and
     * [ZipInputStream] (streaming) paths, so the two can never drift apart again.
     */
    private class Accumulator {
        private var hasRootManifest = false
        private val apkEntries = mutableListOf<String>()
        private var hasManifestJson = false
        private var hasTocPb = false
        private var manifest: ParsedManifest? = null

        /** [readBytes] is only invoked for the bundle metadata files, never for payload entries. */
        fun onEntry(name: String, isDirectory: Boolean, readBytes: () -> ByteArray) {
            if (name.equals("AndroidManifest.xml", ignoreCase = true)) hasRootManifest = true
            if (!isDirectory && name.endsWith(".apk", ignoreCase = true)) apkEntries.add(name)
            if (name.equals("manifest.json", ignoreCase = true)) {
                hasManifestJson = true
                runCatching {
                    manifest = parseXapkManifest(String(readBytes(), Charsets.UTF_8))
                }.onFailure { Timber.w(it, "Failed to read manifest.json in bundle") }
            }
            // `.apkm` ships APKMirror's `info.json` instead of the XAPK `manifest.json`, so without
            // this its package name and version only become known after parsing the base APK.
            if (name.equals("info.json", ignoreCase = true) && manifest == null) {
                runCatching {
                    manifest = parseApkmInfoJson(String(readBytes(), Charsets.UTF_8))
                }.onFailure { Timber.w(it, "Failed to read info.json in bundle") }
            }
            if (name.equals("toc.pb", ignoreCase = true)) hasTocPb = true
        }

        fun toResult(readError: Boolean = false): ZipInspectionResult {
            val entries = apkEntries.toList()
            return ZipInspectionResult(
                type = determineType(hasRootManifest, entries, hasManifestJson, hasTocPb),
                hasRootManifest = hasRootManifest,
                apkEntries = entries,
                hasManifestJson = hasManifestJson,
                hasTocPb = hasTocPb,
                manifestPackageName = manifest?.packageName,
                manifestVersionName = manifest?.versionName,
                manifestVersionCode = manifest?.versionCode,
                splitApkIds = manifest?.splitApkIds.orEmpty(),
                manifestPermissions = manifest?.permissions.orEmpty(),
                manifestMinSdk = manifest?.minSdk,
                manifestTargetSdk = manifest?.targetSdk,
                readError = readError,
            )
        }
    }
}

private fun determineType(
    hasRootManifest: Boolean,
    apkEntries: List<String>,
    hasManifestJson: Boolean,
    hasTocPb: Boolean,
): ZipPackageType {
    return when {
        // Root has AndroidManifest.xml and no nested APKs: It is a single APK renamed as .zip
        hasRootManifest && apkEntries.isEmpty() -> ZipPackageType.SingleApk

        // Has APKs inside, or bundle manifest/TOC: It is a split bundle
        apkEntries.isNotEmpty() || hasManifestJson || hasTocPb -> ZipPackageType.SplitBundle(apkEntries)

        // Has AndroidManifest somewhere (e.g. nested in root): Single APK fallback
        hasRootManifest -> ZipPackageType.SingleApk

        // No Android package content found at all
        else -> ZipPackageType.NotAPackage
    }
}

private data class ParsedManifest(
    val packageName: String,
    val versionName: String?,
    val versionCode: Long?,
    val splitApkIds: Map<String, String> = emptyMap(),
    val permissions: List<String> = emptyList(),
    val minSdk: Int? = null,
    val targetSdk: Int? = null,
)

/**
 * Reads an XAPK / APKPure `manifest.json`. Beyond the headline metadata it carries the split
 * table (`split_apks: [{file, id}]`), which is the only reliable way to know which nested APK is
 * the base and which are config splits — the file names are informational, not contractual.
 */
private fun parseXapkManifest(json: String): ParsedManifest? {
    return try {
        val obj = JSONObject(json)
        val pkg = obj.optString("package_name").takeIf { it.isNotBlank() } ?: return null
        val splitApkIds = linkedMapOf<String, String>()
        obj.optJSONArray("split_apks")?.let { arr ->
            for (i in 0 until arr.length()) {
                when (val item = arr.opt(i)) {
                    is JSONObject -> {
                        val file = item.optString("file").takeIf { it.isNotBlank() }
                        val id = item.optString("id")
                        if (file != null) splitApkIds[file] = id.ifBlank { "base" }
                    }
                    is String -> if (item.isNotBlank()) splitApkIds[item] = "base"
                }
            }
        }
        val permissions = obj.optJSONArray("permissions")?.let { arr ->
            (0 until arr.length()).mapNotNull { arr.optString(it).takeIf(String::isNotBlank) }
        }.orEmpty()
        ParsedManifest(
            packageName = pkg,
            versionName = obj.optString("version_name").takeIf { it.isNotBlank() },
            versionCode = when {
                obj.has("version_code") -> obj.optString("version_code").toLongOrNull()
                    ?: obj.optLong("version_code", 0L)
                else -> null
            },
            splitApkIds = splitApkIds,
            permissions = permissions,
            minSdk = obj.optString("min_sdk_version").toIntOrNull(),
            targetSdk = obj.optString("target_sdk_version").toIntOrNull(),
        )
    } catch (_: Exception) {
        null
    }
}

/**
 * `.apkm` metadata: APKMirror's `info.json` uses its own field names (`pname`, `versioncode`,
 * `min_api`, …) and carries no split table, so only the package-level fields are read here.
 */
private fun parseApkmInfoJson(json: String): ParsedManifest? {
    return try {
        val obj = JSONObject(json)
        val pkg = obj.optString("pname").takeIf { it.isNotBlank() }
            ?: obj.optString("package_name").takeIf { it.isNotBlank() }
            ?: return null
        ParsedManifest(
            packageName = pkg,
            versionName = obj.optString("release_version").takeIf { it.isNotBlank() }
                ?: obj.optString("version_name").takeIf { it.isNotBlank() },
            versionCode = obj.optString("versioncode").toLongOrNull()
                ?: obj.optString("version_code").toLongOrNull(),
            splitApkIds = emptyMap(),
            permissions = emptyList(),
            minSdk = obj.optString("min_api").toIntOrNull()
                ?: obj.optString("min_sdk_version").toIntOrNull(),
            targetSdk = obj.optString("target_api").toIntOrNull()
                ?: obj.optString("target_sdk_version").toIntOrNull(),
        )
    } catch (_: Exception) {
        null
    }
}
