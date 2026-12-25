package app.pwhs.universalinstaller.presentation.install

import android.app.Application
import android.content.Context
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Canvas
import android.graphics.drawable.BitmapDrawable
import android.graphics.drawable.Drawable
import android.os.Build
import android.util.LruCache
import app.pwhs.universalinstaller.privileged.PrivilegedServiceClient
import app.pwhs.universalinstaller.util.SignatureCheck
import com.topjohnwu.superuser.Shell
import timber.log.Timber
import java.io.File
import java.util.concurrent.ConcurrentHashMap

/**
 * Metadata + icons for root-only-readable APK paths.
 *
 * Flow per path (cached after first success):
 * 1. Ask [PrivilegedRootService] to parse the archive in place. That process runs as UID 0,
 *    so `PackageParser` reads the base APK under `/data/app` directly, and the icon is
 *    rasterised there and returned as PNG bytes over binder — **no copy is written to the app
 *    cache**.
 * 2. Only if that fails, fall back to the old path: root `cp` into [Context.getCacheDir],
 *    [PackageManager.getPackageArchiveInfo] + [ApplicationInfo.loadIcon], delete immediately.
 *
 * Nothing is left under `scanned_root` / `ui_scan`. Install still uses the **original**
 * absolute path (`file://` + root `pm install-write`).
 */
internal object RootApkMetadata {

    data class Info(
        val packageName: String,
        val versionCode: Long,
        val versionName: String?,
        val permissions: List<String> = emptyList(),
        val minSdk: Int = 0,
        val targetSdk: Int = 0,
        val certSha256: String = "",
        val abis: List<String> = emptyList(),
        val isAndroidAutoSupported: Boolean = false,
        val isWearOsSupported: Boolean = false,
        val sizeBytes: Long = -1L,
        val splitName: String? = null,
        val splitMetadataKnown: Boolean = false,
    )

    private const val MAX_PARSED = 200

    /** Square edge the root process rasterises icons to before PNG compression. */
    private const val ICON_EDGE_PX = 144

    private val infoCache = object : LruCache<String, Info>(MAX_PARSED) {}
    private val iconCache = object : LruCache<String, Bitmap>(2 * 1024 * 1024) {
        override fun sizeOf(key: String, value: Bitmap): Int = value.byteCount
    }

    fun infoFor(context: Context, path: String): Info? {
        synchronized(infoCache) {
            val hit = infoCache.get(path)
            // Skip stale entries that never got a cert so a fixed extractor can retry.
            if (hit != null && hit.certSha256.isNotBlank()) return hit
        }
        if (!RootApkScanner.isRootAvailable()) return null
        return runCatching { parseAndCache(context, path).first }
            .onFailure { Timber.w(it, "Root PackageManager parse failed for %s", path) }
            .getOrNull()
    }

    fun iconBitmap(context: Context, path: String): Bitmap? {
        synchronized(iconCache) { iconCache.get(path) }?.let { return it }
        if (!RootApkScanner.isRootAvailable()) return null
        return runCatching { parseAndCache(context, path).second }
            .onFailure { Timber.w(it, "Root icon parse failed for %s", path) }
            .getOrNull()
    }

    /** Drawable for install dialog UI (wraps cached bitmap when available). */
    fun iconDrawable(context: Context, path: String): Drawable? {
        val bmp = iconBitmap(context, path) ?: return null
        return BitmapDrawable(context.resources, bmp)
    }

    private fun parseAndCache(context: Context, path: String): Pair<Info, Bitmap?> {
        synchronized(infoCache) {
            val cachedInfo = infoCache.get(path)
            val cachedIcon = synchronized(iconCache) { iconCache.get(path) }
            if (cachedInfo != null) return cachedInfo to cachedIcon
        }
        // 1) Root process parses the archive in place — no cache copy is produced.
        val servicePair = runCatching { parseViaRootService(context, path) }
            .onFailure { Timber.w(it, "Root service parse failed for %s", path) }
            .getOrNull()
        val packageManagerResult = if (servicePair == null) {
            runCatching { parseWithPackageManager(context, path) }
        } else null
        val pair = servicePair ?: packageManagerResult?.getOrNull()
        val manifest = if (pair == null || !pair.first.splitMetadataKnown || pair.second == null) {
            runCatching { RootApkParser.parse(context, path) }
                .onFailure { Timber.w(it, "Root manifest parse failed for %s", path) }
                .getOrNull()
        } else null
        val info = pair?.first?.copy(
            splitName = manifest?.splitName ?: pair.first.splitName,
            splitMetadataKnown = manifest != null || pair.first.splitMetadataKnown,
        ) ?: manifest?.let {
            Info(
                packageName = it.packageName,
                versionCode = it.versionCode,
                versionName = it.versionName,
                permissions = it.permissions,
                minSdk = it.minSdk,
                targetSdk = it.targetSdk,
                certSha256 = it.certSha256,
                abis = it.abis,
                isAndroidAutoSupported = it.isAndroidAutoSupported,
                isWearOsSupported = it.isWearOsSupported,
                sizeBytes = it.sizeBytes,
                splitName = it.splitName,
                splitMetadataKnown = true,
            )
        } ?: run {
            packageManagerResult?.exceptionOrNull()?.let { throw it }
            error("Could not parse APK metadata for $path")
        }
        val bitmap = pair?.second ?: manifest?.icon?.let(::drawableToBitmap)
        synchronized(infoCache) { infoCache.put(path, info) }
        bitmap?.let { synchronized(iconCache) { iconCache.put(path, it) } }
        return info to bitmap
    }

    /**
     * Preferred path: let the UID 0 process open the archive itself. `PackageParser` runs
     * with root's read permissions, so a `base.apk` under `/data/app` is readable without
     * staging a copy; the icon is rasterised there and shipped back as compressed PNG bytes.
     */
    private fun parseViaRootService(context: Context, path: String): Pair<Info, Bitmap?>? {
        val application = context.applicationContext as? Application ?: return null
        val service = PrivilegedServiceClient.obtain(application) ?: return null
        val bundle = service.readArchiveMeta(path, ICON_EDGE_PX)
        if (bundle.isEmpty) return null

        val pkgName = bundle.getString("packageName")?.takeIf { it.isNotBlank() } ?: return null
        val features = bundle.getStringArray("features").orEmpty()
        val icon = bundle.getByteArray("iconPng")?.let { bytes ->
            runCatching { BitmapFactory.decodeByteArray(bytes, 0, bytes.size) }.getOrNull()
        }
        val info = Info(
            packageName = pkgName,
            versionCode = bundle.getLong("versionCode", 0L),
            versionName = bundle.getString("versionName"),
            permissions = bundle.getStringArray("permissions")?.toList().orEmpty(),
            minSdk = bundle.getInt("minSdk", 0),
            targetSdk = bundle.getInt("targetSdk", 0),
            certSha256 = bundle.getString("certSha256").orEmpty(),
            abis = emptyList(),
            isAndroidAutoSupported = false,
            isWearOsSupported = features.contains("android.hardware.type.watch"),
            sizeBytes = bundle.getLong("sizeBytes", -1L),
            splitName = bundle.getString("splitName"),
            splitMetadataKnown = bundle.getBoolean("splitMetadataKnown"),
        )
        return info to icon
    }

    private fun parseWithPackageManager(context: Context, path: String): Pair<Info, Bitmap?> {
        val pm = context.packageManager
        val temp = File(
            context.cacheDir,
            "root_meta_${path.hashCode().toUInt()}_${Thread.currentThread().id}.apk",
        )
        try {
            stageViaRoot(path, temp)
            if (!temp.exists() || temp.length() == 0L) error("empty staged apk")

            val flags = PackageManager.GET_META_DATA or
                PackageManager.GET_PERMISSIONS or
                PackageManager.GET_CONFIGURATIONS or
                SignatureCheck.archiveFlag
            val archive = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getPackageArchiveInfo(temp.absolutePath, PackageManager.PackageInfoFlags.of(flags.toLong()))
            } else {
                @Suppress("DEPRECATION")
                pm.getPackageArchiveInfo(temp.absolutePath, flags)
            } ?: error("getPackageArchiveInfo returned null")

            val pkgName = archive.packageName?.takeIf { it.isNotBlank() }
                ?: error("missing package name")
            val versionCode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                archive.longVersionCode
            } else {
                @Suppress("DEPRECATION") archive.versionCode.toLong()
            }
            val versionName = archive.versionName
            val appInfo = archive.applicationInfo
            val minSdk = appInfo?.minSdkVersion ?: 0
            val targetSdk = appInfo?.targetSdkVersion ?: 0
            val permissions = archive.requestedPermissions?.toList().orEmpty()
            val abis = runCatching {
                // nativeLibraryDir is for installed apps; from archive we scan zip names if needed
                emptyList<String>()
            }.getOrDefault(emptyList())
            val isWear = archive.reqFeatures?.any {
                it.name == "android.hardware.type.watch"
            } == true

            var icon: Bitmap? = null
            if (appInfo != null) {
                appInfo.sourceDir = temp.absolutePath
                appInfo.publicSourceDir = temp.absolutePath
                icon = runCatching { drawableToBitmap(appInfo.loadIcon(pm)) }.getOrNull()
            }

            // Compute outside Info(...) so ifBlank's lambda is not parsed as a trailing
            // argument to the data-class constructor (INAPPLICABLE_CANDIDATE).
            val certSha256 = run {
                val fromFile = SignatureCheck.extractCertSha256FromApkFile(context, temp)
                if (fromFile.isNotBlank()) fromFile else SignatureCheck.extractCertSha256(archive)
            }
            val info = Info(
                packageName = pkgName,
                versionCode = versionCode,
                versionName = versionName,
                permissions = permissions,
                minSdk = minSdk,
                targetSdk = targetSdk,
                certSha256 = certSha256,
                abis = abis,
                isAndroidAutoSupported = false,
                isWearOsSupported = isWear,
                sizeBytes = temp.length(),
                splitName = archive.splitNames?.firstOrNull(),
                splitMetadataKnown = true,
            )
            return info to icon
        } finally {
            runCatching { if (temp.exists()) temp.delete() }
        }
    }

    private fun stageViaRoot(srcPath: String, dest: File) {
        dest.parentFile?.mkdirs()
        val src = shQuote(srcPath)
        val dst = shQuote(dest.absolutePath)
        val result = Shell.cmd("cp $src $dst && chmod 644 $dst").exec()
        if (!result.isSuccess || !dest.exists()) {
            val detail = (result.out + result.err).joinToString("\n").ifBlank { "exit=${result.code}" }
            error("root cp failed: $detail")
        }
    }

    private fun drawableToBitmap(drawable: Drawable): Bitmap {
        if (drawable is BitmapDrawable && drawable.bitmap != null) {
            return drawable.bitmap
        }
        val width = drawable.intrinsicWidth.coerceAtLeast(1)
        val height = drawable.intrinsicHeight.coerceAtLeast(1)
        val bitmap = Bitmap.createBitmap(width, height, Bitmap.Config.ARGB_8888)
        val canvas = Canvas(bitmap)
        drawable.setBounds(0, 0, canvas.width, canvas.height)
        drawable.draw(canvas)
        return bitmap
    }

    private fun shQuote(value: String): String =
        "'" + value.replace("'", "'\\''") + "'"
}
