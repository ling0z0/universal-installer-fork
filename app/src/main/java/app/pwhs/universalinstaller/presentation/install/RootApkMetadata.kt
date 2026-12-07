package app.pwhs.universalinstaller.presentation.install

import android.content.Context
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.drawable.BitmapDrawable
import android.graphics.drawable.Drawable
import android.os.Build
import android.util.LruCache
import timber.log.Timber
import java.util.concurrent.ConcurrentHashMap

/**
 * Metadata for root-only-readable APK paths without on-device aapt/unzip.
 *
 * The readable copy comes from [RestrictedRootFiles.snapshot] (a uid-0 `cp` into our own cache,
 * made app-readable), then [PackageManager.getPackageArchiveInfo] + `loadIcon` run against that
 * copy. The snapshot is deleted in `finally` — only version text and optional bitmaps stay
 * cached, so listing a directory full of huge bundles never leaves bytes behind.
 *
 * Install uses a different, longer-lived copy ([RestrictedRootFiles.stage]) precisely because
 * this helper deletes as soon as it has parsed.
 */
internal object RootApkMetadata {

    data class Info(
        val packageName: String,
        val versionCode: Long,
        val versionName: String?,
    )

    private val infoCache = ConcurrentHashMap<String, Info>()

    private val iconCache = object : LruCache<String, Bitmap>(2 * 1024 * 1024) {
        override fun sizeOf(key: String, value: Bitmap): Int = value.byteCount
    }

    fun infoFor(context: Context, path: String): Info? {
        infoCache[path]?.let { return it }
        if (!RootApkScanner.isRootAvailable()) return null
        return runCatching { parseAndCache(context, path).first }
            .onFailure { Timber.w(it, "Root metadata parse failed for %s", path) }
            .getOrNull()
    }

    fun iconBitmap(context: Context, path: String): Bitmap? {
        synchronized(iconCache) {
            iconCache.get(path)?.let { return it }
        }
        if (!RootApkScanner.isRootAvailable()) return null
        return runCatching { parseAndCache(context, path).second }
            .onFailure { Timber.w(it, "Root icon parse failed for %s", path) }
            .getOrNull()
    }

    private fun parseAndCache(context: Context, path: String): Pair<Info, Bitmap?> {
        val pair = parseWithPackageManager(context, path)
        infoCache[path] = pair.first
        pair.second?.let { bmp ->
            synchronized(iconCache) { iconCache.put(path, bmp) }
        }
        return pair
    }

    private fun parseWithPackageManager(context: Context, path: String): Pair<Info, Bitmap?> {
        val pm = context.packageManager
        val snapshot = RestrictedRootFiles.snapshot(context, path)
            ?: error("root snapshot unavailable for $path")
        try {
            val flags = PackageManager.GET_META_DATA
            val archive = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getPackageArchiveInfo(snapshot.absolutePath, PackageManager.PackageInfoFlags.of(flags.toLong()))
            } else {
                @Suppress("DEPRECATION")
                pm.getPackageArchiveInfo(snapshot.absolutePath, flags)
            } ?: error("getPackageArchiveInfo returned null")

            val pkgName = archive.packageName?.takeIf { it.isNotBlank() }
                ?: error("missing package name")
            val versionCode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                archive.longVersionCode
            } else {
                @Suppress("DEPRECATION")
                archive.versionCode.toLong()
            }
            val versionName = archive.versionName

            val appInfo = archive.applicationInfo
            var icon: Bitmap? = null
            if (appInfo != null) {
                appInfo.sourceDir = snapshot.absolutePath
                appInfo.publicSourceDir = snapshot.absolutePath
                icon = runCatching { drawableToBitmap(appInfo.loadIcon(pm)) }.getOrNull()
            }

            return Info(pkgName, versionCode, versionName) to icon
        } finally {
            runCatching { if (snapshot.exists()) snapshot.delete() }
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
}
