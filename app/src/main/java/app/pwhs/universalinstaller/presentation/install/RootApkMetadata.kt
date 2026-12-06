package app.pwhs.universalinstaller.presentation.install

import android.content.Context
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.drawable.BitmapDrawable
import android.graphics.drawable.Drawable
import android.os.Build
import android.util.LruCache
import com.topjohnwu.superuser.Shell
import timber.log.Timber
import java.io.File
import java.util.concurrent.ConcurrentHashMap

/**
 * Metadata for root-only-readable APK paths without on-device aapt/unzip.
 *
 * Uses libsu [Shell] (already on the opensource classpath) to stage a short-lived
 * copy the app can open, then [PackageManager.getPackageArchiveInfo] + loadIcon.
 * The temp file is deleted in finally — only version text and optional bitmaps stay cached.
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
        val temp = File(
            context.cacheDir,
            "root_meta_${path.hashCode().toUInt()}_${Thread.currentThread().id}.apk",
        )
        try {
            stageViaRoot(path, temp)
            if (!temp.exists() || temp.length() == 0L) {
                error("empty staged apk")
            }

            val flags = PackageManager.GET_META_DATA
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
            var icon: Bitmap? = null
            if (appInfo != null) {
                appInfo.sourceDir = temp.absolutePath
                appInfo.publicSourceDir = temp.absolutePath
                icon = runCatching { drawableToBitmap(appInfo.loadIcon(pm)) }.getOrNull()
            }

            return Info(pkgName, versionCode, versionName) to icon
        } finally {
            runCatching { if (temp.exists()) temp.delete() }
        }
    }

    /** Root-copy [srcPath] to [dest] and make it app-readable; no lingering ui_scan dir. */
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
