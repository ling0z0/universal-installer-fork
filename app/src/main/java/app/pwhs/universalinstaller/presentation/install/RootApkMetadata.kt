package app.pwhs.universalinstaller.presentation.install

import android.content.Context
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.drawable.BitmapDrawable
import android.graphics.drawable.Drawable
import android.util.LruCache
import timber.log.Timber
import java.util.concurrent.ConcurrentHashMap

/**
 * Metadata for root-only-readable APK paths.
 *
 * Backed by [RootApkParser], which reads the zip directory and a few entries over a pipe — so unlike
 * the previous implementation there is no staged copy at all, not even a short-lived one: nothing is
 * written to `cache/`, and `cache/root_meta/` no longer exists.
 *
 * The cost is one cached parse per path (several `su` forks the first time). [parsedCache] keeps the
 * result so the list row's icon and the detail sheet's version text share a single parse.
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
    )

    /** A root scan of Android/data can surface hundreds of packages; keep the parse bounded. */
    private const val MAX_PARSED = 200

    private val parsedCache = LruCache<String, RootApkParser.Parsed>(MAX_PARSED)
    private val infoCache = ConcurrentHashMap<String, Info>()

    private val iconCache = object : LruCache<String, Bitmap>(2 * 1024 * 1024) {
        override fun sizeOf(key: String, value: Bitmap): Int = value.byteCount
    }

    fun infoFor(context: Context, path: String): Info? {
        infoCache[path]?.let { return it }
        val parsed = parsedFor(context, path) ?: return null
        val info = Info(
            packageName = parsed.packageName,
            versionCode = parsed.versionCode,
            versionName = parsed.versionName,
            permissions = parsed.permissions,
            minSdk = parsed.minSdk,
            targetSdk = parsed.targetSdk,
            certSha256 = parsed.certSha256,
            abis = parsed.abis,
            isAndroidAutoSupported = parsed.isAndroidAutoSupported,
            isWearOsSupported = parsed.isWearOsSupported,
            sizeBytes = parsed.sizeBytes,
        )
        infoCache[path] = info
        return info
    }

    fun iconBitmap(context: Context, path: String): Bitmap? {
        synchronized(iconCache) {
            iconCache.get(path)?.let { return it }
        }
        val parsed = parsedFor(context, path) ?: return null
        val drawable = parsed.icon ?: return null
        val bitmap = runCatching { drawableToBitmap(drawable) }.getOrNull() ?: return null
        synchronized(iconCache) { iconCache.put(path, bitmap) }
        return bitmap
    }

    private fun parsedFor(context: Context, path: String): RootApkParser.Parsed? {
        synchronized(parsedCache) { parsedCache.get(path) }?.let { return it }
        if (!RootApkScanner.isRootAvailable()) return null
        return runCatching {
            RootApkParser.parse(context, path)?.also { parsed ->
                synchronized(parsedCache) { parsedCache.put(path, parsed) }
            }
        }.onFailure { Timber.w(it, "Root APK parse failed for %s", path) }
            .getOrNull()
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