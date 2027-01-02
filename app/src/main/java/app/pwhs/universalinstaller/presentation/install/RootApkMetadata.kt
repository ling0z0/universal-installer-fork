package app.pwhs.universalinstaller.presentation.install

import android.app.Application
import android.content.Context
import android.net.Uri
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Canvas
import android.graphics.drawable.BitmapDrawable
import android.graphics.drawable.Drawable
import android.os.Build
import android.util.LruCache
import app.pwhs.core.install.BundleArchiveFallbackReader
import app.pwhs.universalinstaller.privileged.PrivilegedServiceClient
import app.pwhs.universalinstaller.util.RestrictedApkReader
import app.pwhs.universalinstaller.util.SignatureCertInfo
import app.pwhs.universalinstaller.util.SignatureCheck
import com.topjohnwu.superuser.Shell
import timber.log.Timber
import java.io.File
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap

/**
 * Metadata + icons for root-only-readable APK paths.
 *
 * Flow per path (cached after first success):
 * 1. Ask [PrivilegedRootService] to parse the archive in place. That process runs as UID 0,
 *    so `PackageParser` reads the base APK under `/data/app` directly, and the icon is
 *    rasterised there and returned as PNG bytes over binder — **no copy is written to the app
 *    cache**.
 * 2. Only if that fails, read `AndroidManifest.xml` + the signing block through
 *    [app.pwhs.core.util.ApkContentAccessor] (root channel) — still no copy in the app cache.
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
        /** 完整证书（sha1/md5/主体/有效期/签名方案），拿不到时回落到 [certSha256]。 */
        val certInfo: SignatureCertInfo? = null,
        val abis: List<String> = emptyList(),
        val isAndroidAutoSupported: Boolean = false,
        val isWearOsSupported: Boolean = false,
        val isTestOnly: Boolean = false,
        val sizeBytes: Long = -1L,
    )

    private const val MAX_PARSED = 200

    /** Square edge the root process rasterises icons to before PNG compression. */
    private const val ICON_EDGE_PX = 144

    /** 列表里的容器图标：与安装对话框同一档（192），base 里的位图按需降采样到这一边。 */
    private const val BUNDLE_ICON_EDGE_PX = 192

    /** 容器扩展名：图标要走「进容器找 base」这条路，而不是当单包解析。 */
    private val BUNDLE_EXTENSIONS = setOf("apks", "xapk", "apkm")

    private val infoCache = object : LruCache<String, Info>(MAX_PARSED) {}
    private val iconCache = object : LruCache<String, Bitmap>(2 * 1024 * 1024) {
        override fun sizeOf(key: String, value: Bitmap): Int = value.byteCount
    }

    /** 结构变了（多了 certInfo/abis）就换前缀，避免同进程内继续命中旧的空字段条目。 */
    private fun infoKey(path: String): String = "v2:$path"

    fun infoFor(context: Context, path: String): Info? {
        synchronized(infoCache) {
            val hit = infoCache.get(infoKey(path))
            // Skip stale entries that never got a cert so a fixed extractor can retry.
            if (hit != null && hit.certSha256.isNotBlank()) return hit
        }
        if (!RootApkScanner.isRootAvailable()) return null
        return runCatching { parseAndCache(context, path)?.first }
            .onFailure { Timber.w(it, "Root PackageManager parse failed for %s", path) }
            .getOrNull()
    }

    fun iconBitmap(context: Context, path: String): Bitmap? {
        synchronized(iconCache) { iconCache.get(path) }?.let { return it }
        if (!RootApkScanner.isRootAvailable()) return null
        // 受限目录里的 split 包（.xapk / .apks / .apkm）：base.apk 在容器内部，走 accessor 的
        // root 通道就地读嵌套中央目录 + 那一两张候选位图。容器不落盘，也不用先解包，
        // 所以列表里能直接出真图标。
        if (File(path).extension.lowercase(Locale.US) in BUNDLE_EXTENSIONS) {
            val bundleIcon = runCatching {
                BundleArchiveFallbackReader.decodeBundleIcon(
                    context,
                    Uri.fromFile(File(path)),
                    BUNDLE_ICON_EDGE_PX,
                )
            }.onFailure { Timber.w(it, "Restricted bundle icon failed for %s", path) }.getOrNull()
            if (bundleIcon != null) {
                synchronized(iconCache) { iconCache.put(path, bundleIcon) }
            }
            return bundleIcon
        }
        return runCatching { parseAndCache(context, path)?.second }
            .onFailure { Timber.w(it, "Root icon parse failed for %s", path) }
            .getOrNull()
    }

    /** Drawable for install dialog UI (wraps cached bitmap when available). */
    fun iconDrawable(context: Context, path: String): Drawable? {
        val bmp = iconBitmap(context, path) ?: return null
        return BitmapDrawable(context.resources, bmp)
    }

    private fun parseAndCache(context: Context, path: String): Pair<Info, Bitmap?>? {
        synchronized(infoCache) {
            val cachedInfo = infoCache.get(infoKey(path))
            val cachedIcon = synchronized(iconCache) { iconCache.get(path) }
            if (cachedInfo != null) return cachedInfo to cachedIcon
        }
        // 1) Root process parses the archive in place — no cache copy is produced.
        val pair = runCatching { parseViaRootService(context, path) }
            .onFailure { Timber.w(it, "Root service parse failed for %s", path) }
            .getOrNull()
            // 2) Root service 不可用：走 accessor（root 通道）在内存里解析 manifest + 签名，不落盘。
            ?: parseViaAccessor(context, path)
            ?: return null
        synchronized(infoCache) { infoCache.put(infoKey(path), pair.first) }
        pair.second?.let { bmp -> synchronized(iconCache) { iconCache.put(path, bmp) } }
        return pair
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
        // UID 0 回的原始证书 + 签名方案：一份 DER 就能算出 sha1/md5/主体/有效期，不用再读文件。
        val schemes = bundle.getStringArray("signingSchemes")?.toList().orEmpty()
        val certInfo = bundle.getByteArray("certRaw")
            ?.let { runCatching { SignatureCheck.extractCertInfoFromBytes(it, schemes) }.getOrNull() }
        val info = Info(
            packageName = pkgName,
            versionCode = bundle.getLong("versionCode", 0L),
            versionName = bundle.getString("versionName"),
            permissions = bundle.getStringArray("permissions")?.toList().orEmpty(),
            minSdk = bundle.getInt("minSdk", 0),
            targetSdk = bundle.getInt("targetSdk", 0),
            certSha256 = certInfo?.sha256 ?: bundle.getString("certSha256").orEmpty(),
            certInfo = certInfo,
            abis = bundle.getStringArray("abis")?.toList().orEmpty(),
            isAndroidAutoSupported = false,
            isWearOsSupported = features.contains("android.hardware.type.watch"),
            isTestOnly = bundle.getBoolean("isTestOnly", false),
            sizeBytes = bundle.getLong("sizeBytes", -1L),
        )
        return info to icon
    }

    /**
     * 受限路径的兜底：不复制整包，只通过 [app.pwhs.core.util.ApkContentAccessor] 读
     * `AndroidManifest.xml` 条目和文件尾部签名块。图标拿不到就返回 null（列表会用它自己的
     * 图标通路），元数据仍然完整。
     */
    private fun parseViaAccessor(context: Context, path: String): Pair<Info, Bitmap?>? {
        val uri = Uri.fromFile(File(path))
        val meta = RestrictedApkReader.meta(context, uri) ?: return null
        val certInfo = RestrictedApkReader.certs(context, uri).firstOrNull()
        val info = Info(
            packageName = meta.packageName,
            versionCode = meta.versionCode,
            versionName = meta.versionName.ifBlank { null },
            permissions = meta.permissions,
            minSdk = meta.minSdk,
            targetSdk = meta.targetSdk,
            certSha256 = certInfo?.sha256 ?: RestrictedApkReader.certSha256(context, uri),
            certInfo = certInfo,
            abis = RestrictedApkReader.abis(context, uri),
            isAndroidAutoSupported = false,
            isWearOsSupported = false,
            isTestOnly = meta.isTestOnly,
            sizeBytes = runCatching { File(path).length() }.getOrDefault(-1L),
        )
        return info to null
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
