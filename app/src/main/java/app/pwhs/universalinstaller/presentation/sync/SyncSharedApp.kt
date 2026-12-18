package app.pwhs.universalinstaller.presentation.sync

import android.content.Context
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import app.pwhs.core.util.ApkContentAccessor
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.koin.core.context.GlobalContext
import java.io.File

data class SyncSharedApp(
    val packageName: String,
    val appName: String,
    val versionName: String,
    val sizeBytes: Long,
    val hasSplits: Boolean,
) {
    val downloadFileName: String
        get() {
            val safeName = "$appName${versionName.takeIf { it.isNotBlank() }?.let { "-$it" }.orEmpty()}"
                .replace(Regex("[\\\\/:*?\"<>|\\p{Cntrl}]"), "_")
                .trim()
                .ifBlank { packageName }
            return "$safeName.${if (hasSplits) "apks" else "apk"}"
        }
}

internal data class SyncApkSource(val path: String, val sizeBytes: Long) {
    val uri: Uri get() = Uri.fromFile(File(path))
}

internal object SyncSharedAppQueue {
    suspend fun add(context: Context, packageName: String, fallbackName: String): SyncSharedApp =
        withContext(Dispatchers.IO) {
            val pm = context.packageManager
            val appInfo = getApplicationInfo(pm, packageName)
            val packageInfo = getPackageInfo(pm, packageName)
            val paths = listOfNotNull(appInfo.sourceDir) + appInfo.splitSourceDirs.orEmpty()
            if (paths.isEmpty() || paths.any(String::isBlank)) {
                error("Installed APK paths are unavailable")
            }

            val accessor = GlobalContext.get().get<ApkContentAccessor>()
            val sizeBytes = paths.sumOf { path ->
                accessor.length(context, Uri.fromFile(File(path)), path).takeIf { it > 0L }
                    ?: File(path).length().coerceAtLeast(0L)
            }
            val app = SyncSharedApp(
                packageName = packageName,
                appName = runCatching { appInfo.loadLabel(pm).toString() }
                    .getOrNull()?.takeIf { it.isNotBlank() } ?: fallbackName,
                versionName = packageInfo.versionName.orEmpty(),
                sizeBytes = sizeBytes,
                hasSplits = paths.size > 1,
            )
            SyncManager.sharedApps.value = SyncManager.sharedApps.value
                .filterNot { it.packageName == packageName } + app
            app
        }

    fun remove(packageName: String) {
        SyncManager.sharedApps.value = SyncManager.sharedApps.value.filterNot { it.packageName == packageName }
    }

    fun resolveSources(
        context: Context,
        packageName: String,
        accessor: ApkContentAccessor,
    ): List<SyncApkSource>? {
        val pm = context.packageManager
        val appInfo = runCatching { getApplicationInfo(pm, packageName) }.getOrNull() ?: return null
        val paths = listOfNotNull(appInfo.sourceDir) + appInfo.splitSourceDirs.orEmpty()
        if (paths.isEmpty() || paths.any(String::isBlank)) return null

        return paths.map { path ->
            val size = accessor.length(context, Uri.fromFile(File(path)), path)
                .takeIf { it > 0L }
                ?: File(path).length().takeIf { it > 0L }
                ?: return null
            SyncApkSource(path, size)
        }
    }

    private fun getApplicationInfo(pm: PackageManager, packageName: String) =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getApplicationInfo(packageName, PackageManager.ApplicationInfoFlags.of(0))
        } else {
            @Suppress("DEPRECATION")
            pm.getApplicationInfo(packageName, 0)
        }

    private fun getPackageInfo(pm: PackageManager, packageName: String) =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getPackageInfo(packageName, PackageManager.PackageInfoFlags.of(0))
        } else {
            @Suppress("DEPRECATION")
            pm.getPackageInfo(packageName, 0)
        }
}
