package app.pwhs.universalinstaller.presentation.install

import android.content.Context
import com.topjohnwu.superuser.Shell
import java.io.File

internal object RootApkScanner {

    fun isRootAvailable(): Boolean {
        return runCatching {
            when (Shell.isAppGrantedRoot()) {
                true -> true
                false -> false
                null -> {
                    if (File("/system/bin/su").exists() || File("/system/xbin/su").exists()) {
                        Shell.getShell().isRoot
                    } else {
                        false
                    }
                }
            }
        }.getOrDefault(false)
    }

    fun scanRootRestrictedDirs(
        context: Context,
        roots: List<File>,
        supportedExtensions: Set<String>,
        out: MutableMap<String, FoundPackageFile>,
    ) {
        if (!isRootAvailable()) return

        val targetPaths = mutableListOf<String>()
        roots.forEach { root ->
            val dataDir = File(root, "Android/data")
            if (dataDir.exists()) targetPaths.add(dataDir.absolutePath)
            val obbDir = File(root, "Android/obb")
            if (obbDir.exists()) targetPaths.add(obbDir.absolutePath)
        }
        val appData = File("/data/data")
        if (appData.exists()) {
            targetPaths.add("/data/data/*/cache")
        }

        if (targetPaths.isEmpty()) return

        val pathsArg = targetPaths.joinToString(" ")
        val exts = supportedExtensions.joinToString(" -o ") { "-name \"*.$it\"" }
        val cmd = "find $pathsArg -maxdepth 5 \\( $exts \\) -exec stat -c \"%n|%s|%Y\" {} + 2>/dev/null"

        val result = runCatching { Shell.cmd(cmd).exec() }.getOrNull() ?: return
        if (!result.isSuccess) return

        val ourPackage = context.packageName

        for (line in result.out) {
            val parts = line.split('|')
            val path = parts.getOrNull(0)?.trim() ?: continue
            if (path.isBlank() || out.containsKey(path)) continue
            // Skip Google Play Store internal splits and our own cache dir
            if (path.contains("/com.android.vending/") || path.contains("/$ourPackage/")) continue

            val sizeBytes = parts.getOrNull(1)?.toLongOrNull() ?: 0L
            val modifiedSec = parts.getOrNull(2)?.toLongOrNull() ?: 0L
            val modifiedMillis = if (modifiedSec > 0L) modifiedSec * 1000L else System.currentTimeMillis()

            val origFile = File(path)
            val ext = origFile.extension.lowercase()
            if (ext !in supportedExtensions) continue

            // Keep the real path. Do not root-cp into cache/scanned_root — install backends
            // that hold root (or a privileged session) can read the original location and
            // stream into the package installer without a second copy under this app's data dir.
            out[path] = FoundPackageFile(
                path = path,
                name = origFile.name,
                sizeBytes = if (sizeBytes > 0L) sizeBytes else runCatching { origFile.length() }.getOrDefault(0L),
                modifiedMillis = modifiedMillis,
                extension = ext,
                originalPath = path,
            )
        }
    }
}
