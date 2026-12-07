package app.pwhs.universalinstaller.presentation.install

import android.content.Context
import android.net.Uri
import androidx.core.content.FileProvider
import com.topjohnwu.superuser.Shell
import java.io.File
import java.util.concurrent.ConcurrentHashMap
import timber.log.Timber

/**
 * Root-only file helpers for package files the app uid cannot open:
 * `Android/data/<pkg>`, `Android/obb/<pkg>` and `/data/data/<pkg>/cache`.
 *
 * Even with `MANAGE_EXTERNAL_STORAGE` those directories stay closed to the app, so the only
 * usable primitive is a uid-0 copy into this app's own cache plus a uid-0 `rm` for deletion.
 * Only our own copies are chmod'ed 0644 — an original file is never chmod'ed or chowned, since
 * that would tear down the user's storage isolation for a file we do not own.
 *
 * Every entry point blocks on [Shell] (root handshake + file I/O); call them from a worker
 * thread, never from Compose composition or the main thread.
 */
internal object RestrictedRootFiles {

    /** Short-lived parse snapshot; the caller deletes it as soon as PackageManager is done. */
    private const val META_DIR = "root_meta"

    /**
     * Longer-lived copy for the install flow: the same file is reused by the detail sheet,
     * the security scan and the install write, so it must not vanish after one parse.
     * Reclaimed by [app.pwhs.universalinstaller.presentation.install.util.AppCacheManager]'s
     * cache pruning, by [unstage], and by the existing delete-after-install path.
     */
    private const val STAGE_DIR = "restricted_stage"

    /** Paths per `rm` invocation — keeps one shell fork per batch instead of per file. */
    private const val RM_BATCH = 40

    private val staged = ConcurrentHashMap<String, File>()

    /** Reuses the same probe as the scanner so both agree on what "has root" means. */
    fun hasRoot(): Boolean = RootApkScanner.isRootAvailable()

    /** The app itself cannot open this path, so a privileged copy is required. */
    fun needsPrivilegedAccess(path: String): Boolean = !File(path).canRead()

    /**
     * Probe through uid 0 instead of assuming: OEM SELinux policies differ enough that "we have a su
     * binary" does not guarantee uid 0 can actually read a given `Android/data` file. Callers use
     * this to decide whether a deferred install may point straight at the original path instead of
     * copying it — see
     * [app.pwhs.universalinstaller.presentation.install.util.PendingInstallStager].
     */
    fun canReadViaRoot(path: String): Boolean {
        if (!hasRoot()) return false
        val result = runCatching { Shell.cmd("[ -r ${shq(path)} ] && echo yes").exec() }.getOrNull()
        return result?.isSuccess == true && result.out.any { it.trim() == "yes" }
    }

    private fun dir(context: Context, name: String): File =
        File(context.cacheDir, name).apply { if (!exists()) mkdirs() }

    /**
     * uid-0 copy of [src] into [dst], made app-readable. [dst] is removed on any failure so a
     * truncated copy can never be parsed as if it were a valid package.
     */
    private fun copyViaRoot(src: String, dst: File): Boolean {
        runCatching { if (dst.exists()) dst.delete() }
        val result = runCatching {
            Shell.cmd(
                "cp -f ${shq(src)} ${shq(dst.absolutePath)} && chmod 644 ${shq(dst.absolutePath)}",
            ).exec()
        }.getOrNull()
        if (result == null) {
            runCatching { dst.delete() }
            return false
        }
        if (!result.isSuccess || !dst.exists() || dst.length() <= 0L) {
            Timber.w(
                "Root cp failed for %s: %s",
                src,
                (result.out + result.err).joinToString("\n").ifBlank { "exit=${result.code}" },
            )
            runCatching { dst.delete() }
            return false
        }
        return true
    }

    /**
     * One-off readable snapshot for metadata/icon parsing. Caller owns the file and must delete
     * it — see [RootApkMetadata], which keeps the existing "parse then delete" lifecycle.
     */
    fun snapshot(context: Context, path: String): File? {
        if (!hasRoot()) return null
        val target = File(
            dir(context, META_DIR),
            "snap_${path.hashCode().toUInt()}_${Thread.currentThread().id}.apk",
        )
        return if (copyViaRoot(path, target)) target else null
    }

    /** Readable copy kept for the whole install flow. Cached per source path. */
    fun stage(context: Context, path: String): File? {
        staged[path]?.takeIf { it.exists() && it.length() > 0L }?.let { return it }
        if (!hasRoot()) return null
        val target = File(dir(context, STAGE_DIR), "stage_${path.hashCode().toUInt()}_${File(path).name}")
        if (!copyViaRoot(path, target)) return null
        staged[path] = target
        return target
    }

    /**
     * Install-ready URI for a restricted path. The staged copy lives under the internal cache,
     * which `file_paths.xml` already exposes via `<cache-path name="cache" path="."/>`, so every
     * install backend (system installer, Shizuku, root, manual) can open it unchanged.
     */
    fun stageUri(context: Context, path: String): Uri? = stage(context, path)?.let { file ->
        runCatching {
            FileProvider.getUriForFile(context, "${context.packageName}.fileprovider", file)
        }.getOrElse { Uri.fromFile(file) }
    }

    /** Drop the staged copy for [path] once the install finished (or was abandoned). */
    fun unstage(path: String) {
        staged.remove(path)?.let { file ->
            if (!file.delete()) runCatching { Shell.cmd("rm -f ${shq(file.absolutePath)}").exec() }
        }
    }

    /**
     * Delete originals through uid 0 in batches. Plain `File.delete()` cannot reach these paths,
     * and `rm -f` exits 0 even when the file survives (SELinux/OEM policies can veto removals
     * under `Android/data` even for uid 0), so each path is verified afterwards and only the
     * ones that are actually gone are reported back.
     */
    fun deleteAll(paths: List<String>): List<String> {
        if (paths.isEmpty() || !hasRoot()) return emptyList()
        val gone = mutableListOf<String>()
        paths.chunked(RM_BATCH).forEach { batch ->
            runCatching { Shell.cmd("rm -f " + batch.joinToString(" ") { shq(it) }).exec() }
                .onFailure { Timber.w(it, "Batch rm failed for %d paths", batch.size) }
            val probe = batch.joinToString("; ") { "test -e ${shq(it)} || echo GONE:$it" }
            val lines = runCatching { Shell.cmd(probe).exec().out.mapTo(HashSet()) { it.trim() } }
                .getOrDefault(hashSetOf())
            // Exact set match: a substring test would mark a.apk gone because a.apk.bak printed.
            batch.filterTo(gone) { "GONE:$it" in lines }
        }
        (paths - gone.toSet()).forEach { Timber.w("Still present after root rm: %s", it) }
        return gone
    }

    private fun shq(value: String): String = "'" + value.replace("'", "'\\''") + "'"
}
