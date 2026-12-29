package app.pwhs.universalinstaller.presentation.install

import com.topjohnwu.superuser.Shell
import timber.log.Timber
import java.io.File

/**
 * Root-only file operations for package files the app uid cannot open:
 * `Android/data/<pkg>`, `Android/obb/<pkg>` and `/data/data/<pkg>/cache`.
 *
 * Even with `MANAGE_EXTERNAL_STORAGE` those directories stay closed to the app, so the only usable
 * primitives are uid-0 shell commands. Reading is handled by [RootZipReader] (pipes, no files) and
 * parsing by [RootApkParser]; this object keeps the two operations that must touch the filesystem:
 * probing whether uid 0 can read a path, and removing originals.
 *
 * Everything here blocks on [Shell]; call it from a worker thread.
 */
internal object RestrictedRootFiles {

    /** Paths per `rm` invocation — one shell fork per batch instead of per file. */
    private const val RM_BATCH = 40

    /** Reuses the scanner's probe so both agree on what "has root" means. */
    fun hasRoot(): Boolean = RootApkScanner.isRootAvailable()

    /** The app itself cannot open this path, so a privileged backend is required. */
    fun needsPrivilegedAccess(path: String): Boolean = !File(path).canRead()

    /**
     * Probe through uid 0 instead of assuming: OEM SELinux policies differ enough that "there is a su
     * binary" does not guarantee uid 0 can read a given `Android/data` file. Used before pointing a
     * deferred install at the original path rather than copying it.
     */
    fun canReadViaRoot(path: String): Boolean {
        if (!hasRoot()) return false
        val result = runCatching { Shell.cmd("[ -r ${shq(path)} ] && echo yes").exec() }.getOrNull()
        return result?.isSuccess == true && result.out.any { it.trim() == "yes" }
    }

    /**
     * Delete originals through uid 0 in batches. Plain `File.delete()` cannot reach these paths, and
     * `rm -f` exits 0 even when the file survives (SELinux/OEM policy can veto removals under
     * `Android/data` even for uid 0), so every path is verified afterwards and only the ones that are
     * actually gone are reported back.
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

    fun shq(value: String): String = "'" + value.replace("'", "'\\''") + "'"
}