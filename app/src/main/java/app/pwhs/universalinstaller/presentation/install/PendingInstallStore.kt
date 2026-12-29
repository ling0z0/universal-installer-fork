package app.pwhs.universalinstaller.presentation.install

import android.net.Uri
import app.pwhs.universalinstaller.IntentHandoff
import app.pwhs.universalinstaller.domain.model.ApkInfo
import timber.log.Timber
import java.io.File
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger

/**
 * Installs that have been parsed but not yet confirmed, held at process scope while a notification
 * waits for the user's answer.
 *
 * What used to be kept here was always a private copy of every APK, because the URI an external app
 * hands us carries a one-shot read grant tied to the activity that received it: once that activity
 * finishes the file cannot be re-read, so re-parsing when the user finally taps Install is not an
 * option. [app.pwhs.universalinstaller.presentation.install.util.PendingInstallStager] now resolves
 * the source to its original path whenever that path stays openable (directly, or through root), so
 * [Entry.apkUris] may point straight at the user's file and [Entry.stagedFiles] is empty.
 *
 * A process-scoped object rather than a DI singleton, matching [IntentHandoff]. Entries are dropped
 * when consumed or cancelled; nothing is persisted across process death, and a notification that
 * outlives the process is stale by definition — [get] returning null is the signal to cancel it.
 */
object PendingInstallStore {

    /**
     * @param apkUris what the install will read — the user's own file when it stays openable,
     *   otherwise cached copies. Never a bare caller URI, whose grant may already be gone.
     * @param originalUri the source, kept for delete-after-install and OBB extraction. Unreadable
     *   once the receiving activity is gone; treat as a label, not a handle.
     * @param obbEntries OBB members found inside an archive during parse.
     * @param attachedObbs OBBs the user attached by hand before switching away.
     * @param isDowngrade the parse already compared versions; carried so the notification path can
     *   refuse to auto-install without consent.
     * @param apkInfo the finished parse, held so the dialog can be opened later showing exactly what
     *   was parsed — split selection included. Re-parsing would lose the split entries for archive
     *   formats (only the extracted members survive in cache, not the archive), and installing a base
     *   APK while believing it was a split package is the kind of wrong this avoids.
     * @param stagedFiles copies this entry owns and must remove when the install will not happen.
     *   Empty for the no-copy paths, which is the point.
     * @param analysisSkipped the user skipped VirusTotal / tracker analysis for this file; carried
     *   across the notification hand-off so restoring does not restart the scan they opted out of.
     */
    data class Entry(
        val id: String,
        val apkUris: List<Uri>,
        val originalUri: Uri?,
        val fileName: String,
        val packageName: String,
        val appName: String,
        val iconPath: String?,
        val obbEntries: List<ObbEntry> = emptyList(),
        val attachedObbs: List<AttachedObb> = emptyList(),
        val isDowngrade: Boolean = false,
        val apkInfo: ApkInfo? = null,
        val stagedFiles: List<File> = emptyList(),
        val analysisSkipped: Boolean = false,
    )

    private val entries = ConcurrentHashMap<String, Entry>()
    private val nextId = AtomicInteger(1)

    /** @return the stored entry, whose [Entry.id] keys both the notification and its actions. */
    fun put(
        apkUris: List<Uri>,
        originalUri: Uri?,
        fileName: String,
        packageName: String,
        appName: String,
        iconPath: String?,
        obbEntries: List<ObbEntry> = emptyList(),
        attachedObbs: List<AttachedObb> = emptyList(),
        isDowngrade: Boolean = false,
        apkInfo: ApkInfo? = null,
        stagedFiles: List<File> = emptyList(),
        analysisSkipped: Boolean = false,
    ): Entry {
        val entry = Entry(
            id = "pending-${nextId.getAndIncrement()}",
            apkUris = apkUris,
            originalUri = originalUri,
            fileName = fileName,
            packageName = packageName,
            appName = appName,
            iconPath = iconPath,
            obbEntries = obbEntries,
            attachedObbs = attachedObbs,
            isDowngrade = isDowngrade,
            apkInfo = apkInfo,
            stagedFiles = stagedFiles,
            analysisSkipped = analysisSkipped,
        )
        entries[entry.id] = entry
        return entry
    }

    fun put(entry: Entry): Entry {
        entries[entry.id] = entry
        return entry
    }

    fun get(id: String): Entry? = entries[id]

    /**
     * Takes the entry out — the install is starting, or the user said no. Removing deliberately does
     * not delete [Entry.stagedFiles]: the caller installs from them right after consuming. Use
     * [release] when the install is not going to happen.
     */
    fun consume(id: String): Entry? = entries.remove(id)

    /**
     * Drops the entry's private copies. Call this on every path where the install will not happen
     * (the user declined, the prompt was never answered and the entry is being discarded).
     *
     * Unlinking a multi-hundred-megabyte APK is not free on every filesystem, and this is called
     * from a broadcast receiver, so the deletes run on a short-lived thread instead of the caller's.
     */
    fun release(entry: Entry?) {
        entry ?: return
        entries.remove(entry.id)
        val files = entry.stagedFiles
        if (files.isEmpty()) return
        Thread {
            files.forEach { file ->
                runCatching { if (file.delete()) Timber.d("Released staged copy %s", file.name) }
            }
        }.apply { isDaemon = true; start() }
    }

    /** Paths owned by entries still in memory — everything else in the staging dir is garbage. */
    fun liveStagedPaths(): Set<String> =
        entries.values.flatMap { entry -> entry.stagedFiles.map { it.absolutePath } }.toSet()

    /**
     * Stable per-entry request code so each pending install owns its own PendingIntents and a second
     * prompt cannot overwrite the first one's actions.
     */
    fun requestCode(id: String, action: String): Int = "$id/$action".hashCode()
}
