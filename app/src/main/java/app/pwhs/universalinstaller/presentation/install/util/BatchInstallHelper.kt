package app.pwhs.universalinstaller.presentation.install.util

import android.content.Context
import android.net.Uri
import app.pwhs.universalinstaller.R
import app.pwhs.universalinstaller.domain.model.ApkInfo
import app.pwhs.universalinstaller.domain.model.SplitType
import app.pwhs.universalinstaller.presentation.install.BatchApkEntry
import app.pwhs.universalinstaller.presentation.install.BatchInstallState
import app.pwhs.universalinstaller.util.extension.getDisplayName
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import timber.log.Timber

object BatchInstallHelper {

    suspend fun parseBatchUrisWithAckpine(
        context: Context,
        uris: List<Uri>,
        useMerge: Boolean,
        onProgress: (Int, Int) -> Unit,
    ): List<BatchApkEntry> = parseBatchUris(
        context = context,
        uris = uris,
        useMerge = useMerge,
        onProgress = onProgress,
        parseSingleForBatch = { uri, displayName, extension ->
            val splitProvider = InstallApkSplitsHelper.buildSplitProvider(context, uri, extension)
            var splitUris = emptyList<Uri>()
            val info = InstallApkSplitsHelper.extractApkInfoAndCacheUris(context, uri, splitProvider, displayName, false) { splitUris = it }
            info to splitUris
        }
    )

    suspend fun parseBatchUris(
        context: Context,
        uris: List<Uri>,
        useMerge: Boolean,
        onProgress: (Int, Int) -> Unit,
        parseSingleForBatch: suspend (Uri, String, String) -> Pair<ApkInfo, List<Uri>>,
    ): List<BatchApkEntry> = withContext(Dispatchers.IO) {
        val entries = mutableListOf<BatchApkEntry>()
        uris.forEachIndexed { index, uri ->
            val displayName = context.contentResolver.getDisplayName(uri)
            if (!PackageFileFilter.isSupportedPackage(context, uri, displayName)) {
                entries += BatchApkEntry(
                    uri = uri,
                    fileName = displayName,
                    apkInfo = ApkInfo(
                        appName = displayName.substringBeforeLast('.'),
                        packageName = "Unknown",
                        versionName = "",
                        versionCode = 0L,
                        icon = null,
                        minSdkVersion = 0,
                        targetSdkVersion = 0,
                        fileSizeBytes = 0,
                        permissions = emptyList(),
                    ),
                    splitUris = emptyList(),
                    selected = false,
                    parseError = "Unsupported file format",
                )
                onProgress(index + 1, uris.size)
                return@forEachIndexed
            }
            val extension = displayName.substringAfterLast('.', "").lowercase()
            try {
                val (info, splitUris) = parseSingleForBatch(uri, displayName, extension)
                entries += BatchApkEntry(
                    uri = uri,
                    fileName = displayName,
                    apkInfo = info,
                    splitUris = splitUris,
                    selected = splitUris.isNotEmpty(),
                    parseError = if (splitUris.isEmpty()) "No installable splits found" else null,
                )
            } catch (ce: CancellationException) {
                throw ce
            } catch (t: Exception) {
                Timber.e(t, "Batch parse failed for $uri")
                entries += BatchApkEntry(
                    uri = uri,
                    fileName = displayName,
                    apkInfo = ApkInfo(
                        appName = displayName.substringBeforeLast('.'),
                        packageName = "Unknown",
                        versionName = "",
                        versionCode = 0L,
                        icon = null,
                        minSdkVersion = 0,
                        targetSdkVersion = 0,
                        fileSizeBytes = 0,
                        permissions = emptyList(),
                    ),
                    splitUris = emptyList(),
                    selected = false,
                    parseError = t.message ?: "Parse failed",
                )
            }
            onProgress(index + 1, uris.size)
        }

        val dupLabel = context.getString(R.string.batch_install_dup_package)
        val mergedLabel = context.getString(R.string.batch_install_merged_splits)
        processBatchEntries(entries, useMerge, dupLabel, mergedLabel)
    }

    fun processBatchEntries(
        entries: List<BatchApkEntry>,
        useMerge: Boolean,
        dupLabel: String,
        mergedLabel: String,
    ): List<BatchApkEntry> {
        if (useMerge) {
            return entries.groupBy { it.apkInfo.packageName to it.apkInfo.versionCode }
                .values.flatMap { group ->
                    if (group.any { it.parseError != null }) return@flatMap group

                    val splitEntries = group.flatMap { it.apkInfo.splitEntries }
                    val bases = splitEntries.filter { it.type == SplitType.Base }
                    val splits = splitEntries.filter { it.type != SplitType.Base }
                    val knownStandaloneSplit = group.any {
                        it.apkInfo.splitMetadataKnown && it.apkInfo.splitName != null
                    }
                    if (group.size == 1 && bases.size == 1) return@flatMap group
                    if (group.size == 1 && bases.isEmpty() && splits.isEmpty() && !knownStandaloneSplit) {
                        return@flatMap group
                    }
                    val splitUris = group.flatMap { it.splitUris }.distinct()
                    val isValidSplitSet =
                        group.first().apkInfo.packageName.isNotBlank() &&
                            group.first().apkInfo.packageName != "Unknown" &&
                            group.first().apkInfo.versionCode > 0L &&
                            bases.size == 1 &&
                            splits.isNotEmpty() &&
                            splitEntries.size == splitUris.size &&
                            splits.map { it.name }.distinct().size == splits.size

                    when {
                        isValidSplitSet -> {
                            val orderedEntries = bases + splits.sortedBy { it.name }
                            val representative = group.first { entry ->
                                entry.apkInfo.splitEntries.any { it.type == SplitType.Base }
                            }
                            listOf(
                                representative.copy(
                                    splitUris = orderedEntries.map { it.uri },
                                    sourceUris = group.flatMap { it.sourceUris }.distinct(),
                                    conflictLabel = mergedLabel,
                                    apkInfo = representative.apkInfo.copy(
                                        splitCount = orderedEntries.size,
                                        fileSizeBytes = group.sumOf { it.apkInfo.fileSizeBytes },
                                        splitEntries = orderedEntries,
                                    ),
                                )
                            )
                        }
                        splits.isNotEmpty() || knownStandaloneSplit -> group.map {
                            it.copy(
                                selected = false,
                                parseError = "Split APK set is incomplete or ambiguous",
                            )
                        }
                        else -> group.mapIndexed { index, entry ->
                            if (index == 0) entry
                            else entry.copy(selected = false, conflictLabel = dupLabel)
                        }
                    }
                }
        } else {
            val seen = mutableSetOf<String>()
            return entries.map { entry ->
                val hasBase = entry.apkInfo.splitEntries.any { it.type == SplitType.Base }
                val hasSplit = entry.apkInfo.splitEntries.any { it.type != SplitType.Base } ||
                    (entry.apkInfo.splitMetadataKnown && entry.apkInfo.splitName != null)
                val e = if (entry.parseError == null && hasSplit && !hasBase) {
                    entry.copy(
                        selected = false,
                        parseError = "Split APK requires its matching base APK",
                    )
                } else entry
                when {
                    e.parseError != null -> e
                    e.apkInfo.packageName.isBlank() || e.apkInfo.packageName == "Unknown" -> e
                    e.apkInfo.packageName in seen -> e.copy(
                        selected = false,
                        conflictLabel = dupLabel,
                    )
                    else -> {
                        seen += e.apkInfo.packageName
                        e
                    }
                }
            }
        }
    }

    fun toggleBatchSelection(
        currentState: BatchInstallState,
        uri: Uri,
    ): BatchInstallState {
        val ready = currentState as? BatchInstallState.Ready ?: return currentState
        return BatchInstallState.Ready(
            ready.entries.map { e ->
                if (e.uri == uri && e.parseError == null) e.copy(selected = !e.selected) else e
            }
        )
    }

    fun setBatchAllSelected(
        currentState: BatchInstallState,
        selected: Boolean,
    ): BatchInstallState {
        val ready = currentState as? BatchInstallState.Ready ?: return currentState
        return BatchInstallState.Ready(
            ready.entries.map { e ->
                if (e.parseError == null) e.copy(selected = selected) else e
            }
        )
    }

    fun saveBatchDetail(
        currentState: BatchInstallState,
        uri: Uri,
        newSplitUris: List<Uri>,
    ): BatchInstallState {
        val ready = currentState as? BatchInstallState.Ready ?: return currentState
        val newEntries = ready.entries.map { entry ->
            if (entry.uri == uri) {
                entry.copy(splitUris = newSplitUris)
            } else {
                entry
            }
        }
        return BatchInstallState.Ready(newEntries)
    }
}
