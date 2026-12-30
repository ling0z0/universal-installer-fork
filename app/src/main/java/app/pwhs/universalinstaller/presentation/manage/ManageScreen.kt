@file:OptIn(androidx.compose.material3.ExperimentalMaterial3Api::class, androidx.compose.foundation.ExperimentalFoundationApi::class)
package app.pwhs.universalinstaller.presentation.manage

import android.content.Intent
import android.net.Uri
import android.provider.Settings
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.core.net.toUri
import app.pwhs.universalinstaller.R
import app.pwhs.universalinstaller.presentation.manage.logs.UninstallLogsActivity
import kotlinx.coroutines.launch
import app.pwhs.universalinstaller.presentation.manage.sheets.ManageSecurityScanSheet
import org.koin.androidx.compose.koinViewModel

@Composable
fun ManageScreen(
    modifier: Modifier = Modifier,
    viewModel: ManageViewModel = koinViewModel(),
) {
    val uiState by viewModel.uiState.collectAsState()
    val blockedPackages by viewModel.blacklist.collectAsState()
    val securityScanTarget by viewModel.securityScanTarget.collectAsState()
    val securityScanResult by viewModel.securityScanResult.collectAsState()
    val securityScanSha256 by viewModel.securityScanSha256.collectAsState()

    val context = LocalContext.current
    val inspectFileLauncher = androidx.activity.compose.rememberLauncherForActivityResult(
        contract = androidx.activity.result.contract.ActivityResultContracts.OpenDocument(),
    ) { uri ->
        if (uri != null) {
            context.startActivity(
                app.pwhs.universalinstaller.presentation.manage.inspector.AppInspectorActivity.createFileIntent(
                    context,
                    uri,
                    source = app.pwhs.core.telemetry.TelemetryEvents.INSPECTOR_SOURCE_MANAGE_FILE,
                )
            )
        }
    }
    UninstallUi(
        modifier = modifier,
        uiState = uiState,
        onSearchQueryChanged = viewModel::onSearchQueryChanged,
        onToggleAppFilter = viewModel::toggleAppFilter,
        onOpenAppPrivileged = viewModel::openAppPrivileged,
        onUninstall = viewModel::uninstallApp,
        onBlockPackage = viewModel::toggleBlockPackage,
        blockedPackages = blockedPackages,
        onExtract = viewModel::extractApp,
        onShare = viewModel::shareApp,
        onReinstall = viewModel::reinstallApp,
        onInstallToSecureFolder = viewModel::installToSecureFolder,
        onCheckVirusTotal = { app -> viewModel.scanVirusTotal(context, app) },
        onAddToServer = viewModel::addToServer,
        onSendToTv = viewModel::sendToTv,
        onForceStop = viewModel::forceStop,
        onSetEnabled = viewModel::setEnabled,
        onClearData = viewModel::clearAllData,
        queryStorage = viewModel::queryStorageStats,
        queryUsage = viewModel::queryUsageBuckets,
        onDismissExtractResult = viewModel::dismissExtractResult,
        onDismissPrivilegedResult = viewModel::dismissPrivilegedActionResult,
        onRefreshPrivileged = viewModel::refreshPrivilegedReady,
        onToggleSelection = viewModel::toggleSelection,
        onClearSelection = viewModel::clearSelection,
        onToggleSelectAll = viewModel::toggleSelectAll,
        onUninstallSelected = viewModel::uninstallSelected,
        onForceStopSelected = viewModel::forceStopSelected,
        onEnableSelected = viewModel::enableSelected,
        onDisableSelected = viewModel::disableSelected,
        onClearDataSelected = viewModel::clearDataSelected,
        onExtractSelected = viewModel::extractSelected,
        onDismissBatchExtractResult = viewModel::dismissBatchExtractResult,
        onOpenLogs = {
            context.startActivity(Intent(context, UninstallLogsActivity::class.java))
        },
        onOpenBackups = {
            context.startActivity(Intent(context, BackupsActivity::class.java))
        },
        onInspectApkFile = {
            inspectFileLauncher.launch(arrayOf("application/vnd.android.package-archive", "application/zip", "application/octet-stream", "*/*"))
        },
        onApplyDebloatPreset = viewModel::applyDebloatPreset,
        onRefresh = viewModel::refreshApps,
        onSortChange = viewModel::setSort,
        onGroupByChange = viewModel::setGroupBy,
        onUnusedFilterChange = viewModel::setUnusedFilter,
        onToggleTechFilter = viewModel::toggleTechFilter,
        onSelectAllFiltered = viewModel::selectAllFiltered,
        onResetFilters = viewModel::resetFilters,
        onRequestUsageAccess = {
            // Send user to the system Usage Access settings — we re-check on resume via
            // refreshUsageAccess() and reload the list if it flipped.
            runCatching {
                context.startActivity(
                    Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS)
                        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                )
            }
        },
        onRefreshUsageAccess = viewModel::refreshUsageAccess,
        onConfirmSystemApp = viewModel::confirmSystemAppPrompt,
        onDismissSystemApp = viewModel::dismissSystemAppPrompt,
    )

    securityScanTarget?.let { target ->
        ManageSecurityScanSheet(
            app = target,
            vtResult = securityScanResult,
            sha256 = securityScanSha256,
            onDismiss = viewModel::dismissSecurityScan,
            onRescan = { viewModel.scanVirusTotal(context, target) },
        )
    }
}

@OptIn(ExperimentalMaterial3Api::class, ExperimentalFoundationApi::class)
internal fun launchInstalledApp(context: android.content.Context, packageName: String) {
    val intent = context.packageManager.getLaunchIntentForPackage(packageName) ?: return
    intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
    runCatching { context.startActivity(intent) }
}

internal fun openAppInfoSettings(context: android.content.Context, packageName: String) {
    val intent = Intent(android.provider.Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
        data = "package:$packageName".toUri()
        addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
    }
    runCatching { context.startActivity(intent) }
}

/**
 * Wraps the cache-extracted APK in a FileProvider URI (if it's a file) or uses the SAF URI
 * directly, then fires a SEND chooser. Returns false when no chooser-capable Activity is
 * available so the caller can show feedback.
 */
internal fun launchShareIntent(
    context: android.content.Context,
    uri: android.net.Uri,
    appName: String,
): Boolean {
    val shareUri = if (uri.scheme == "file") {
        androidx.core.content.FileProvider.getUriForFile(
            context,
            "${app.pwhs.universalinstaller.BuildConfig.APPLICATION_ID}.fileprovider",
            java.io.File(uri.path!!),
        )
    } else {
        uri
    }
    val send = Intent(Intent.ACTION_SEND).apply {
        type = "application/vnd.android.package-archive"
        putExtra(Intent.EXTRA_STREAM, shareUri)
        addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
    }
    val chooser = Intent.createChooser(
        send,
        context.getString(
            app.pwhs.universalinstaller.R.string.manage_action_share_chooser,
            appName,
        ),
    ).apply { addFlags(Intent.FLAG_ACTIVITY_NEW_TASK) }
    return runCatching { context.startActivity(chooser); true }.getOrDefault(false)
}

@Suppress("unused")
internal fun appFilterLabel(filter: AppFilter): Int = when (filter) {
    AppFilter.User -> R.string.manage_filter_user
    AppFilter.System -> R.string.manage_filter_system
    AppFilter.Disabled -> R.string.manage_filter_disabled
    AppFilter.Blocked -> R.string.manage_filter_blocked
}

/**
 * Compact label/value chip for the storage row. Filled tonal so it reads as informational
 * rather than actionable — these are display-only.
 */
