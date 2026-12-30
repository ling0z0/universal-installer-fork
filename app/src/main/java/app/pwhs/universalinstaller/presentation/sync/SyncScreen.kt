package app.pwhs.universalinstaller.presentation.sync

import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.automirrored.rounded.HelpOutline
import androidx.compose.material.icons.rounded.Tune
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarDuration
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.SnackbarResult
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.LifecycleResumeEffect
import app.pwhs.core.presentation.adaptive.LocalAdaptiveLayoutInfo
import app.pwhs.core.presentation.adaptive.MaxWidthContainer
import app.pwhs.universalinstaller.R
import app.pwhs.universalinstaller.presentation.install.components.PackageDropZone
import app.pwhs.universalinstaller.presentation.setting.components.SyncOptionsBottomSheet
import org.koin.androidx.compose.koinViewModel

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SyncScreen(
    modifier: Modifier = Modifier,
    viewModel: SyncViewModel = koinViewModel(),
    initialTab: Int = 0,
) {
    val context = LocalContext.current
    val uiState by viewModel.uiState.collectAsState()
    val recentlyReceived by viewModel.recentlyReceived.collectAsState()
    val snackbarHostState = remember { SnackbarHostState() }

    var lanQueueSegment by rememberSaveable {
        mutableIntStateOf(if (initialTab == SyncActivity.TAB_RECEIVE) 1 else 0)
    }
    var showQrDialog by remember { mutableStateOf(false) }
    var showSettingsSheet by remember { mutableStateOf(false) }
    var showHelpSheet by remember { mutableStateOf(false) }
    var showLanQueueSheet by remember { mutableStateOf(false) }

    // Discover nearby Android TVs on LAN to float as satellite nodes on the radar.
    val discoveredTvs by remember(context) { TvDiscovery.discover(context) }
        .collectAsState(initial = emptyList())

    // Storage permission check
    var hasStoragePermission by remember { mutableStateOf(checkStoragePermission()) }
    var showStorageDialog by remember { mutableStateOf(false) }

    LifecycleResumeEffect(Unit) {
        hasStoragePermission = checkStoragePermission()
        onPauseOrDispose {}
    }

    val settingsLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult(),
    ) {
        hasStoragePermission = checkStoragePermission()
    }

    // Snackbar notification when a file is received over LAN
    LaunchedEffect(recentlyReceived) {
        recentlyReceived?.let { file ->
            val result = snackbarHostState.showSnackbar(
                message = context.getString(R.string.sync_receive_file_received_toast, file.name),
                actionLabel = context.getString(R.string.sync_receive_btn_install),
                duration = SnackbarDuration.Long,
            )
            if (result == SnackbarResult.ActionPerformed) {
                viewModel.installApk(context, file)
            }
            viewModel.clearRecentlyReceived()
        }
    }

    // File pickers for LAN share (multi-select) and Quick Drop (single-select)
    val onSyncFilesPicked: (List<Uri>) -> Unit = { uris ->
        if (uris.isNotEmpty()) viewModel.copyFilesToShareFolder(uris)
    }
    val lanFilePicker = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenMultipleDocuments(),
        onSyncFilesPicked,
    )
    val lanFallbackPicker = rememberLauncherForActivityResult(
        ActivityResultContracts.GetMultipleContents(),
        onSyncFilesPicked,
    )
    val launchLanPicker = {
        if (!hasStoragePermission) {
            showStorageDialog = true
        } else {
            val launched = runCatching { lanFilePicker.launch(arrayOf("*/*")) }.isSuccess
            if (!launched && runCatching { lanFallbackPicker.launch("*/*") }.isFailure) {
                Toast.makeText(context, context.getString(R.string.error_no_file_picker), Toast.LENGTH_SHORT).show()
            }
        }
    }

    val toggleLanServer: (Boolean) -> Unit = { enabled ->
        if (enabled && !hasStoragePermission) {
            showStorageDialog = true
        } else {
            viewModel.toggleServer(enabled)
        }
    }

    // Dialogs & Sheets
    if (showStorageDialog) {
        SyncStoragePermissionDialog(
            context = context,
            onDismiss = { showStorageDialog = false },
            onLaunchSettings = { settingsLauncher.launch(it) },
        )
    }
    if (showSettingsSheet) {
        SyncOptionsBottomSheet(
            syncOptions = uiState.syncOptions,
            onDismiss = { showSettingsSheet = false },
            onSyncServerPortChanged = viewModel::setSyncServerPort,
            onSyncRequirePinChanged = viewModel::setSyncRequirePin,
            onSyncPinCodeChanged = viewModel::setSyncPinCode,
        )
    }
    val currentServerUrl = uiState.serverUrl
    if (showQrDialog && currentServerUrl != null) {
        SyncQrDialog(serverUrl = currentServerUrl, onDismiss = { showQrDialog = false })
    }
    if (showHelpSheet) {
        SyncHelpBottomSheet(onDismiss = { showHelpSheet = false })
    }
    if (showLanQueueSheet) {
        SyncLanQueueSheet(
            uiState = uiState,
            selectedSegment = lanQueueSegment,
            onSelectSegment = { lanQueueSegment = it },
            onPickFiles = launchLanPicker,
            onDeleteSharedFile = { viewModel.deleteSharedFile(it) },
            onDeleteSharedApp = viewModel::deleteSharedApp,
            onInstallReceivedApk = {
                showLanQueueSheet = false
                viewModel.installApk(context, it)
            },
            onDeleteReceivedFile = { viewModel.deleteReceivedFile(it) },
            onToggleServer = toggleLanServer,
            onDismiss = { showLanQueueSheet = false },
        )
    }

    val adaptiveInfo = LocalAdaptiveLayoutInfo.current

    Scaffold(
        modifier = modifier,
        snackbarHost = { SnackbarHost(snackbarHostState) },
        topBar = {
            TopAppBar(
                title = {
                    Text(
                        text = stringResource(R.string.quick_transfer_sync_title),
                        fontWeight = FontWeight.Bold,
                    )
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = Color.Transparent,
                ),
                navigationIcon = {
                    IconButton(onClick = { (context as? android.app.Activity)?.finish() }) {
                        Icon(
                            Icons.AutoMirrored.Rounded.ArrowBack,
                            contentDescription = stringResource(R.string.back_cd),
                        )
                    }
                },
                actions = {
                    IconButton(onClick = { showHelpSheet = true }) {
                        Icon(
                            Icons.AutoMirrored.Rounded.HelpOutline,
                            contentDescription = stringResource(R.string.sync_send_how_it_works),
                        )
                    }
                    IconButton(onClick = { showSettingsSheet = true }) {
                        Icon(
                            Icons.Rounded.Tune,
                            contentDescription = stringResource(R.string.sync_server_settings),
                        )
                    }
                },
            )
        },
        bottomBar = {
            SyncBottomPeekBar(
                sharedCount = uiState.sharedFiles.size + uiState.sharedApps.size,
                receivedCount = uiState.receivedFiles.size,
                onClick = { showLanQueueSheet = true },
            )
        },
    ) { padding ->
        PackageDropZone(
            onUrisDropped = { uris ->
                if (!hasStoragePermission) {
                    showStorageDialog = true
                } else {
                    onSyncFilesPicked(uris)
                }
            },
            modifier = Modifier
                .fillMaxSize()
                .padding(padding),
        ) {
            MaxWidthContainer(
                maxWidth = if (adaptiveInfo.useTwoPane) 900.dp else 620.dp,
                modifier = Modifier.fillMaxSize(),
            ) {
                Column(
                    modifier = Modifier.fillMaxSize(),
                    horizontalAlignment = Alignment.CenterHorizontally,
                ) {
                    SyncLanRadarStage(
                        uiState = uiState,
                        discoveredTvs = discoveredTvs,
                        onToggleServer = toggleLanServer,
                        onShowQr = { showQrDialog = true },
                        onOpenSettings = { showSettingsSheet = true },
                        onPickFiles = launchLanPicker,
                        onOpenSendToTv = {
                            runCatching {
                                context.startActivity(Intent(context, SendToTvActivity::class.java))
                            }
                        },
                        modifier = Modifier.weight(1f),
                    )
                }
            }
        }
    }
}

private fun checkStoragePermission(): Boolean {
    return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
        Environment.isExternalStorageManager()
    } else {
        true
    }
}
