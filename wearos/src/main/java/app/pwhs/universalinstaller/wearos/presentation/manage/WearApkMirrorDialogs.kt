package app.pwhs.universalinstaller.wearos.presentation.manage

import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.wear.compose.material3.AlertDialog
import androidx.wear.compose.material3.AlertDialogDefaults
import androidx.wear.compose.material3.FilledTonalButton
import androidx.wear.compose.material3.MaterialTheme
import androidx.wear.compose.material3.Text
import app.pwhs.core.domain.InstalledApp
import app.pwhs.universalinstaller.wearos.R

/** Compact Wear OS action picker when tapping an installed app. */
@Composable
fun WearAppActionDialog(
    app: InstalledApp?,
    onDismiss: () -> Unit,
    onExtractApk: (InstalledApp) -> Unit,
    onOpenAppInfo: (InstalledApp) -> Unit,
) {
    AlertDialog(
        visible = app != null,
        onDismissRequest = onDismiss,
        title = {
            Text(
                text = app?.appName.orEmpty(),
                textAlign = TextAlign.Center,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
            )
        },
        text = {
            if (app != null) {
                Text(
                    text = "v${app.versionName}",
                    textAlign = TextAlign.Center,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        },
    ) {
        if (app != null) {
            item {
                FilledTonalButton(
                    onClick = {
                        onDismiss()
                        onExtractApk(app)
                    },
                    modifier = Modifier.fillMaxWidth(),
                    label = {
                        Text(
                            text = stringResource(R.string.manage_extract_apk),
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    },
                )
            }
            item {
                FilledTonalButton(
                    onClick = {
                        onDismiss()
                        onOpenAppInfo(app)
                    },
                    modifier = Modifier.fillMaxWidth(),
                    label = {
                        Text(
                            text = stringResource(R.string.manage_app_info),
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    },
                )
            }
        }
        item {
            Spacer(Modifier.height(4.dp))
        }
    }
}

@Composable
fun WearExtractDialog(
    state: WearExtractState,
    onDismiss: () -> Unit,
) {
    val isRunning = state is WearExtractState.Running
    val title = when (state) {
        is WearExtractState.Running -> state.appName
        is WearExtractState.Done -> state.appName
        is WearExtractState.Error -> state.appName
        WearExtractState.Idle -> ""
    }
    val message = when (state) {
        is WearExtractState.Running -> stringResource(R.string.manage_extracting, state.progressPct)
        is WearExtractState.Done -> stringResource(R.string.manage_extract_done)
        is WearExtractState.Error -> state.message
        WearExtractState.Idle -> ""
    }

    AlertDialog(
        visible = state !is WearExtractState.Idle,
        onDismissRequest = { if (!isRunning) onDismiss() },
        title = {
            Text(
                text = title,
                textAlign = TextAlign.Center,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
            )
        },
        text = {
            Text(
                text = message,
                textAlign = TextAlign.Center,
            )
        },
        edgeButton = {
            if (!isRunning) {
                AlertDialogDefaults.EdgeButton(onClick = onDismiss) {
                    Text(stringResource(android.R.string.ok))
                }
            }
        },
    )
}
