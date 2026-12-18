package app.pwhs.universalinstaller.presentation.manage

import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.height
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.Launch
import androidx.compose.material.icons.rounded.FolderZip
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Inventory2
import androidx.compose.material.icons.rounded.Share
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import app.pwhs.universalinstaller.R
import app.pwhs.universalinstaller.domain.model.InstalledApp

@Composable
internal fun AppQuickActionsSection(
    app: InstalledApp,
    launchable: Boolean,
    extractInProgress: Boolean,
    onOpenApp: () -> Unit,
    onExtract: () -> Unit,
    onShare: () -> Unit,
    onOpenAppInfo: () -> Unit,
) {
    Spacer(Modifier.height(4.dp))

    val quickActions = buildList {
        if (launchable) {
            add(
                AppActionItem(
                    icon = Icons.AutoMirrored.Rounded.Launch,
                    iconTint = MaterialTheme.colorScheme.primary,
                    label = stringResource(R.string.manage_action_open_app),
                    onClick = onOpenApp,
                )
            )
        }
        add(
            AppActionItem(
                icon = if (app.hasSplits) Icons.Rounded.FolderZip else Icons.Rounded.Inventory2,
                iconTint = MaterialTheme.colorScheme.primary,
                label = stringResource(R.string.extract_action),
                enabled = !extractInProgress,
                onClick = onExtract,
            )
        )
        add(
            AppActionItem(
                icon = Icons.Rounded.Share,
                iconTint = MaterialTheme.colorScheme.primary,
                label = stringResource(R.string.manage_action_share),
                enabled = !extractInProgress,
                onClick = onShare,
            )
        )
        add(
            AppActionItem(
                icon = Icons.Rounded.Info,
                iconTint = MaterialTheme.colorScheme.primary,
                label = stringResource(R.string.manage_action_app_info),
                onClick = onOpenAppInfo,
            )
        )
    }

    AppQuickActionsRow(items = quickActions)
    Spacer(Modifier.height(4.dp))
}
