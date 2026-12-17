package app.pwhs.universalinstaller.presentation.sync

import androidx.compose.runtime.Composable
import androidx.compose.ui.window.Dialog

@Composable
internal fun SendToTvDialogs(
    showSuccess: Boolean,
    successFileName: String?,
    showManualConnect: Boolean,
    savedTvIp: String,
    isConnectingManual: Boolean,
    manualError: String?,
    onDismissSuccess: () -> Unit,
    onSendAnother: () -> Unit,
    onDismissManualConnect: () -> Unit,
    onConnect: (String) -> Unit,
) {
    if (showSuccess) {
        Dialog(onDismissRequest = onDismissSuccess) {
            TvUploadSuccessCard(
                fileName = successFileName ?: "application.apk",
                onSendAnother = onSendAnother,
                onDone = onDismissSuccess,
            )
        }
    }

    if (showManualConnect) {
        ManualConnectDialog(
            initialIp = savedTvIp,
            isConnecting = isConnectingManual,
            errorMessage = manualError,
            onDismiss = onDismissManualConnect,
            onConnect = onConnect,
        )
    }
}
