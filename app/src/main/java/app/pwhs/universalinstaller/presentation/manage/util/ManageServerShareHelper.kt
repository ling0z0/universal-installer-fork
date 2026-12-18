package app.pwhs.universalinstaller.presentation.manage.util

import app.pwhs.universalinstaller.domain.model.InstalledApp
import app.pwhs.universalinstaller.presentation.manage.ServerShareResult
import app.pwhs.universalinstaller.presentation.sync.SyncManager

object ManageServerShareHelper {

    fun register(
        packageName: String,
        appName: String,
        apps: List<InstalledApp>,
    ): ServerShareResult {
        val app = apps.firstOrNull { it.packageName == packageName }
        SyncManager.addInstalledApp(
            packageName = packageName,
            appName = appName,
            sizeBytes = app?.sizeBytes ?: 0L,
            hasSplits = app?.hasSplits == true,
        )
        return ServerShareResult(appName)
    }
}
