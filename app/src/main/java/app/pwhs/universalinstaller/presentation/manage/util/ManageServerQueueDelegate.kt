package app.pwhs.universalinstaller.presentation.manage.util

import android.app.Application
import app.pwhs.universalinstaller.presentation.manage.ExtractMode
import app.pwhs.universalinstaller.presentation.manage.ExtractState
import app.pwhs.universalinstaller.presentation.sync.SyncSharedAppQueue
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch

internal class ManageServerQueueDelegate(
    private val application: Application,
    private val scope: CoroutineScope,
    private val state: MutableStateFlow<ExtractState>,
) {
    private var job: Job? = null

    fun add(packageName: String, appName: String) {
        if (state.value is ExtractState.Running) return
        job?.cancel()
        state.value = ExtractState.Running(packageName, appName, 0L, 1L, ExtractMode.Server)
        job = scope.launch {
            state.value = try {
                SyncSharedAppQueue.add(application, packageName, appName)
                ExtractState.ServerQueued(appName)
            } catch (e: Exception) {
                ExtractState.Error(appName, e.message ?: "Could not add app to the LAN share queue", ExtractMode.Server)
            }
        }
    }
}
