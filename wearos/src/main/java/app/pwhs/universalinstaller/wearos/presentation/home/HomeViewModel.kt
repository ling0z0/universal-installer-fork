package app.pwhs.universalinstaller.wearos.presentation.home

import android.content.Context
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import app.pwhs.core.network.DownloadResult
import app.pwhs.core.network.NetworkApkDownloader
import app.pwhs.core.util.StorageStats
import app.pwhs.core.util.StorageUtil
import app.pwhs.core.util.TransferFormatter
import app.pwhs.universalinstaller.wearos.data.WearApkInfo
import app.pwhs.universalinstaller.wearos.data.WearApkRepository
import app.pwhs.universalinstaller.wearos.data.WearReceiveProgress
import app.pwhs.universalinstaller.wearos.data.WearReceiveState
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class HomeViewModel(
    private val context: Context,
    private val repository: WearApkRepository,
) : ViewModel() {

    private val downloader = NetworkApkDownloader(context.applicationContext)

    val apks: StateFlow<List<WearApkInfo>> = repository.apks
    val isLoading: StateFlow<Boolean> = repository.isLoading
    val receiveState: StateFlow<WearReceiveState> = WearReceiveProgress.state

    private val _storage = MutableStateFlow(StorageStats(0L, 0L, 0L, 0f))
    val storage: StateFlow<StorageStats> = _storage.asStateFlow()

    private val _queueBytes = MutableStateFlow(0L)
    val queueBytes: StateFlow<Long> = _queueBytes.asStateFlow()

    private val _urlDownloadState = MutableStateFlow(WearUrlDownloadState())
    val urlDownloadState: StateFlow<WearUrlDownloadState> = _urlDownloadState.asStateFlow()

    private var urlDownloadJob: Job? = null

    init {
        viewModelScope.launch {
            repository.refresh()
            refreshStorage()
        }
    }

    fun delete(id: String) {
        viewModelScope.launch {
            repository.deleteById(id)
            refreshStorage()
        }
    }

    fun downloadFromUrl(rawUrl: String) {
        val trimmed = rawUrl.trim()
        if (trimmed.isBlank() || _urlDownloadState.value.isDownloading) return
        urlDownloadJob?.cancel()
        urlDownloadJob = viewModelScope.launch {
            _urlDownloadState.value = WearUrlDownloadState(isDownloading = true, progressPct = 0)
            val result = withContext(Dispatchers.IO) {
                downloader.download(trimmed) { progress ->
                    val pct = progress.progress?.let { (it * 100f).toInt() } ?: 0
                    val speed = TransferFormatter.formatSpeed(progress.speedBytesPerSec)
                    _urlDownloadState.value = _urlDownloadState.value.copy(
                        progressPct = pct.coerceIn(0, 100),
                        speedText = speed,
                    )
                }
            }
            when (result) {
                is DownloadResult.Success -> {
                    val staged = withContext(Dispatchers.IO) {
                        val target = repository.createTempApkFile(result.fileName)
                        result.file.inputStream().use { input ->
                            target.outputStream().use { out -> input.copyTo(out) }
                        }
                        result.file.delete()
                        target
                    }
                    val apkInfo = repository.addApk(staged)
                    if (apkInfo == null) {
                        staged.delete()
                        _urlDownloadState.value = WearUrlDownloadState(
                            error = "Could not parse downloaded package",
                        )
                        return@launch
                    }
                    refreshStorage()
                    _urlDownloadState.value = WearUrlDownloadState(completedApkId = apkInfo.id)
                }
                is DownloadResult.Error -> {
                    _urlDownloadState.value = WearUrlDownloadState(error = result.message)
                }
                DownloadResult.Cancelled -> {
                    _urlDownloadState.value = WearUrlDownloadState()
                }
            }
        }
    }

    fun cancelUrlDownload() {
        urlDownloadJob?.cancel()
        urlDownloadJob = null
        _urlDownloadState.value = WearUrlDownloadState()
    }

    fun resetUrlDownload() {
        urlDownloadJob?.cancel()
        urlDownloadJob = null
        _urlDownloadState.value = WearUrlDownloadState()
    }

    private suspend fun refreshStorage() {
        _queueBytes.value = repository.queueBytes()
        _storage.value = StorageUtil.getStorageStats()
    }
}
