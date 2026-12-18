package app.pwhs.universalinstaller.presentation.sync

import android.content.Context
import app.pwhs.core.util.ApkContentAccessor
import timber.log.Timber
import java.io.InputStream
import java.io.PipedInputStream
import java.io.PipedOutputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

internal data class InstalledAppDownload(
    val stream: InputStream,
    val mimeType: String,
    val totalBytes: Long,
    val fileName: String,
)

internal object InstalledAppWebStream {
    fun prepare(
        context: Context,
        app: SyncSharedApp,
        accessor: ApkContentAccessor,
    ): InstalledAppDownload? {
        val sources = SyncSharedAppQueue.resolveSources(context, app.packageName, accessor) ?: return null
        val stream = if (sources.size == 1) {
            accessor.openStream(context, sources.single().uri, sources.single().path) ?: return null
        } else {
            createApksStream(context, sources, accessor)
        }
        return InstalledAppDownload(
            stream = stream,
            mimeType = if (sources.size > 1) "application/vnd.apks" else "application/vnd.android.package-archive",
            totalBytes = sources.sumOf { it.sizeBytes },
            fileName = app.downloadFileName,
        )
    }

    private fun createApksStream(
        context: Context,
        sources: List<SyncApkSource>,
        accessor: ApkContentAccessor,
    ): InputStream {
        val input = PipedInputStream(64 * 1024)
        val output = PipedOutputStream(input)
        Thread({
            try {
                ZipOutputStream(output.buffered()).use { zip ->
                    sources.forEachIndexed { index, source ->
                        val entryName = if (index == 0) "base.apk" else java.io.File(source.path).name
                        zip.putNextEntry(ZipEntry(entryName))
                        val apk = accessor.openStream(context, source.uri, source.path)
                            ?: error("Could not read ${source.path}")
                        apk.use { it.copyTo(zip, DEFAULT_BUFFER_SIZE) }
                        zip.closeEntry()
                    }
                }
            } catch (e: Exception) {
                Timber.e(e, "Failed while streaming split APK bundle")
                runCatching { output.close() }
            }
        }, "sync-apks-stream").apply {
            isDaemon = true
            start()
        }
        return input
    }
}
