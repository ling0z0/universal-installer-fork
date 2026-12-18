package app.pwhs.universalinstaller.presentation.sync

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import app.pwhs.core.util.ApkContentAccessor
import java.io.FilterInputStream
import java.io.IOException
import java.io.InputStream
import java.io.PipedInputStream
import java.io.PipedOutputStream
import java.io.File
import java.util.concurrent.atomic.AtomicReference
import java.util.zip.CRC32
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class InstalledApkPayload private constructor(
    val fileName: String,
    val contentLength: Long,
    private val source: () -> InputStream?,
) {
    fun openStream(): InputStream? = source()

    internal data class Entry(
        val name: String,
        val size: Long,
        val crc: Long = 0L,
        val openStream: () -> InputStream,
    )

    companion object {
        private const val COPY_BUFFER_SIZE = 64 * 1024
        private const val MAX_ZIP32_VALUE = 0xffff_ffffL

        fun fromPackage(
            context: Context,
            packageName: String,
            contentAccessor: ApkContentAccessor,
        ): InstalledApkPayload {
            val pm = context.packageManager
            val appInfo = getApplicationInfo(pm, packageName)
            val appName = appInfo.loadLabel(pm).toString().ifBlank { packageName }
            val versionName = getVersionName(pm, packageName)
            val stem = sanitizeFileName(listOf(appName, versionName).filter(String::isNotBlank).joinToString("-"))
            val base = entryFor(context, contentAccessor, appInfo.sourceDir, "base.apk")
            val splits = appInfo.splitSourceDirs.orEmpty().map { path ->
                entryFor(context, contentAccessor, path, File(path).name)
            }

            if (splits.isEmpty()) {
                return InstalledApkPayload("$stem.apk", base.size) {
                    base.openStream()
                }
            }

            val entries = listOf(base) + splits
            val measuredEntries = entries.map { entry ->
                entry.copy(crc = calculateCrc(entry))
            }
            return InstalledApkPayload(
                fileName = "$stem.apks",
                contentLength = storedZipLength(measuredEntries),
                source = { openStoredZip(measuredEntries) },
            )
        }

        internal fun storedZipLength(entries: List<Entry>): Long {
            require(entries.isNotEmpty()) { "An APKS archive needs at least one APK" }
            require(entries.size < 0xffff) { "Too many APK splits for an APKS archive" }
            var size = 22L
            for (entry in entries) {
                val nameLength = entry.name.toByteArray(Charsets.UTF_8).size
                require(nameLength <= 0xffff) { "APK split filename is too long" }
                require(entry.size in 0..MAX_ZIP32_VALUE) { "APK split is too large for APKS" }
                size = Math.addExact(size, 76L + nameLength * 2L)
                size = Math.addExact(size, entry.size)
            }
            require(size <= MAX_ZIP32_VALUE) { "APKS archive is too large" }
            return size
        }

        internal fun openStoredZip(entries: List<Entry>): InputStream {
            val input = PipedInputStream(COPY_BUFFER_SIZE)
            val output = PipedOutputStream(input)
            val failure = AtomicReference<Throwable?>()

            Thread({
                try {
                    val zip = ZipOutputStream(output)
                    zip.setLevel(0)
                    for (entry in entries) {
                        zip.putNextEntry(
                            ZipEntry(entry.name).apply {
                                method = ZipEntry.STORED
                                size = entry.size
                                compressedSize = entry.size
                                crc = entry.crc
                            },
                        )
                        entry.openStream().use { source ->
                            val buffer = ByteArray(COPY_BUFFER_SIZE)
                            while (true) {
                                val read = source.read(buffer)
                                if (read < 0) break
                                if (read > 0) zip.write(buffer, 0, read)
                            }
                        }
                        zip.closeEntry()
                    }
                    zip.close()
                } catch (t: Throwable) {
                    failure.set(t)
                    runCatching { output.close() }
                }
            }, "installed-apks-stream").apply {
                isDaemon = true
                start()
            }

            return object : FilterInputStream(input) {
                override fun read(): Int = super.read().also { checkFailureAtEof(it, failure) }

                override fun read(buffer: ByteArray, offset: Int, length: Int): Int =
                    super.read(buffer, offset, length).also { checkFailureAtEof(it, failure) }
            }
        }

        private fun checkFailureAtEof(read: Int, failure: AtomicReference<Throwable?>) {
            if (read < 0) failure.get()?.let { throw IOException("Could not stream APKS archive", it) }
        }

        private fun entryFor(
            context: Context,
            accessor: ApkContentAccessor,
            path: String?,
            name: String,
        ): Entry {
            require(!path.isNullOrBlank()) { "Installed APK path is missing" }
            val uri = Uri.fromFile(File(path))
            val length = accessor.length(context, uri, path)
            require(length > 0L) { "Could not read installed APK: $name" }
            return Entry(
                name = name,
                size = length,
                openStream = {
                    accessor.openStream(context, uri, path)
                        ?: throw IOException("Could not read installed APK: $name")
                },
            )
        }

        private fun calculateCrc(entry: Entry): Long {
            val crc = CRC32()
            entry.openStream().use {
                val buffer = ByteArray(COPY_BUFFER_SIZE)
                while (true) {
                    val read = it.read(buffer)
                    if (read < 0) break
                    if (read > 0) crc.update(buffer, 0, read)
                }
            }
            return crc.value
        }

        private fun getApplicationInfo(pm: PackageManager, packageName: String): ApplicationInfo =
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getApplicationInfo(packageName, PackageManager.ApplicationInfoFlags.of(0))
            } else {
                @Suppress("DEPRECATION")
                pm.getApplicationInfo(packageName, 0)
            }

        private fun getVersionName(pm: PackageManager, packageName: String): String =
            try {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    pm.getPackageInfo(packageName, PackageManager.PackageInfoFlags.of(0)).versionName.orEmpty()
                } else {
                    @Suppress("DEPRECATION")
                    pm.getPackageInfo(packageName, 0).versionName.orEmpty()
                }
            } catch (_: PackageManager.NameNotFoundException) {
                ""
            }

        private fun sanitizeFileName(value: String): String =
            value.map { if (it.isLetterOrDigit() || it in " ._-") it else '_' }
                .joinToString("")
                .trim()
                .trimEnd('.', ' ')
                .ifBlank { "app" }
    }

}
