package app.pwhs.universalinstaller.presentation.install.util

import android.content.Context
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.provider.OpenableColumns
import app.pwhs.core.install.ZipInspectionResult
import app.pwhs.core.install.ZipPackageInspector
import app.pwhs.core.install.ZipPackageType
import app.pwhs.core.util.WatchAppCheck
import app.pwhs.universalinstaller.domain.model.ApkInfo
import app.pwhs.universalinstaller.domain.model.SplitEntry
import app.pwhs.universalinstaller.domain.model.SplitType
import app.pwhs.universalinstaller.presentation.install.RootApkMetadata
import app.pwhs.universalinstaller.presentation.install.RootApkParser
import app.pwhs.universalinstaller.presentation.manage.inspector.ApkBinaryMetadataReader
import app.pwhs.universalinstaller.presentation.install.EmptySplitSequence
import app.pwhs.universalinstaller.presentation.install.SingletonApkSequence
import app.pwhs.core.util.ApkContentAccessor
import app.pwhs.universalinstaller.util.RestrictedApkReader
import app.pwhs.universalinstaller.util.SignatureCheck
import app.pwhs.universalinstaller.util.SplitEntryUris
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import ru.solrudev.ackpine.splits.Apk
import ru.solrudev.ackpine.splits.ApkSplits.validate
import ru.solrudev.ackpine.splits.CloseableSequence
import ru.solrudev.ackpine.splits.SplitPackage
import ru.solrudev.ackpine.splits.SplitPackage.Companion.toSplitPackage
import ru.solrudev.ackpine.splits.ZippedApkSplits
import ru.solrudev.ackpine.splits.get
import timber.log.Timber
import java.io.File
import java.util.Locale
import java.util.zip.ZipFile

object InstallApkSplitsHelper {

    /** 尾部窗口候选：签名块 + 中央目录通常几 MB 以内，先小后大，避免一次吃满内存。 */
    private val CERT_TAIL_WINDOWS = intArrayOf(4 * 1024 * 1024, 16 * 1024 * 1024)

    /**
     * 零拷贝读字节统一走 [ApkContentAccessor]（DI 单例；拿不到时退回默认构造，只影响 root 通路）。
     */
    private val contentAccessor: ApkContentAccessor by lazy {
        runCatching {
            org.koin.core.context.GlobalContext.get().get<ApkContentAccessor>()
        }.getOrNull() ?: app.pwhs.universalinstaller.util.LibsuApkContentAccessor()
    }

    /**
     * Extensions that may be a zip container. `.apk+` is accepted by [PackageFileFilter] but has no
     * ackpine parser either, so it is treated as an archive here instead of falling through to the
     * single-APK branch (which used to feed the container straight to PackageManager).
     */
    private val ARCHIVE_EXTENSIONS = setOf("apks", "xapk", "apkm", "apk+", "zip")

    /** Split-id ABI tokens as they appear in `config.*` split names. */
    private val ABI_SPLIT_TOKENS = setOf(
        "armeabi", "armeabi_v7a", "arm64_v8a", "x86", "x86_64", "mips", "mips64",
    )

    /** Split-id density tokens → numeric dpi, which is what [applySmartPick] compares against. */
    private val DPI_SPLIT_TOKENS = mapOf(
        "ldpi" to 120,
        "mdpi" to 160,
        "tvdpi" to 213,
        "hdpi" to 240,
        "xhdpi" to 320,
        "xxhdpi" to 480,
        "xxxhdpi" to 640,
    )

    /**
     * Sniffs a container, preferring a real file so [ZipPackageInspector] can read the central
     * directory instead of inflating the whole stream: a `.xapk` may hold a multi-GB OBB, and
     * [java.util.zip.ZipInputStream] has to decompress through it to reach the next entry.
     */
    private fun inspectArchive(context: Context, uri: Uri): ZipInspectionResult =
        InstallScanHelper.resolveDirectFile(context, uri)?.let { ZipPackageInspector.inspect(it) }
            ?: ZipPackageInspector.inspect(context, uri)

    fun buildSplitProvider(
        context: Context,
        uri: Uri,
        extension: String,
    ): SplitPackage.Provider {
        val rawExt = extension.lowercase()
        val ext = if (PackageFileFilter.isSupportedExtension(rawExt)) rawExt else "apk"
        if (ext == "apk" ||
            context.contentResolver.getType(uri)?.lowercase() ==
            "application/vnd.android.package-archive"
        ) {
            return SingletonApkSequence(uri, context).toSplitPackage()
        }
        if (ext !in ARCHIVE_EXTENSIONS) {
            return SingletonApkSequence(uri, context).toSplitPackage()
        }

        // Sniff the container instead of trusting the file extension. An `.xapk` / `.apkm` /
        // zip-of-APKs has no `toc.pb`, so ackpine's ZippedApkSplits cannot enumerate it; handing it
        // over anyway used to throw inside the parse job and leave baseApkUri null, after which the
        // container itself went to PackageManager.getPackageArchiveInfo and failed with
        // `FileNotFoundException: AndroidManifest.xml`.
        val inspection = inspectArchive(context, uri)
        return when (inspection.type) {
            is ZipPackageType.SingleApk -> SingletonApkSequence(uri, context).toSplitPackage()
            // Unreadable or not a package at all: an empty provider lets the caller report
            // "no installable splits" instead of throwing or mis-parsing the container.
            is ZipPackageType.NotAPackage -> EmptySplitSequence().toSplitPackage()
            is ZipPackageType.SplitBundle -> when {
                // .apks — ackpine understands the toc.pb layout best, keep it in charge.
                inspection.hasTocPb -> ZippedApkSplits.getApksForUri(uri, context)
                    .validate()
                    .toSplitPackage()
                    .filterCompatible(context)
                // .xapk / .apkm / plain zip: extractApkInfoAndCacheUris() unpacks the bundle itself.
                else -> EmptySplitSequence().toSplitPackage()
            }
        }
    }

    suspend fun extractApkInfoAndCacheUris(
        context: Context,
        originalUri: Uri,
        splitPackage: SplitPackage.Provider,
        fileName: String,
        isBlocked: Boolean,
        onPendingUrisResolved: (List<Uri>) -> Unit,
    ): ApkInfo {
        val pm = context.packageManager
        val rawExt = fileName.substringAfterLast('.', "").lowercase()
        val extension = if (PackageFileFilter.isSupportedExtension(rawExt)) rawExt else "apk"
        val fileFormat = when (extension) {
            "apk" -> "APK"
            "apks" -> "APKS (Split Bundle)"
            "xapk" -> "XAPK (Split Bundle)"
            "apkm" -> "APKM (Split Bundle)"
            "zip" -> "ZIP Archive"
            else -> extension.uppercase()
        }

        val fileSize = try {
            context.contentResolver.query(originalUri, arrayOf(OpenableColumns.SIZE), null, null, null)
                ?.use { cursor ->
                    if (cursor.moveToFirst()) {
                        val idx = cursor.getColumnIndex(OpenableColumns.SIZE)
                        if (idx >= 0) cursor.getLong(idx) else 0L
                    } else 0L
                } ?: 0L
        } catch (_: Exception) {
            0L
        }

        val zipInspection = if (extension in ARCHIVE_EXTENSIONS) {
            inspectArchive(context, originalUri)
        } else null

        // Only a readable archive can be declared "not an installable package". When the container
        // sits behind a restricted path this uid cannot open, inspection fails to read it and must
        // not be mistaken for "not a package".
        if (zipInspection != null && !zipInspection.isInstallable && !zipInspection.readError) {
            Timber.w("ZIP file is not an installable package: %s", fileName)
            return ApkInfo(
                appName = fileName.substringBeforeLast('.'),
                packageName = "",
                versionName = "",
                versionCode = 0L,
                icon = null,
                minSdkVersion = 0,
                targetSdkVersion = 0,
                fileSizeBytes = fileSize,
                permissions = emptyList(),
                splitCount = 0,
                fileFormat = "ZIP Archive",
                supportedAbis = emptyList(),
                certSha256 = "",
                splitEntries = emptyList(),
                signatureMismatch = null,
                isBlocked = isBlocked,
                isAndroidAutoSupported = false,
                isWearOsSupported = false,
                trackers = emptyList(),
            )
        }

        var ackpinePackageName = zipInspection?.manifestPackageName ?: ""
        var ackpineVersionName = zipInspection?.manifestVersionName ?: ""
        var ackpineVersionCode = zipInspection?.manifestVersionCode ?: 0L
        var ackpineSize = 0L
        var splitCount = 0
        var baseApkUri: Uri? = null
        val supportedAbis = mutableListOf<String>()
        val splitEntries = mutableListOf<SplitEntry>()

        // .xapk / .apkm / zip-of-APKs with a readable container: name the entries instead of
        // extracting them. Every consumer (ackpine, `pm install-write` stdin, Shizuku) opens the
        // APK through ContentResolver, and [SplitEntryUris] streams the entry out of the ZIP, so
        // nothing is unpacked into the app cache and PackageManager is never asked to parse the
        // container (that used to fail with `FileNotFoundException: AndroidManifest.xml`).
        val streamedSplits = if (zipInspection != null && zipInspection.needsUnpack) {
            bundleSplitEntries(context, originalUri, zipInspection)
        } else null
        if (streamedSplits != null && streamedSplits.isNotEmpty()) {
            splitEntries.addAll(streamedSplits)
            splitCount = splitEntries.size
            baseApkUri = streamedSplits.firstOrNull { it.type == SplitType.Base }?.uri
                ?: streamedSplits.first().uri
            for (entry in streamedSplits) {
                if (entry.type == SplitType.Libs) supportedAbis.add(entry.name.replace('_', '-').lowercase())
            }
            applySmartPick(splitEntries, context)
            onPendingUrisResolved(splitEntries.filter { it.selected }.map { it.uri })
            val manifestPkg = zipInspection?.manifestPackageName.orEmpty()
            if (ackpinePackageName.isEmpty()) ackpinePackageName = manifestPkg
            if (ackpineVersionName.isEmpty()) ackpineVersionName = zipInspection?.manifestVersionName.orEmpty()
            if (ackpineVersionCode == 0L) ackpineVersionCode = zipInspection?.manifestVersionCode ?: 0L
            val bundleIcon = runCatching {
                InstallApkFallbackHelper.loadBundleIconDrawable(context, originalUri)
            }.getOrNull()
            Timber.d(
                "Streamed split bundle %s: %d entries, no unpack",
                fileName,
                streamedSplits.size,
            )
            // 签名证书：从 base 条目的尾部窗口里解析 APK Signing Block，随机读，解包与缓存都不需要。
            // 只有"本机已装同包名"时才比，因为那是唯一用到证书的地方。
            var bundleCertSha256 = ""
            var bundleCertInfo: app.pwhs.universalinstaller.util.SignatureCertInfo? = null
            var bundleMismatch: Boolean? = null
            var bundleInstalledCertInfo: app.pwhs.universalinstaller.util.SignatureCertInfo? = null
            val certPackageName = zipInspection?.manifestPackageName.orEmpty()
            val baseSplitEntry = streamedSplits.firstOrNull { it.type == SplitType.Base }
            if (baseSplitEntry != null && certPackageName.isNotBlank() &&
                SignatureCheck.isInstalled(context, certPackageName)
            ) {
                try {
                    val (sha256, info) = withContext(Dispatchers.IO) {
                        readBundledBaseSignature(context, originalUri, baseSplitEntry)
                    }
                    if (sha256.isNotBlank()) {
                        bundleCertSha256 = sha256
                        bundleCertInfo = info
                        val installed = SignatureCheck.extractInstalledCertInfo(context, certPackageName)
                        bundleInstalledCertInfo = installed
                        bundleMismatch = installed?.sha256?.takeIf { it.isNotBlank() }
                            ?.let { !it.equals(sha256, ignoreCase = true) }
                    }
                } catch (ce: kotlinx.coroutines.CancellationException) {
                    throw ce
                } catch (t: Throwable) {
                    Timber.w(t, "Signing block read failed for %s", fileName)
                }
            }
            return ApkInfo(
                appName = fileName.substringBeforeLast('.'),
                packageName = ackpinePackageName,
                versionName = ackpineVersionName,
                versionCode = ackpineVersionCode,
                icon = bundleIcon,
                minSdkVersion = zipInspection?.manifestMinSdk ?: 0,
                targetSdkVersion = zipInspection?.manifestTargetSdk ?: 0,
                fileSizeBytes = if (fileSize > 0) fileSize else ackpineSize,
                permissions = zipInspection?.manifestPermissions.orEmpty(),
                splitCount = splitCount,
                fileFormat = fileFormat,
                supportedAbis = supportedAbis.distinct(),
                certSha256 = bundleCertSha256,
                splitEntries = splitEntries,
                signatureMismatch = bundleMismatch,
                apkSignatureInfo = bundleCertInfo,
                installedSignatureInfo = bundleInstalledCertInfo,
                isBlocked = isBlocked,
                isAndroidAutoSupported = false,
                isWearOsSupported = false,
                trackers = emptyList(),
            )
        }

        // Unreadable container (another app's Android/data): the only case that still stages a
        // copy, because neither the ZIP nor its entries can be opened by this uid at all.
        val unpacked = if (zipInspection != null && zipInspection.readError) {
            try {
                withContext(Dispatchers.IO) { unpackSplitBundle(context, originalUri, zipInspection) }
            } catch (ce: kotlinx.coroutines.CancellationException) {
                throw ce
            } catch (e: Exception) {
                Timber.e(e, "Failed to unpack split bundle %s", fileName)
                null
            }
        } else null

        if (unpacked != null) {
            val baseUri = InstallScanHelper.resolveUriForFile(context, unpacked.baseApk)
            baseApkUri = baseUri
            splitEntries.add(
                SplitEntry(
                    name = "Base APK",
                    type = SplitType.Base,
                    uri = baseUri,
                    sizeBytes = unpacked.baseApk.length(),
                )
            )
            splitLoop@ for ((splitId, file) in unpacked.splits) {
                if (file == unpacked.baseApk) continue@splitLoop
                val (type, name) = classifySplitId(splitId)
                if (type == SplitType.Libs) {
                    supportedAbis.add(name.replace('_', '-').lowercase())
                }
                splitEntries.add(
                    SplitEntry(
                        name = name,
                        type = type,
                        uri = InstallScanHelper.resolveUriForFile(context, file),
                        sizeBytes = file.length(),
                    )
                )
            }
            splitCount = splitEntries.size
            if (ackpinePackageName.isEmpty()) ackpinePackageName = unpacked.packageName.orEmpty()
            applySmartPick(splitEntries, context)
            onPendingUrisResolved(splitEntries.filter { it.selected }.map { it.uri })
        }

        if (unpacked == null) {
            try {
                val sequence = splitPackage.get()
                var entries = try {
                    sequence.toList()
                } finally {
                    (sequence as? CloseableSequence<*>)?.close()
                }

                if (entries.isEmpty() && extension in setOf("apks", "xapk", "apkm", "zip")) {
                    Timber.w("SplitPackage enumerated 0 entries for $originalUri (fileName=$fileName ext=$extension) — retrying as single APK")
                    val fallbackSequence = SingletonApkSequence(originalUri, context).toSplitPackage().get()
                    entries = try {
                        fallbackSequence.toList()
                    } finally {
                        (fallbackSequence as? CloseableSequence<*>)?.close()
                    }
                }
                splitCount = entries.size
                if (entries.isEmpty() && baseApkUri != null) {
                    splitEntries.add(
                        SplitEntry(
                            name = "Base APK",
                            type = SplitType.Base,
                            uri = baseApkUri,
                            sizeBytes = fileSize.coerceAtLeast(0L),
                        )
                    )
                }

                // Restricted single package: ackpine cannot open the original file, so it enumerates
                // zero entries and baseApkUri stays null. Point a Base entry at the raw path instead —
                // RootTargetedInstaller installs it with `pm install-write <path>`, no copy involved.
                if (entries.isEmpty() && baseApkUri == null &&
                    originalUri.scheme == "file" &&
                    originalUri.path?.let { !File(it).canRead() } == true
                ) {
                    splitEntries.add(
                        SplitEntry(
                            name = "Base APK",
                            type = SplitType.Base,
                            uri = originalUri,
                            sizeBytes = fileSize.coerceAtLeast(0L),
                        )
                    )
                    baseApkUri = originalUri
                }

                for (entry in entries) {
                    val apk = entry.apk
                    if (ackpinePackageName.isEmpty()) {
                        ackpinePackageName = when (apk) {
                            is Apk.Base -> apk.packageName
                            is Apk.Libs -> apk.packageName
                            is Apk.Localization -> apk.packageName
                            is Apk.ScreenDensity -> apk.packageName
                            is Apk.Feature -> apk.packageName
                            is Apk.Other -> apk.packageName
                        }
                    }
                    if (ackpineVersionName.isEmpty()) {
                        ackpineVersionName = when (apk) {
                            is Apk.Base -> apk.versionName
                            else -> ""
                        }
                    }
                    if (ackpineVersionCode == 0L) {
                        ackpineVersionCode = when (apk) {
                            is Apk.Base -> apk.versionCode
                            is Apk.Libs -> apk.versionCode
                            is Apk.Localization -> apk.versionCode
                            is Apk.ScreenDensity -> apk.versionCode
                            is Apk.Feature -> apk.versionCode
                            is Apk.Other -> apk.versionCode
                        }
                    }
                    if (ackpineSize == 0L) {
                        ackpineSize = when (apk) {
                            is Apk.Base -> apk.size
                            is Apk.Libs -> apk.size
                            is Apk.Localization -> apk.size
                            is Apk.ScreenDensity -> apk.size
                            is Apk.Feature -> apk.size
                            is Apk.Other -> apk.size
                        }
                    }

                    when (apk) {
                        is Apk.Base -> {
                            baseApkUri = apk.uri
                            splitEntries.add(SplitEntry("Base APK", SplitType.Base, apk.uri, apk.size))
                        }
                        is Apk.Libs -> {
                            supportedAbis.add(apk.abi.name)
                            splitEntries.add(SplitEntry(apk.abi.name, SplitType.Libs, apk.uri, apk.size))
                        }
                        is Apk.Localization -> {
                            splitEntries.add(SplitEntry(apk.locale.toLanguageTag(), SplitType.Locale, apk.uri, apk.size))
                        }
                        is Apk.ScreenDensity -> {
                            splitEntries.add(SplitEntry("${apk.dpi}dpi", SplitType.ScreenDensity, apk.uri, apk.size))
                        }
                        is Apk.Feature -> {
                            splitEntries.add(SplitEntry(apk.name, SplitType.Feature, apk.uri, apk.size))
                        }
                        else -> {
                            val reclassified = InstallApkFallbackHelper.reclassifyOtherSplit(apk.name)
                            if (reclassified != null) {
                                if (reclassified.first == SplitType.Libs) {
                                    supportedAbis.add(reclassified.second)
                                }
                                splitEntries.add(SplitEntry(reclassified.second, reclassified.first, apk.uri, apk.size))
                            } else {
                                splitEntries.add(
                                    SplitEntry(
                                        name = apk.name.ifBlank { apk.uri.lastPathSegment ?: "unknown" },
                                        type = SplitType.Other,
                                        uri = apk.uri,
                                        sizeBytes = apk.size,
                                    )
                                )
                            }
                        }
                    }
                }

                applySmartPick(splitEntries, context)
                onPendingUrisResolved(splitEntries.filter { it.selected }.map { it.uri })
            } catch (e: Exception) {
                Timber.e(e, "Error reading SplitPackage entries")
            }
        }
        // An archive that neither ackpine nor the unpacker could turn into splits is not something
        // PackageManager can parse — return a metadata-only entry instead of handing it the container.
        if (splitEntries.isEmpty() && originalUri.scheme != "file" && extension in ARCHIVE_EXTENSIONS) {
            Timber.w(
                "No split entries resolved for %s (ext=%s inspected=%s) — metadata-only result",
                fileName,
                extension,
                zipInspection?.type?.javaClass?.simpleName ?: "none",
            )
        }

        val uriForParsing = baseApkUri ?: originalUri
        var appName = fileName.substringBeforeLast('.')
        var icon: android.graphics.drawable.Drawable? = null
        var permissions = emptyList<String>()
        var minSdk = 0
        var targetSdk = 0
        var signatureMismatch: Boolean? = null
        var apkSignatureInfo: app.pwhs.universalinstaller.util.SignatureCertInfo? = null
        var installedSignatureInfo: app.pwhs.universalinstaller.util.SignatureCertInfo? = null
        var certSha256 = ""
        var isAndroidAutoSupported = false
        var isWearOsSupported = false

        // Restricted path: parse in memory from range reads. This is the whole point — no temp
        // copy, no PackageManager, and the returned splitEntries already point at the original file.
        val restrictedPath = uriForParsing.takeIf { it.scheme == "file" }
            ?.path?.takeIf { !File(it).canRead() }
        if (restrictedPath != null) {
            // Kotlin PackageManager via short-lived root copy (RootApkMetadata); install still uses
            // the original file:// path with the root backend — no permanent app-dir cache.
            val meta = withContext(Dispatchers.IO) {
                val info = RootApkMetadata.infoFor(context, restrictedPath)
                val icon = RootApkMetadata.iconDrawable(context, restrictedPath)
                info to icon
            }
            val (info, icon) = meta
            if (info != null) {
                return ApkInfo(
                    appName = fileName.substringBeforeLast('.'),
                    packageName = info.packageName,
                    versionName = info.versionName ?: "",
                    versionCode = info.versionCode,
                    icon = icon,
                    minSdkVersion = info.minSdk,
                    targetSdkVersion = info.targetSdk,
                    fileSizeBytes = if (fileSize > 0) fileSize else info.sizeBytes,
                    permissions = info.permissions,
                    splitCount = splitEntries.size.coerceAtLeast(1),
                    fileFormat = fileFormat,
                    supportedAbis = info.abis.ifEmpty { supportedAbis.distinct() },
                    certSha256 = info.certSha256,
                    splitEntries = splitEntries,
                    signatureMismatch = null,
                    isBlocked = isBlocked,
                    isAndroidAutoSupported = info.isAndroidAutoSupported,
                    isWearOsSupported = info.isWearOsSupported,
                    trackers = emptyList(),
                )
            }
            // root service 拿不到：直接用 accessor 尾部窗口读 v2/v3 签名块，不落盘，也不引用 bundle 分支的变量。
            val restrictedCertInfo = runCatching {
                RestrictedApkReader.certs(context, uriForParsing).firstOrNull()
            }.getOrNull()
            val restrictedInstalledCertInfo = if (restrictedCertInfo != null && ackpinePackageName.isNotBlank()) {
                runCatching { SignatureCheck.extractInstalledCertInfo(context, ackpinePackageName) }.getOrNull()
            } else {
                null
            }
            Timber.w("Root PackageManager parse failed for %s — returning metadata-only entry", restrictedPath)
            return ApkInfo(
                appName = fileName.substringBeforeLast('.'),
                packageName = ackpinePackageName,
                versionName = ackpineVersionName,
                versionCode = ackpineVersionCode,
                icon = null,
                minSdkVersion = 0,
                targetSdkVersion = 0,
                fileSizeBytes = if (fileSize > 0) fileSize else ackpineSize,
                permissions = emptyList(),
                splitCount = splitEntries.size.coerceAtLeast(1),
                fileFormat = fileFormat,
                supportedAbis = supportedAbis.distinct(),
                certSha256 = restrictedCertInfo?.sha256.orEmpty(),
                splitEntries = splitEntries,
                signatureMismatch = restrictedInstalledCertInfo
                    ?.sha256
                    ?.takeIf { it.isNotBlank() }
                    ?.let { !it.equals(restrictedCertInfo?.sha256, ignoreCase = true) },
                apkSignatureInfo = restrictedCertInfo,
                installedSignatureInfo = restrictedInstalledCertInfo,
                isBlocked = isBlocked,
                isAndroidAutoSupported = false,
                isWearOsSupported = false,
                trackers = emptyList(),
            )
        }

        try {
            val directFile = InstallScanHelper.resolveDirectFile(context, uriForParsing)

            val createdTempFile: File?
            val parseFile: File
            if (directFile != null) {
                createdTempFile = null
                parseFile = directFile
            } else {
                val tempFile = File(context.cacheDir, "temp_parse_${System.currentTimeMillis()}.apk")
                context.contentResolver.openInputStream(uriForParsing)?.use { input ->
                    tempFile.outputStream().use { output -> input.copyTo(output, bufferSize = 64 * 1024) }
                }
                createdTempFile = tempFile
                parseFile = tempFile
            }

            val parseFlags = (PackageManager.GET_PERMISSIONS or
                    PackageManager.GET_SERVICES or
                    PackageManager.GET_META_DATA or
                    PackageManager.GET_CONFIGURATIONS or
                    SignatureCheck.archiveFlag).toLong()

            val packageInfo = try {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    pm.getPackageArchiveInfo(
                        parseFile.absolutePath,
                        PackageManager.PackageInfoFlags.of(parseFlags)
                    )
                } else {
                    @Suppress("DEPRECATION")
                    pm.getPackageArchiveInfo(
                        parseFile.absolutePath,
                        parseFlags.toInt(),
                    )
                }
            } catch (t: Throwable) {
                Timber.w(t, "PackageManager failed to parse $fileName — falling back to metadata")
                null
            }

            val signingSchemes = if (parseFile.exists()) {
                InstallApkFallbackHelper.detectSigningSchemes(parseFile)
            } else {
                emptyList()
            }

            if (packageInfo != null) {
                packageInfo.applicationInfo?.sourceDir = parseFile.absolutePath
                packageInfo.applicationInfo?.publicSourceDir = parseFile.absolutePath

                appName = packageInfo.applicationInfo?.loadLabel(pm)?.toString() ?: appName
                icon = try { packageInfo.applicationInfo?.loadIcon(pm) } catch (_: Exception) { null }
                permissions = packageInfo.requestedPermissions?.toList() ?: emptyList()
                minSdk = packageInfo.applicationInfo?.minSdkVersion ?: 0
                targetSdk = packageInfo.applicationInfo?.targetSdkVersion ?: 0
                signatureMismatch = SignatureCheck.isMismatch(context, packageInfo.packageName, packageInfo)
                certSha256 = SignatureCheck.extractCertSha256(packageInfo)
                apkSignatureInfo = SignatureCheck.extractCertInfo(packageInfo, signingSchemes)
                if (signatureMismatch == true) {
                    installedSignatureInfo = SignatureCheck.extractInstalledCertInfo(context, packageInfo.packageName)
                }

                val metaData = packageInfo.applicationInfo?.metaData
                val hasCarMeta = metaData?.containsKey("com.google.android.gms.car.application") == true ||
                        metaData?.containsKey("androidx.car.app.minCarApiLevel") == true ||
                        metaData?.containsKey("com.google.android.gms.car.notification.SmallIcon") == true
                val hasCarService = packageInfo.services?.any { service ->
                    service.name.contains("MediaBrowserService", ignoreCase = true) ||
                            service.name.contains("CarAppService", ignoreCase = true) ||
                            service.name.contains("CarService", ignoreCase = true)
                } ?: false
                isAndroidAutoSupported = hasCarMeta || hasCarService
                isWearOsSupported = packageInfo.reqFeatures?.any { it.name == WatchAppCheck.WATCH_FEATURE } == true

                if (ackpinePackageName.isEmpty()) ackpinePackageName = packageInfo.packageName
                if (ackpineVersionName.isEmpty()) ackpineVersionName = packageInfo.versionName ?: ""
                if (ackpineVersionCode == 0L) {
                    ackpineVersionCode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                        packageInfo.longVersionCode
                    } else {
                        @Suppress("DEPRECATION") packageInfo.versionCode.toLong()
                    }
                }
                if (icon == null && extension != "apk") {
                    icon = InstallApkFallbackHelper.loadBundleIconDrawable(context, originalUri)
                }
            } else {
                val fb = InstallApkFallbackHelper.resolve(context, originalUri, parseFile, extension != "apk")
                appName = fb.appName?.takeIf { it.isNotBlank() } ?: appName
                icon = fb.icon
                permissions = fb.permissions.ifEmpty { permissions }
                minSdk = fb.minSdk.takeIf { it > 0 } ?: minSdk
                targetSdk = fb.targetSdk.takeIf { it > 0 } ?: targetSdk
                isAndroidAutoSupported = isAndroidAutoSupported || fb.isAndroidAutoSupported
                isWearOsSupported = isWearOsSupported || fb.isWearOsSupported
                ackpinePackageName = ackpinePackageName.ifEmpty { fb.packageName.orEmpty() }
                ackpineVersionName = ackpineVersionName.ifEmpty { fb.versionName.orEmpty() }
                if (ackpineVersionCode == 0L && fb.versionCode > 0L) ackpineVersionCode = fb.versionCode
                val (fbSha256, fbCertInfo) = InstallApkFallbackHelper.extractFallbackSignatureInfo(parseFile, signingSchemes)
                if (certSha256.isBlank()) certSha256 = fbSha256
                if (apkSignatureInfo == null) apkSignatureInfo = fbCertInfo
            }

            if (parseFile.exists()) {
                try {
                    withContext(Dispatchers.IO) {
                        ZipFile(parseFile)
                    }.use { zip ->
                        if (supportedAbis.isEmpty()) {
                            val foundAbis = mutableSetOf<String>()
                            for (entry in zip.entries()) {
                                val name = entry.name
                                if (name.startsWith("lib/")) {
                                    val slash = name.indexOf('/', 4)
                                    if (slash > 4) foundAbis.add(name.substring(4, slash))
                                }
                            }
                            if (foundAbis.isNotEmpty()) supportedAbis.addAll(foundAbis.sorted())
                        }

                        if (!isAndroidAutoSupported) {
                            val manifestEntry = zip.getEntry("AndroidManifest.xml")
                            if (manifestEntry != null) {
                                val manifestBytes = zip.getInputStream(manifestEntry).use { it.readBytes() }
                                val manifestText = String(manifestBytes, Charsets.ISO_8859_1)
                                if (manifestText.contains("com.google.android.gms.car") ||
                                    manifestText.contains("androidx.car.app") ||
                                    manifestText.contains("MediaBrowserService") ||
                                    manifestText.contains("CarAppService") ||
                                    manifestText.contains("automotive_app_desc")
                                ) {
                                    isAndroidAutoSupported = true
                                }
                            }
                        }
                    }
                } catch (e: Exception) {
                    Timber.d(e, "Error scanning APK zip entries")
                }
            }

            createdTempFile?.delete()
        } catch (e: Exception) {
            Timber.e(e, "Error parsing APK with PackageManager")
        }

        return ApkInfo(
            appName = appName,
            packageName = ackpinePackageName,
            versionName = ackpineVersionName,
            versionCode = ackpineVersionCode,
            icon = icon,
            minSdkVersion = minSdk,
            targetSdkVersion = targetSdk,
            fileSizeBytes = if (fileSize > 0) fileSize else ackpineSize,
            permissions = permissions,
            splitCount = splitCount,
            fileFormat = fileFormat,
            supportedAbis = supportedAbis.distinct(),
            certSha256 = certSha256,
            splitEntries = splitEntries,
            signatureMismatch = signatureMismatch,
            apkSignatureInfo = apkSignatureInfo,
            installedSignatureInfo = installedSignatureInfo,
            isBlocked = isBlocked,
            isAndroidAutoSupported = isAndroidAutoSupported,
            isWearOsSupported = isWearOsSupported,
            trackers = emptyList(),
        )
    }

    /**
     * Install URIs for [uri] without running any analysis.
     *
     * "Skip analysis" must still resolve the package structure: an archive is unpacked (or, for
     * `.apks`, enumerated by ackpine) so the installer session receives real APKs instead of the
     * container. Handing the container over is exactly what produced
     * `INSTALL_PARSE_FAILED_UNEXPECTED_EXCEPTION … split_0: AndroidManifest.xml`.
     */
    suspend fun resolveInstallUris(
        context: Context,
        uri: Uri,
        fileName: String,
    ): List<Uri> = withContext(Dispatchers.IO) {
        val rawExt = fileName.substringAfterLast('.', "").lowercase()
        val extension = if (PackageFileFilter.isSupportedExtension(rawExt)) rawExt else "apk"
        if (extension !in ARCHIVE_EXTENSIONS) return@withContext listOf(uri)

        val inspection = inspectArchive(context, uri)
        when {
            // Readable but not a package at all — nothing to install.
            !inspection.isInstallable && !inspection.readError -> emptyList()
            inspection.type is ZipPackageType.SingleApk -> listOf(uri)
            inspection.hasTocPb -> ackpineSplitUris(context, uri)
            else -> {
                val streamed = bundleSplitEntries(context, uri, inspection)
                if (streamed.isNotEmpty()) {
                    val picked = streamed.toMutableList()
                    applySmartPick(picked, context)
                    picked.filter { it.selected }.map { it.uri }
                } else {
                    val bundle = unpackSplitBundle(context, uri, inspection)
                    when {
                        bundle != null -> listOf(InstallScanHelper.resolveUriForFile(context, bundle.baseApk)) +
                            bundle.splits.map { (_, file) -> InstallScanHelper.resolveUriForFile(context, file) }
                        // Unreadable path with no splits inside: a single package the root backend
                        // installs straight from its own path (no copy).
                        inspection.readError -> listOf(uri)
                        else -> emptyList()
                    }
                }
            }
        }
    }

    private suspend fun ackpineSplitUris(context: Context, uri: Uri): List<Uri> {
        return try {
            val sequence = ZippedApkSplits.getApksForUri(uri, context)
                .validate()
                .toSplitPackage()
                .get()
            try {
                sequence.toList().map { it.apk.uri }
            } finally {
                (sequence as? CloseableSequence<*>)?.close()
            }
        } catch (e: Exception) {
            Timber.e(e, "ackpine split enumeration failed for %s", uri)
            emptyList()
        }
    }

    /** A container resolved to a local file, plus whether this code owns (and must delete) it. */
    private class BundleSource(val file: File, val staged: Boolean)

    /** Split id → extracted file, with the base APK kept separately. */
    private class UnpackedBundle(
        val baseApk: File,
        val splits: List<Pair<String, File>>,
        val packageName: String?,
    )

    /**
     * Extracts every `*.apk` of a `.xapk` / `.apkm` / zip-of-APKs into `cacheDir/split_bundle_*`
     * and picks the base from `manifest.json`'s `split_apks[].id == "base"`, falling back to the
     * name and then to the largest entry.
     *
     * The result is cached per (uri, size, mtime) so a failed install that the user retries does not
     * unpack a second time; [AppCacheManager.pruneStaleSplitBundles] reclaims old directories.
     */
    private fun unpackSplitBundle(
        context: Context,
        uri: Uri,
        inspection: ZipInspectionResult,
    ): UnpackedBundle? {
        val source = stageBundleSource(context, uri) ?: return null
        try {
            // A restricted container cannot be read in place, so the in-place inspection only saw
            // an error. Inspect the staged copy before deciding it has nothing to unpack.
            val effective = if (inspection.readError) ZipPackageInspector.inspect(source.file) else inspection
            if (!effective.needsUnpack) return null
            AppCacheManager.pruneStaleSplitBundles(context)
            val dir = File(context.cacheDir, AppCacheManager.SPLIT_BUNDLE_PREFIX + bundleKey(source.file, uri))
            val marker = File(dir, ".complete")
            if (!marker.exists() || dir.listFiles().isNullOrEmpty()) {
                dir.deleteRecursively()
                if (!dir.mkdirs()) {
                    Timber.w("Cannot create bundle dir %s", dir)
                    return null
                }
                var extracted = 0
                ZipFile(source.file).use { zip ->
                    val entries = zip.entries()
                    while (entries.hasMoreElements()) {
                        val entry = entries.nextElement()
                        if (entry.isDirectory) continue
                        if (!entry.name.endsWith(".apk", ignoreCase = true)) continue
                        val name = uniqueFileName(dir, entry.name.substringAfterLast('/'))
                        zip.getInputStream(entry).use { input ->
                            File(dir, name).outputStream().use { output ->
                                input.copyTo(output, bufferSize = 64 * 1024)
                            }
                        }
                        extracted++
                    }
                }
                if (extracted == 0) {
                    dir.deleteRecursively()
                    Timber.w("No *.apk entries inside split bundle %s", uri)
                    return null
                }
                marker.writeText(extracted.toString())
            }

            val files = dir.listFiles { file -> file.isFile && file.name.endsWith(".apk", ignoreCase = true) }
                .orEmpty()
            if (files.isEmpty()) return null
            val baseName = effective.baseApkEntry()?.substringAfterLast('/')
            val baseFile = baseName?.let { name ->
                files.firstOrNull { it.name.equals(name, ignoreCase = true) }
            } ?: files.maxByOrNull { it.length() } ?: return null
            val splits = files
                .filter { it.absolutePath != baseFile.absolutePath }
                .map { splitIdFor(it, effective) to it }
            return UnpackedBundle(baseFile, splits, effective.manifestPackageName)
        } catch (e: Exception) {
            Timber.e(e, "unpackSplitBundle failed for %s", uri)
            return null
        } finally {
            if (source.staged) AppCacheManager.cleanupTempFile(source.file)
        }
    }

    /** Local file for a container: the original when readable, otherwise a staged copy. */
    private fun stageBundleSource(context: Context, uri: Uri): BundleSource? {
        InstallScanHelper.resolveDirectFile(context, uri)?.let { return BundleSource(it, staged = false) }

        // Restricted path (Android/data/<pkg>/…): uid 0 copies it into our cache so ZipFile can
        // random-access it. Archives always needed a real file for the split readers.
        uri.takeIf { it.scheme == "file" }?.path
            ?.takeIf { !File(it).canRead() }
            ?.let { restricted ->
                stagedCopyForParsing(context, restricted, "zip")?.let {
                    return BundleSource(it, staged = true)
                }
            }

        val staged = File(context.cacheDir, "${AppCacheManager.SPLIT_BUNDLE_PREFIX}src_${System.currentTimeMillis()}.zip")
        val copied = runCatching {
            context.contentResolver.openInputStream(uri)?.use { input ->
                staged.outputStream().use { output -> input.copyTo(output, bufferSize = 64 * 1024) }
            } != null
        }.getOrDefault(false)
        if (!copied) {
            runCatching { staged.delete() }
            Timber.w("Cannot read split bundle stream from %s", uri)
            return null
        }
        return BundleSource(staged, staged = true)
    }

    /**
     * Splits of a **readable** container, as `content://…splitentry/entry?c=…&n=…&s=…` URIs.
     *
     * The payloads stay inside the ZIP: the installer opens each URI, [SplitEntryUris] streams that
     * entry out of the container. No directory under `cacheDir`, nothing to prune, and a retry costs
     * another stream instead of another multi-hundred-megabyte unpack.
     */
    /**
     * 从容器里 base 条目的**尾部窗口**解析签名证书，不落盘也不整包解压。
     *
     * 窗口由 [ApkContentAccessor.readEntryTail] 提供：`STORED` 条目直接按中央目录偏移 seek
     * 到数据区尾部（只读几 MB），`DEFLATED` 条目由默认实现顺序读到尾部。窗口不够时放大重试一次。
     */
    private fun readBundledBaseSignature(
        context: Context,
        container: Uri,
        entry: SplitEntry,
    ): Pair<String, app.pwhs.universalinstaller.util.SignatureCertInfo?> {
        val entryName = SplitEntryUris.entryNameOf(entry.uri) ?: return "" to null
        var pairs: List<Pair<Int, ByteArray>> = emptyList()
        for (windowSize in CERT_TAIL_WINDOWS) {
            val window = contentAccessor.readEntryTail(
                context = context,
                container = container,
                entryName = entryName,
                entrySize = entry.sizeBytes,
                maxBytes = windowSize,
            ) ?: break
            val parsed = ApkBinaryMetadataReader.signingBlockPairsFromWindow(
                window = window.bytes,
                startOffset = window.startOffset,
                totalSize = window.totalSize,
            ) ?: continue
            pairs = parsed
            break
        }
        if (pairs.isEmpty()) return "" to null
        val rawCert = ApkBinaryMetadataReader.extractSigningBlockCertsFromPairs(pairs).firstOrNull()
            ?: return "" to null
        val schemes = buildList {
            if (pairs.any { it.first == 0x7109871a }) add("v2")
            if (pairs.any { it.first == 0xf05368c0.toInt() }) add("v3")
            if (pairs.any { it.first == 0x1b93ad61 }) add("v3.1")
        }
        val info = SignatureCheck.extractCertInfoFromBytes(rawCert, schemes)
        return (info?.sha256 ?: "") to info
    }

    private fun bundleSplitEntries(
        context: Context,
        container: Uri,
        inspection: ZipInspectionResult,
    ): List<SplitEntry> {
        if (inspection.apkEntries.isEmpty()) return emptyList()
        val sizes = zipEntrySizes(context, container)
        val baseName = inspection.baseApkEntry()?.substringAfterLast('/')
        val ordered = inspection.apkEntries.sortedBy { name ->
            if (baseName != null && name.substringAfterLast('/').equals(baseName, ignoreCase = true)) 0 else 1
        }
        return ordered.map { name ->
            val entryFile = name.substringAfterLast('/')
            val isBase = baseName != null && entryFile.equals(baseName, ignoreCase = true)
            val size = sizes[name] ?: 0L
            val entryUri = SplitEntryUris.forEntry(context, container, name, size)
            if (isBase) {
                SplitEntry("Base APK", SplitType.Base, entryUri, size)
            } else {
                val (type, label) = classifySplitId(splitIdForName(name, inspection))
                SplitEntry(label, type, entryUri, size)
            }
        }
    }

    /** Split id from the XAPK `manifest.json` table, falling back to the entry file name. */
    private fun splitIdForName(entryName: String, inspection: ZipInspectionResult): String {
        inspection.splitApkIds.entries.firstOrNull { (file, _) ->
            file == entryName ||
                file.substringAfterLast('/').equals(entryName.substringAfterLast('/'), ignoreCase = true)
        }?.value?.takeIf { it.isNotBlank() }?.let { return it }
        return entryName.substringAfterLast('/').substringBeforeLast('.')
    }

    /** Uncompressed size per `*.apk` entry; empty when the container cannot be read as a file. */
    private fun zipEntrySizes(context: Context, container: Uri): Map<String, Long> {
        val file = InstallScanHelper.resolveDirectFile(context, container) ?: return emptyMap()
        return runCatching {
            ZipFile(file).use { zip ->
                val sizes = HashMap<String, Long>()
                val entries = zip.entries()
                while (entries.hasMoreElements()) {
                    val entry = entries.nextElement()
                    if (!entry.isDirectory && entry.name.endsWith(".apk", ignoreCase = true)) {
                        sizes[entry.name] = entry.size
                    }
                }
                sizes
            }
        }.getOrDefault(emptyMap())
    }

    private fun bundleKey(file: File, uri: Uri): String =
        "$uri:${file.length()}:${file.lastModified()}".hashCode().toUInt().toString(16)

    private fun uniqueFileName(dir: File, rawName: String): String {
        val name = rawName.ifBlank { "split.apk" }
        if (!File(dir, name).exists()) return name
        val stem = name.substringBeforeLast('.')
        val ext = name.substringAfterLast('.', "apk")
        var i = 2
        while (File(dir, "${stem}_$i.$ext").exists()) i++
        return "${stem}_$i.$ext"
    }

    /**
     * Types an unpacked split from its XAPK / `.apkm` split id (`config.arm64_v8a`,
     * `config.xxhdpi`, `config.zh`). Density must come out numeric (`480dpi`) because
     * [applySmartPick] matches it against the device's `densityDpi`; the generic
     * [InstallApkFallbackHelper.reclassifyOtherSplit] returns `XXHDPIdpi`, which never matches.
     */
    private fun classifySplitId(splitId: String): Pair<SplitType, String> {
        val normalized = splitId.lowercase().replace('-', '_').replace('.', '_')
        ABI_SPLIT_TOKENS.firstOrNull { normalized == it || normalized.endsWith("_$it") }
            ?.let { return SplitType.Libs to it.replace('_', '-') }
        DPI_SPLIT_TOKENS.entries
            .firstOrNull { normalized == it.key || normalized.endsWith("_${it.key}") }
            ?.let { return SplitType.ScreenDensity to "${it.value}dpi" }
        val localeCandidate = splitId.substringAfterLast('.')
            .removePrefix("b+")
            .replace('+', '-')
            .replace('_', '-')
        val locale = java.util.Locale.forLanguageTag(localeCandidate)
        if (locale.language.length in 2..3 &&
            java.util.Locale.getISOLanguages().contains(locale.language)
        ) {
            return SplitType.Locale to locale.toLanguageTag()
        }
        return SplitType.Other to splitId
    }

    private fun splitIdFor(file: File, inspection: ZipInspectionResult): String {
        inspection.splitApkIds.entries.firstOrNull { (entry, _) ->
            entry.substringAfterLast('/').equals(file.name, ignoreCase = true)
        }?.value?.takeIf { it.isNotBlank() }?.let { return it }
        return file.nameWithoutExtension
    }

    fun applySmartPick(entries: MutableList<SplitEntry>, context: Context) {
        if (entries.size <= 1) {
            for (i in entries.indices) {
                if (!entries[i].selected) entries[i] = entries[i].copy(selected = true)
            }
            return
        }

        val abiPriority = Build.SUPPORTED_ABIS.orEmpty().mapIndexed { i, abi ->
            abi.replace('-', '_').lowercase() to i
        }.toMap()
        val bestLibsPriority = entries
            .filter { it.type == SplitType.Libs }
            .minOfOrNull { abiPriority[it.name.replace('-', '_').lowercase()] ?: Int.MAX_VALUE }

        val deviceDpi = context.resources.displayMetrics.densityDpi
        val densityBest = entries
            .filter { it.type == SplitType.ScreenDensity }
            .minByOrNull {
                val dpi = it.name.removeSuffix("dpi").toIntOrNull() ?: Int.MAX_VALUE
                kotlin.math.abs(dpi - deviceDpi)
            }
            ?.name

        val userLangs = run {
            val list = androidx.core.os.LocaleListCompat.getDefault()
            (0 until list.size()).flatMap {
                val loc = list[it]
                if (loc != null) listOf(loc.toLanguageTag().lowercase(), loc.language.lowercase()) else emptyList()
            }
        }.toSet() + "en"

        for (i in entries.indices) {
            val e = entries[i]
            val keep = when (e.type) {
                SplitType.Base, SplitType.Feature, SplitType.Other -> true
                SplitType.Libs -> {
                    val normalized = e.name.replace('-', '_').lowercase()
                    val p = abiPriority[normalized] ?: Int.MAX_VALUE
                    val isBest = p == bestLibsPriority
                    val bestAbi = abiPriority.entries.find { it.value == bestLibsPriority }?.key
                    val containsBest = bestAbi != null && normalized.contains(bestAbi)
                    isBest || containsBest
                }
                SplitType.ScreenDensity -> e.name.equals(densityBest, ignoreCase = true)
                SplitType.Locale -> {
                    val splitTag = e.name.lowercase()
                    val splitBase = splitTag.substringBefore('-').substringBefore('_')
                    splitTag in userLangs || splitBase in userLangs
                }
            }
            if (e.selected != keep) entries[i] = e.copy(selected = keep)
        }
    }
}
