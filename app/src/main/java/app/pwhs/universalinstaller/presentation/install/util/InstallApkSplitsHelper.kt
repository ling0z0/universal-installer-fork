package app.pwhs.universalinstaller.presentation.install.util

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.provider.OpenableColumns
import androidx.core.graphics.drawable.toBitmap
import app.pwhs.core.install.ApkManifestFallbackParser
import app.pwhs.core.install.FallbackManifestInfo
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
import app.pwhs.universalinstaller.util.SignatureCertInfo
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
import java.io.ByteArrayInputStream
import java.io.File
import java.io.InputStream
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Locale
import java.util.zip.ZipFile
import java.util.zip.ZipInputStream

object InstallApkSplitsHelper {

    /** 顺读容器/APK 时最多翻多少个条目，防止畸形包把线程拖死。 */
    private const val MAX_STREAM_ENTRIES = 4096

    /**
     * 尾部窗口候选：`APK Signing Block` 通常只有几 KB（Dhizuku 的 base 是 4088 B），
     * 所以从小到大试，命中即停，避免每条 split 白读 4 MB。
     */
    private val CERT_TAIL_WINDOWS = intArrayOf(
        64 * 1024,
        512 * 1024,
        4 * 1024 * 1024,
        16 * 1024 * 1024,
    )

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
            // `.apks` / `.xapk` / `.apkm` / zip-of-APKs: enumerate the entries ourselves.
            // ackpine's reader validates split names, and a bundletool `.apks` carries one copy of
            // every split per `minSdkVersion` variant (`base-af.apk` and `base-af_2.apk` both
            // declare `config.af`), so `validate()` throws `ConflictingSplitNameException` before
            // the first entry comes back and the whole bundle degrades to a metadata-only row.
            is ZipPackageType.SplitBundle -> EmptySplitSequence().toSplitPackage()
        }
    }

    /**
     * 受限目录的签名比对：拿不到归档 `PackageInfo`，就用证书 sha256 直接和本机已装版本比。
     * 未安装、或任一侧取不到时返回 `null`（视作"未发现问题"，绝不误报不一致）。
     */
    private fun restrictedSignatureComparison(
        context: Context,
        packageName: String,
        incoming: app.pwhs.universalinstaller.util.SignatureCertInfo?,
    ): Pair<Boolean?, app.pwhs.universalinstaller.util.SignatureCertInfo?> {
        if (packageName.isBlank() || incoming == null || incoming.sha256.isBlank()) return null to null
        val installed = runCatching {
            SignatureCheck.extractInstalledCertInfo(context, packageName)
        }.getOrNull() ?: return null to null
        if (installed.sha256.isBlank()) return null to installed
        val mismatch = !incoming.sha256.equals(installed.sha256, ignoreCase = true)
        return mismatch to installed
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
        // 受限目录兜底（流式分支之外）也要带证书字段，所以声明在函数级；流式分支解析完再赋值。
        var bundleCertSha256 = ""
        var bundleCertInfo: app.pwhs.universalinstaller.util.SignatureCertInfo? = null
        var bundleMismatch: Boolean? = null
        var bundleInstalledCertInfo: app.pwhs.universalinstaller.util.SignatureCertInfo? = null

        // .xapk / .apkm / zip-of-APKs with a readable container: name the entries instead of
        // extracting them. Every consumer (ackpine, `pm install-write` stdin, Shizuku) opens the
        // APK through ContentResolver, and [SplitEntryUris] streams the entry out of the ZIP, so
        // nothing is unpacked into the app cache and PackageManager is never asked to parse the
        // container (that used to fail with `FileNotFoundException: AndroidManifest.xml`).
        val streamedSplits = zipInspection
            ?.takeIf { it.type is ZipPackageType.SplitBundle }
            ?.let { bundleSplitEntries(context, originalUri, it) }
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
            // 一次抽取，三处共用：图标第三层、签名 v1 兜底、缺失的元数据。只有真的需要
            // PackageManager 时才会落这一份临时 base，用完（在 return 之前）就删。
            var parsedBase: ParsedBundleBase? = null
            var parsedBaseTried = false
            suspend fun parsedBundleBase(): ParsedBundleBase? {
                if (parsedBaseTried) return parsedBase
                parsedBaseTried = true
                val baseEntry = streamedSplits.firstOrNull { it.type == SplitType.Base }
                    ?.let { SplitEntryUris.entryNameOf(it.uri) } ?: return null
                return withContext(Dispatchers.IO) {
                    parseBundleBase(context, originalUri, baseEntry)
                }.also { parsedBase = it }
            }
            val manifestPkg = zipInspection?.manifestPackageName.orEmpty()
            if (ackpinePackageName.isEmpty()) ackpinePackageName = manifestPkg
            if (ackpineVersionName.isEmpty()) ackpineVersionName = zipInspection?.manifestVersionName.orEmpty()
            if (ackpineVersionCode == 0L) ackpineVersionCode = zipInspection?.manifestVersionCode ?: 0L
            var bundleMinSdk = zipInspection?.manifestMinSdk ?: 0
            var bundleTargetSdk = zipInspection?.manifestTargetSdk ?: 0
            var bundlePermissions = zipInspection?.manifestPermissions.orEmpty()
            // `.apkm` / `.apks` have no `manifest.json`, so the container alone says nothing about
            // package name or version and the confirmation row looks empty. Read the base entry's
            // own AndroidManifest once — a few KB, straight out of the ZIP, nothing unpacked.
            if (ackpinePackageName.isBlank() || ackpineVersionCode == 0L || bundleMinSdk == 0) {
                // The base the strategy above actually picked: it is the only entry whose manifest
                // describes the variant this device will install (`splits/base-master_3.apk` for a
                // multi-variant `.apks`, not the oldest `base-master.apk`).
                val baseEntry = streamedSplits.firstOrNull { it.type == SplitType.Base }
                    ?.let { SplitEntryUris.entryNameOf(it.uri) }
                    ?: zipInspection?.let { baseEntryName(context, originalUri, it) }
                val baseMeta = baseEntry?.let { entry ->
                    withContext(Dispatchers.IO) { readBaseEntryManifest(context, originalUri, entry) }
                }
                if (baseMeta != null) {
                    if (ackpinePackageName.isBlank()) ackpinePackageName = baseMeta.packageName.orEmpty()
                    if (ackpineVersionName.isBlank()) ackpineVersionName = baseMeta.versionName.orEmpty()
                    if (ackpineVersionCode == 0L && baseMeta.versionCode > 0L) {
                        ackpineVersionCode = baseMeta.versionCode
                    }
                    if (bundleMinSdk == 0) bundleMinSdk = baseMeta.minSdk
                    if (bundleTargetSdk == 0) bundleTargetSdk = baseMeta.targetSdk
                    if (bundlePermissions.isEmpty()) bundlePermissions = baseMeta.permissions
                }
            }
            // 自带的 AXML 解析器都读不出包名（高 targetSdk 的包在旧 ROM 上常见）时，才让
            // PackageManager 说一次 —— 复用同一份抽取，不多拷一次。
            if (ackpinePackageName.isBlank()) {
                parsedBundleBase()?.packageInfo?.let { info ->
                    ackpinePackageName = info.packageName.orEmpty()
                    if (ackpineVersionName.isBlank()) ackpineVersionName = info.versionName.orEmpty()
                    if (ackpineVersionCode == 0L) {
                        ackpineVersionCode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                            info.longVersionCode
                        } else {
                            @Suppress("DEPRECATION")
                            info.versionCode.toLong()
                        }
                    }
                    if (bundleMinSdk == 0) bundleMinSdk = info.applicationInfo?.minSdkVersion ?: 0
                    if (bundleTargetSdk == 0) bundleTargetSdk = info.applicationInfo?.targetSdkVersion ?: 0
                    if (bundlePermissions.isEmpty()) {
                        bundlePermissions = info.requestedPermissions?.toList().orEmpty()
                    }
                }
            }
            val bundleIcon = runCatching {
                InstallApkFallbackHelper.loadBundleIconDrawable(context, originalUri)
            }.getOrNull() ?: parsedBundleBase()?.iconDrawable(context).also { icon ->
                // 第三级：容器里只有 adaptive / vector 图标时，扫 `res/mipmap-*` 永远扫不到位图，
                // 只能让 PackageManager 渲染 —— 上游 2.3.3 走的正是这一层。
                if (icon != null) Timber.d("Bundle icon from extracted base: %s", fileName)
            }
            Timber.d(
                "Streamed split bundle %s: %d entries, no unpack",
                fileName,
                streamedSplits.size,
            )
            // 签名证书：一律从 base 条目读，不再要求"本机已安装"。之前那道门让 `.apks` / `.apkm`
            // 永远显示空 —— 它们的包名只存在于 base 里，`manifestPackageName` 恒为空白。
            val baseSplitEntry = streamedSplits.firstOrNull { it.type == SplitType.Base }
            if (baseSplitEntry != null) {
                // ① APK Signing Block（v2 / v3 / v3.1）：读 base 条目的尾部窗口，零落盘。
                val fromBlock = withContext(Dispatchers.IO) {
                    runCatching { readBundledBaseSignature(context, originalUri, baseSplitEntry) }
                        .onFailure { Timber.w(it, "Signing block read failed for %s", fileName) }
                        .getOrNull()
                }
                if (fromBlock != null && fromBlock.first.isNotBlank()) {
                    bundleCertSha256 = fromBlock.first
                    bundleCertInfo = fromBlock.second
                } else {
                    // ② v1（JAR）签名只藏在 `META-INF` 里的 `*.RSA` 中，没有 Signing Block 可扫。
                    // ⑤ 先零落盘地从 base 里解 PKCS#7（顺读到就走）；解不出来才让 PackageManager 验
                    // （④，最后一次物化，用完即删）。
                    val v1 = withContext(Dispatchers.IO) {
                        val entryName = SplitEntryUris.entryNameOf(baseSplitEntry.uri)
                        runCatching {
                            entryName?.let { readBundledBaseV1Cert(context, originalUri, it) }
                        }
                            .onFailure { Timber.w(it, "v1 in-place read failed for %s", fileName) }
                            .getOrNull()
                    }
                    if (v1 != null) {
                        bundleCertSha256 = v1.sha256
                        bundleCertInfo = v1
                    } else {
                        parsedBundleBase()?.packageInfo?.let { info ->
                            bundleCertSha256 = SignatureCheck.extractCertSha256(info)
                            bundleCertInfo = SignatureCheck.extractCertInfo(info)
                        }
                    }
                    if (bundleCertSha256.isNotBlank()) {
                        Timber.d("Bundle signature from the extracted base (v1): %s", fileName)
                    }
                }
                val certPackageName = ackpinePackageName.ifBlank {
                    parsedBundleBase()?.packageInfo?.packageName.orEmpty()
                }
                if (bundleCertSha256.isNotBlank() && certPackageName.isNotBlank() &&
                    SignatureCheck.isInstalled(context, certPackageName)
                ) {
                    val installed = SignatureCheck.extractInstalledCertInfo(context, certPackageName)
                    bundleInstalledCertInfo = installed
                    bundleMismatch = installed?.sha256?.takeIf { it.isNotBlank() }
                        ?.let { !it.equals(bundleCertSha256, ignoreCase = true) }
                }
            }
            val result = ApkInfo(
                appName = fileName.substringBeforeLast('.'),
                packageName = ackpinePackageName,
                versionName = ackpineVersionName,
                versionCode = ackpineVersionCode,
                icon = bundleIcon,
                minSdkVersion = bundleMinSdk,
                targetSdkVersion = bundleTargetSdk,
                fileSizeBytes = if (fileSize > 0) fileSize else ackpineSize,
                permissions = bundlePermissions,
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
            parsedBase?.release()
            return result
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
        var isTestOnly = false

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
                // 归档的 PackageInfo 拿不到（文件本 uid 不可读），签名比对直接拿证书 sha256 和
                // 本机已装版本比 —— 已装包的信息与目录权限无关。
                val (mismatch, installedCert) = restrictedSignatureComparison(
                    context = context,
                    packageName = info.packageName,
                    incoming = info.certInfo,
                )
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
                    certSha256 = info.certInfo?.sha256 ?: info.certSha256,
                    splitEntries = splitEntries,
                    signatureMismatch = mismatch,
                    apkSignatureInfo = info.certInfo,
                    installedSignatureInfo = installedCert,
                    isBlocked = isBlocked,
                    isAndroidAutoSupported = info.isAndroidAutoSupported,
                    isWearOsSupported = info.isWearOsSupported,
                    isTestOnly = info.isTestOnly,
                    trackers = emptyList(),
                )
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

        val densitySplitTemp = if (splitEntries.isNotEmpty()) InstallApkFallbackHelper.extractDensitySplitForIcon(context, splitEntries) else null
        var createdTempFile: File? = null
        try {
            val directFile = InstallScanHelper.resolveDirectFile(context, uriForParsing)

            val parseFile: File
            if (directFile != null) {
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
                if (densitySplitTemp != null) {
                    val splitArr = arrayOf(densitySplitTemp.absolutePath)
                    packageInfo.applicationInfo?.splitSourceDirs = splitArr
                    packageInfo.applicationInfo?.splitPublicSourceDirs = splitArr
                }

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
                isTestOnly = ((packageInfo.applicationInfo?.flags ?: 0) and ApplicationInfo.FLAG_TEST_ONLY) != 0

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
                isTestOnly = isTestOnly || fb.isTestOnly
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

        } catch (e: Exception) {
            Timber.e(e, "Error parsing APK with PackageManager")
        } finally {
            createdTempFile?.delete()
            densitySplitTemp?.delete()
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
            isTestOnly = isTestOnly,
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

    /**
     * The bundle's base APK as a real file, plus one `getPackageArchiveInfo` result.
     *
     * Extracting it is the expensive step (megabytes written into `cacheDir`), so the caller shares
     * a single instance between the icon fallback, the v1 signature fallback and missing metadata,
     * and [release] deletes it as soon as it is done with it.
     */
    private class ParsedBundleBase(
        val file: File,
        val packageInfo: android.content.pm.PackageInfo?,
    ) {
        fun release() {
            runCatching { file.delete() }
        }

        /**
         * `loadIcon` renders adaptive icons, which scanning `res/mipmap-*` can never produce.
         * The APK behind it is deleted right after this call, so the icon is baked into a bitmap:
         * an [android.graphics.drawable.AdaptiveIconDrawable] would try to re-open the vanished file
         * on every draw.
         */
        fun iconDrawable(context: Context): android.graphics.drawable.Drawable? {
            val appInfo = packageInfo?.applicationInfo ?: return null
            val drawable = runCatching { appInfo.loadIcon(context.packageManager) }.getOrNull() ?: return null
            return runCatching {
                android.graphics.drawable.BitmapDrawable(
                    context.resources,
                    drawable.toBitmap(192, 192),
                )
            }.getOrDefault(drawable)
        }
    }

    /**
     * Extracts [entryName] out of the container into `cacheDir` and parses that copy with
     * PackageManager. `sourceDir` / `publicSourceDir` must point at the copy, otherwise `loadIcon`
     * finds no resources and the call silently returns the default icon.
     */
    private fun parseBundleBase(context: Context, container: Uri, entryName: String): ParsedBundleBase? {
        val temp = extractBaseEntry(context, container, entryName) ?: return null
        val pm = context.packageManager
        val flags = (PackageManager.GET_PERMISSIONS or
            PackageManager.GET_SERVICES or
            PackageManager.GET_META_DATA or
            PackageManager.GET_CONFIGURATIONS or
            SignatureCheck.archiveFlag).toLong()
        val info = runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getPackageArchiveInfo(temp.absolutePath, PackageManager.PackageInfoFlags.of(flags))
            } else {
                @Suppress("DEPRECATION")
                pm.getPackageArchiveInfo(temp.absolutePath, flags.toInt())
            }
        }.onFailure { Timber.w(it, "PackageManager cannot parse the extracted base of %s", container) }
            .getOrNull()
        val appInfo = info?.applicationInfo
        if (info == null || appInfo == null) {
            runCatching { temp.delete() }
            return null
        }
        appInfo.sourceDir = temp.absolutePath
        appInfo.publicSourceDir = temp.absolutePath
        return ParsedBundleBase(temp, info)
    }

    /**
     * base 条目直接抽成临时文件，容器本身不落盘。
     *
     * 受限目录（`Android/data/…`、`/data/app/…`）先走 root 特权流：边读边抽这一个条目，
     * 读量按条目算，不复制整包；特权流也拿不到（无 root、RemoteFS 起不来）时才回退
     * [stageBundleSource] 的整包 staging，从副本里再抽。两条路都只留下一个 base 临时文件。
     */
    private fun extractBaseEntry(context: Context, container: Uri, entryName: String): File? {
        val temp = File(context.cacheDir, "temp_base_${System.currentTimeMillis()}.apk")
        val stream = runCatching { ApkContentAccessor.fallback?.openStream(context, container) }.getOrNull()
            ?: runCatching { context.contentResolver.openInputStream(container) }.getOrNull()
        if (stream != null) {
            val copied = runCatching {
                stream.use { input ->
                    val zip = ZipInputStream(input.buffered())
                    var found = false
                    var entry = zip.nextEntry
                    while (entry != null) {
                        if (!entry.isDirectory && entry.name == entryName) {
                            temp.outputStream().use { output -> zip.copyTo(output, bufferSize = 64 * 1024) }
                            found = true
                            break
                        }
                        zip.closeEntry()
                        entry = zip.nextEntry
                    }
                    runCatching { zip.close() }
                    found
                }
            }.onFailure { Timber.w(it, "Cannot stream base entry %s from %s", entryName, container) }
                .getOrDefault(false)
            if (copied) return temp
            runCatching { temp.delete() }
        }
        val source = stageBundleSource(context, container) ?: return null
        try {
            val copied = runCatching {
                ZipFile(source.file).use { zip ->
                    val entry = zip.getEntry(entryName)
                        ?: zip.entries().asSequence()
                            .firstOrNull { it.name.equals(entryName, ignoreCase = true) }
                        ?: return@use false
                    zip.getInputStream(entry).use { input ->
                        temp.outputStream().use { output -> input.copyTo(output, bufferSize = 64 * 1024) }
                    }
                    true
                }
            }.getOrDefault(false)
            if (copied) return temp
            runCatching { temp.delete() }
            Timber.w("Cannot extract base entry %s from %s", entryName, container)
            return null
        } finally {
            // A container staged out of a restricted directory is ours to remove right away.
            if (source.staged) AppCacheManager.cleanupTempFile(source.file)
        }
    }

    /**
     * Splits of a readable container, four tiers, each one only reached when the previous one
     * cannot answer at all:
     *
     * ① `toc.pb` — only for the multi-variant case (bundletool ships one copy of every split per
     * `minSdkVersion` variant: `base-af.apk` / `base-af_2.apk` / `base-af_3.apk`), where ackpine's
     * `validate()` must throw `ConflictingSplitNameException` and the variant has to be picked.
     * ② ackpine — the original strategy: it parses each entry's manifest itself, so its split type,
     * name and abi (`Base` / `Libs` / `Localization` / `ScreenDensity` / `Feature`) are authoritative.
     * ③ `toc.pb` again, for an `.apks` ackpine cannot open.
     * ④ entry file names, last resort.
     *
     * Either way the returned entries carry [SplitEntryUris] — the payloads stay inside the ZIP and
     * the installer streams them out, so what ackpine produces here is only used for *recognition*.
     */
    private fun bundleSplitEntries(
        context: Context,
        container: Uri,
        inspection: ZipInspectionResult,
    ): List<SplitEntry> {
        if (inspection.apkEntries.isEmpty()) return emptyList()
        if (inspection.hasTocPb && hasRepeatedSplitNames(inspection.apkEntries)) {
            tocSplitEntries(context, container)?.takeIf { it.isNotEmpty() }?.let {
                Timber.d("Bundle %s: strategy=toc (multi-variant), entries=%d", container, it.size)
                return it
            }
        }
        ackpineSplitEntries(context, container, inspection)?.let {
            Timber.d("Bundle %s: strategy=ackpine, entries=%d", container, it.size)
            return it
        }
        if (inspection.hasTocPb) {
            tocSplitEntries(context, container)?.takeIf { it.isNotEmpty() }?.let {
                Timber.d("Bundle %s: strategy=toc (ackpine unavailable), entries=%d", container, it.size)
                return it
            }
        }
        Timber.d("Bundle %s: strategy=filename, candidates=%d", container, inspection.apkEntries.size)
        val sizes = zipEntrySizes(context, container)
        val baseName = inspection.baseApkEntry()?.substringAfterLast('/')
        val ordered = inspection.apkEntries
            .filter { isSplitEntryPath(it) }
            .sortedBy { name ->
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

    /**
     * The original strategy, used for recognition only: hand the container to ackpine, let its own
     * `validate()` decide whether the package structure holds, and keep what it recognised.
     *
     * Returns null when ackpine cannot answer at all — no readable path for the container, the
     * archive does not open, or (the bundletool `.apks` case) two splits share a name.
     */
    private fun ackpineSplitEntries(
        context: Context,
        container: Uri,
        inspection: ZipInspectionResult,
    ): List<SplitEntry>? {
        val file = InstallScanHelper.resolveDirectFile(context, container) ?: return null
        if (!file.canRead()) return null
        val entries = try {
            val sequence = ZippedApkSplits.getApksForUri(Uri.fromFile(file), context).validate()
            try {
                sequence.mapNotNull { apk ->
                    // ackpine's own last word: an entry it could not parse never reaches us, and
                    // that is exactly the filter the caller asked for (ackpine is the authority).
                    val entryName = ackpineEntryName(apk.uri, apk.name, inspection) ?: return@mapNotNull null
                    if (!isSplitEntryPath(entryName)) return@mapNotNull null
                    val (type, label) = classifyAckpineApk(apk)
                    SplitEntry(
                        name = label,
                        type = type,
                        uri = SplitEntryUris.forEntry(context, container, entryName, apk.size),
                        sizeBytes = apk.size,
                    )
                }.sortedBy { if (it.type == SplitType.Base) 0 else 1 }
                    .toList()
            } finally {
                sequence.close()
            }
        } catch (ce: kotlinx.coroutines.CancellationException) {
            throw ce
        } catch (t: Throwable) {
            Timber.d(t, "ackpine cannot resolve %s — using the fallback strategy", container)
            return null
        }
        if (entries.isEmpty() || entries.none { it.type == SplitType.Base }) return null
        return entries
    }

    /**
     * ackpine hands out `content://<authority>/v2?source=…&entry=<entryName>` for ZIP entries, so
     * the entry name is right there. Older/odd URIs fall back to matching the entry file name.
     */
    private fun ackpineEntryName(uri: Uri, apkName: String, inspection: ZipInspectionResult): String? {
        runCatching { uri.getQueryParameter("entry") }.getOrNull()
            ?.takeIf { it.isNotBlank() }
            ?.let { return it }
        return inspection.apkEntries.firstOrNull { name ->
            name.substringAfterLast('/').substringBeforeLast('.').equals(apkName, ignoreCase = true)
        }
    }

    /**
     * ackpine's `Apk` subclasses, translated to the local [SplitType] vocabulary.
     *
     * Density uses `dpi.density` on purpose: `Dpi` is an enum, so interpolating it yields
     * `XXHDPIdpi`, which [applySmartPick] cannot parse and therefore mis-picks.
     */
    private fun classifyAckpineApk(apk: Apk): Pair<SplitType, String> = when (apk) {
        is Apk.Base -> SplitType.Base to "Base APK"
        is Apk.Libs -> SplitType.Libs to apk.abi.name.lowercase(Locale.US).replace('_', '-')
        is Apk.Localization -> SplitType.Locale to apk.locale.toLanguageTag()
        is Apk.ScreenDensity -> SplitType.ScreenDensity to "${apk.dpi.density}dpi"
        is Apk.Feature -> SplitType.Feature to apk.name
        is Apk.Other -> {
            val (type, label) = classifySplitId(apk.name)
            type to label.ifBlank { apk.name.ifBlank { "unknown" } }
        }
    }

    /**
     * `base-af.apk` / `base-af_2.apk` / `base-af_3.apk` share a stem — that is exactly the shape
     * ackpine's `validate()` rejects, so it is also the cheap test for "multi-variant `.apks`".
     */
    private fun hasRepeatedSplitNames(entries: List<String>): Boolean {
        if (entries.size < 2) return false
        val seen = HashSet<String>(entries.size)
        return entries.any { name ->
            val stem = name.substringAfterLast('/').substringBeforeLast('.')
                .replace(VARIANT_SUFFIX, "")
            !seen.add(stem.lowercase(Locale.US))
        }
    }

    /** `standalones/` and `instant/` are not part of a split install; nothing else is excluded. */
    private fun isSplitEntryPath(entryName: String): Boolean {
        val lower = entryName.lowercase(Locale.US)
        if (!lower.endsWith(".apk")) return false
        val dir = lower.substringBeforeLast('/', "")
        return !dir.startsWith("standalones") && !dir.startsWith("instant")
    }

    // ---- `.apks` (bundletool) --------------------------------------------------------------

    private const val TOC_FILE_NAME = "toc.pb"

    /** bundletool suffixes the copies of a split in the other variants with `_2`, `_3`, … */
    private val VARIANT_SUFFIX = Regex("_\\d+$")

    private const val WIRE_VARINT = 0
    private const val WIRE_FIXED64 = 1
    private const val WIRE_LENGTH_DELIMITED = 2
    private const val WIRE_FIXED32 = 5

    // Field numbers from bundletool's `commands.proto`, checked against a bundletool 1.18.3
    // `.apks`: BuildApksResult.variant → Variant.{targeting, apk_set};
    // VariantTargeting.sdk_version_targeting → SdkVersionTargeting.value[].min;
    // ApkSet.apk_description → ApkDescription.{targeting, path, split_apk_metadata}.
    private const val TOC_FIELD_VARIANT = 1
    private const val TOC_FIELD_VARIANT_TARGETING = 1
    private const val TOC_FIELD_VARIANT_SDK_TARGETING = 1
    private const val TOC_FIELD_SDK_VALUE = 1
    private const val TOC_FIELD_SDK_MIN = 1
    private const val TOC_FIELD_APK_SET = 2
    private const val TOC_FIELD_APK_DESCRIPTION = 2
    private const val TOC_FIELD_APK_PATH = 2
    private const val TOC_FIELD_APK_METADATA = 3
    private const val TOC_FIELD_SPLIT_ID = 1
    private const val TOC_FIELD_SPLIT_IS_MASTER = 2

    /**
     * One APK listed in `toc.pb`: path inside the container, its split id (`config.xxhdpi` …) and
     * whether the module marks it as the master split — the base APK has no split id at all.
     */
    internal class TocApkEntry(val path: String, val splitName: String, val isMaster: Boolean) {

        /** The master split of a module is the base APK; it carries no split id. */
        val isBase: Boolean get() = isMaster || splitName.isBlank()
    }

    /** A bundletool build variant: the lowest `minSdkVersion` it serves + the APKs it carries. */
    private class TocVariant(val sdkMin: Int, val apks: List<TocApkEntry>)

    private class ProtoField(val number: Int, val wire: Int, val intValue: Long, val payload: ByteArray?)

    /**
     * Split entries for a `.apks`, selected by `toc.pb` instead of by enumerating every entry.
     *
     * bundletool ships one copy of each split per `minSdkVersion` variant (`base-af.apk`,
     * `base-af_2.apk`, `base-af_3.apk`), and every copy declares the same split name. Keeping the
     * variant whose `minSdk` is the highest one still ≤ this device's SDK is what bundletool's own
     * installer does; mixing copies from other variants makes `pm` reject duplicate split names.
     */
    private fun tocSplitEntries(context: Context, container: Uri): List<SplitEntry>? {
        val apks = tocSelectedApks(context, container) ?: return null
        if (apks.isEmpty()) return null
        val sizes = zipEntrySizes(context, container)
        val ordered = apks
            .filter { isSplitEntryPath(it.path) }
            .sortedBy { if (it.isBase) 0 else 1 }
        val entries = ordered.map { apk ->
            val size = sizes[apk.path] ?: 0L
            val uri = SplitEntryUris.forEntry(context, container, apk.path, size)
            if (apk.isBase) {
                SplitEntry("Base APK", SplitType.Base, uri, size)
            } else {
                val (type, label) = classifySplitId(apk.splitName)
                SplitEntry(label, type, uri, size)
            }
        }
        if (entries.isEmpty()) {
            Timber.w("toc.pb listed no APKs for %s", container)
            return null
        }
        return entries
    }

    /** Base entry path: the one `toc.pb` gives an empty split name, else the name-based guess. */
    private fun baseEntryName(
        context: Context,
        container: Uri,
        inspection: ZipInspectionResult,
    ): String? {
        if (inspection.hasTocPb) {
            tocSelectedApks(context, container)
                ?.firstOrNull { it.isBase }
                ?.path
                ?.let { return it }
        }
        return inspection.baseApkEntry()
    }

    internal fun tocSelectedApks(context: Context, container: Uri): List<TocApkEntry>? {
        val variants = readTocVariants(context, container) ?: return null
        val deviceSdk = Build.VERSION.SDK_INT
        val applicable = variants.filter { it.sdkMin <= deviceSdk }
        val chosen = applicable.maxByOrNull { it.sdkMin } ?: variants.minByOrNull { it.sdkMin }
        return chosen?.apks
    }

    private fun readTocVariants(context: Context, container: Uri): List<TocVariant>? {
        val file = InstallScanHelper.resolveDirectFile(context, container) ?: return null
        val bytes = runCatching {
            ZipFile(file).use { zip ->
                val entry = zip.entries().asSequence()
                    .firstOrNull { !it.isDirectory && it.name.equals(TOC_FILE_NAME, ignoreCase = true) }
                    ?: return@use null
                zip.getInputStream(entry).use { it.readBytes() }
            }
        }.onFailure { Timber.w(it, "Failed to read toc.pb from %s", container) }.getOrNull() ?: return null
        return runCatching { parseTocVariants(bytes) }
            .onFailure { Timber.w(it, "toc.pb parse failed for %s", container) }
            .getOrNull()
            ?.takeIf { it.isNotEmpty() }
    }

    private fun parseTocVariants(bytes: ByteArray): List<TocVariant> {
        val variants = mutableListOf<TocVariant>()
        for (field in protoFields(bytes)) {
            if (field.number != TOC_FIELD_VARIANT || field.wire != WIRE_LENGTH_DELIMITED) continue
            val payload = field.payload ?: continue
            var sdkMin = Int.MAX_VALUE
            val apks = mutableListOf<TocApkEntry>()
            for (inner in protoFields(payload)) {
                if (inner.wire != WIRE_LENGTH_DELIMITED) continue
                val chunk = inner.payload ?: continue
                if (inner.number == TOC_FIELD_VARIANT_TARGETING) {
                    tocVariantSdkMin(chunk)?.let { sdkMin = minOf(sdkMin, it) }
                } else if (inner.number == TOC_FIELD_APK_SET) {
                    apks += tocApkEntries(chunk)
                }
            }
            if (apks.isNotEmpty() && sdkMin != Int.MAX_VALUE) variants += TocVariant(sdkMin, apks)
        }
        return variants
    }

    /** `VariantTargeting.sdk_version_targeting.value[].min` — the lowest SDK this variant serves. */
    private fun tocVariantSdkMin(variantTargeting: ByteArray): Int? {
        for (field in protoFields(variantTargeting)) {
            if (field.number != TOC_FIELD_VARIANT_SDK_TARGETING || field.wire != WIRE_LENGTH_DELIMITED) {
                continue
            }
            val sdkTargeting = field.payload ?: continue
            var min = Int.MAX_VALUE
            for (value in protoFields(sdkTargeting)) {
                if (value.number != TOC_FIELD_SDK_VALUE || value.wire != WIRE_LENGTH_DELIMITED) continue
                val sdkVersion = value.payload ?: continue
                sdkMinFromSdkVersion(sdkVersion)?.let { min = minOf(min, it) }
            }
            if (min != Int.MAX_VALUE) return min
        }
        return null
    }

    /**
     * `SdkVersion.min` — bundletool wraps it differently across versions (a plain
     * `{ min: 23 }` or one extra message level), so walk a few levels instead of assuming one.
     */
    private fun sdkMinFromSdkVersion(bytes: ByteArray, depth: Int = 0): Int? {
        if (depth > 3) return null
        for (member in protoFields(bytes)) {
            if (member.number != TOC_FIELD_SDK_MIN) continue
            if (member.wire == WIRE_VARINT && member.intValue in 1L..1000L) {
                return member.intValue.toInt()
            }
            val nested = member.payload ?: continue
            sdkMinFromSdkVersion(nested, depth + 1)?.let { return it }
        }
        return null
    }

    /**
     * `ApkSet.apk_description[]` for one variant: `path` (field 2) plus
     * `split_apk_metadata { split_id, is_master_split }` (field 3).
     */
    private fun tocApkEntries(apkSet: ByteArray): List<TocApkEntry> {
        val out = mutableListOf<TocApkEntry>()
        for (field in protoFields(apkSet)) {
            if (field.number != TOC_FIELD_APK_DESCRIPTION || field.wire != WIRE_LENGTH_DELIMITED) continue
            val description = field.payload ?: continue
            var path = ""
            var splitName = ""
            var isMaster = false
            for (member in protoFields(description)) {
                if (member.wire != WIRE_LENGTH_DELIMITED) continue
                val chunk = member.payload ?: continue
                if (member.number == TOC_FIELD_APK_PATH) {
                    path = chunk.toString(Charsets.UTF_8)
                } else if (member.number == TOC_FIELD_APK_METADATA) {
                    val metadata = splitMetadata(chunk)
                    if (metadata != null) {
                        splitName = metadata.first
                        isMaster = metadata.second
                    } else {
                        // Early bundletool wrote the split id as a plain string here.
                        splitName = chunk.toString(Charsets.UTF_8)
                    }
                }
            }
            if (path.isNotBlank()) out += TocApkEntry(path, splitName, isMaster)
        }
        return out
    }

    /**
     * Decodes `SplitApkMetadata { split_id = 1, is_master_split = 2 }`; returns null when [payload]
     * is not a message but plain text (older `.apks` layout).
     */
    private fun splitMetadata(payload: ByteArray): Pair<String, Boolean>? {
        if (payload.isEmpty()) return null
        val looksBinary = payload.any { (it.toInt() and 0xFF) < 0x20 || (it.toInt() and 0xFF) >= 0x7F }
        if (!looksBinary) return null
        var splitId = ""
        var isMaster = false
        for (field in protoFields(payload)) {
            if (field.number == TOC_FIELD_SPLIT_ID && field.wire == WIRE_LENGTH_DELIMITED) {
                splitId = field.payload?.toString(Charsets.UTF_8).orEmpty()
            } else if (field.number == TOC_FIELD_SPLIT_IS_MASTER && field.wire == WIRE_VARINT) {
                isMaster = field.intValue != 0L
            }
        }
        return splitId to isMaster
    }

    /** Minimal protobuf walker: enough for `toc.pb`, and it never throws on unknown fields. */
    private fun protoFields(bytes: ByteArray): List<ProtoField> {
        val out = mutableListOf<ProtoField>()
        var index = 0
        while (index < bytes.size) {
            val key = readVarint(bytes, index) ?: return out
            index = key.second
            val number = (key.first ushr 3).toInt()
            val wire = (key.first and 0x7L).toInt()
            if (wire == WIRE_VARINT) {
                val value = readVarint(bytes, index) ?: return out
                index = value.second
                out += ProtoField(number, wire, value.first, null)
            } else if (wire == WIRE_LENGTH_DELIMITED) {
                val length = readVarint(bytes, index) ?: return out
                val size = length.first
                val start = length.second
                if (size < 0L || size > Int.MAX_VALUE || start + size > bytes.size) return out
                val end = start + size.toInt()
                out += ProtoField(number, wire, 0L, bytes.copyOfRange(start, end))
                index = end
            } else if (wire == WIRE_FIXED32 && index + 4 <= bytes.size) {
                index += 4
            } else if (wire == WIRE_FIXED64 && index + 8 <= bytes.size) {
                index += 8
            } else {
                return out
            }
        }
        return out
    }

    private fun readVarint(bytes: ByteArray, start: Int): Pair<Long, Int>? {
        var result = 0L
        var shift = 0
        var index = start
        while (index < bytes.size && shift < 64) {
            val byte = bytes[index].toInt() and 0xFF
            index++
            result = result or ((byte.toLong() and 0x7F) shl shift)
            if ((byte and 0x80) == 0) return result to index
            shift += 7
        }
        return null
    }

    /**
     * Package name / version / SDK levels from the base entry's own `AndroidManifest.xml`.
     *
     * `.apkm` and `.apks` carry no `manifest.json`, so without this the confirmation row shows no
     * package name at all. Only the base entry's manifest is decompressed; the rest of the entry is
     * never read and nothing is written to disk.
     */
    private fun readBaseEntryManifest(
        context: Context,
        container: Uri,
        entryName: String,
    ): FallbackManifestInfo? {
        val file = InstallScanHelper.resolveDirectFile(context, container)
        val bytes = if (file != null) {
            runCatching {
                ZipFile(file).use { zip ->
                    val entry = zip.entries().asSequence()
                        .firstOrNull { it.name.equals(entryName, ignoreCase = true) }
                        ?: return@use null
                    zip.getInputStream(entry).use { readManifestBytes(it) }
                }
            }.onFailure { Timber.w(it, "Failed to read base manifest of %s", container) }.getOrNull()
        } else {
            // ⑤ 受限目录（本 uid 打不开）不落盘：顺读容器流到 base 条目，只取它最前面的
            // AndroidManifest.xml（几 KB，读到就走）。容器和 base 都不写进 cacheDir。
            runCatching {
                openContainerStream(context, container)?.use { readBaseManifestFromStream(it, entryName) }
            }.onFailure { Timber.w(it, "Failed to stream base manifest of %s", container) }.getOrNull()
        }
        return bytes?.let { ApkManifestFallbackParser.parseFromManifestBytes(it) }
    }

    /**
     * v1（JAR）签名证书，零落盘：读 base 条目里 META-INF 下的 .RSA / .DSA / .EC 的 PKCS#7，
     * 交给 [CertificateFactory] 解出第一张 X.509，再走 [SignatureCheck.extractCertInfoFromBytes]。
     * 只有容器里没有 APK Signing Block（v2/v3/v3.1）的包才需要这一层。
     */
    private fun readBundledBaseV1Cert(
        context: Context,
        container: Uri,
        entryName: String,
    ): SignatureCertInfo? {
        val pkcs7 = runCatching {
            openContainerStream(context, container)?.use { input ->
                readNestedV1Block(input, entryName)
            }
        }.onFailure { Timber.w(it, "Failed to read v1 block of %s", container) }.getOrNull()
            ?: return null
        val cert = runCatching {
            val factory = CertificateFactory.getInstance("X.509")
            factory.generateCertificates(ByteArrayInputStream(pkcs7)).firstOrNull() as? X509Certificate
        }.onFailure { Timber.w(it, "Cannot parse v1 PKCS#7 of %s", container) }.getOrNull()
            ?: return null
        return SignatureCheck.extractCertInfoFromBytes(cert.encoded, listOf("v1"))
    }

    /** 顺读容器到 base 条目，再顺读 base 到第一条 META-INF 签名块（.RSA / .DSA / .EC）。 */
    private fun readNestedV1Block(input: InputStream, entryName: String): ByteArray? {
        val containerZip = ZipInputStream(input.buffered())
        var entry = containerZip.nextEntry
        var count = 0
        while (entry != null && count < MAX_STREAM_ENTRIES) {
            count++
            if (!entry.isDirectory && entry.name.equals(entryName, ignoreCase = true)) {
                return readV1BlockFromApkStream(containerZip)
            }
            containerZip.closeEntry()
            entry = containerZip.nextEntry
        }
        return null
    }

    private fun readV1BlockFromApkStream(apkStream: InputStream): ByteArray? {
        val zip = ZipInputStream(apkStream.buffered())
        var entry = zip.nextEntry
        var count = 0
        while (entry != null && count < MAX_STREAM_ENTRIES) {
            count++
            val name = entry.name
            if (!entry.isDirectory && isV1SignatureEntry(name)) {
                return zip.readBytes()
            }
            zip.closeEntry()
            entry = zip.nextEntry
        }
        return null
    }

    private fun isV1SignatureEntry(name: String): Boolean {
        if (!name.startsWith("META-INF/", ignoreCase = true)) return false
        val lower = name.lowercase(Locale.US)
        return lower.endsWith(".rsa") || lower.endsWith(".dsa") || lower.endsWith(".ec")
    }

    /** 容器流：本地可读走 FileInputStream，受限目录走 root 特权流，SAF 走 resolver。零落盘。 */
    private fun openContainerStream(context: Context, container: Uri): InputStream? {
        val file = InstallScanHelper.resolveDirectFile(context, container)
        if (file != null && file.canRead()) {
            runCatching { file.inputStream() }.getOrNull()?.let { return it }
        }
        runCatching { ApkContentAccessor.fallback?.openStream(context, container) }.getOrNull()?.let { return it }
        return runCatching { context.contentResolver.openInputStream(container) }.getOrNull()
    }

    private fun readBaseManifestFromStream(input: InputStream, entryName: String): ByteArray? {
        val zip = ZipInputStream(input.buffered())
        var entry = zip.nextEntry
        var count = 0
        while (entry != null && count < MAX_STREAM_ENTRIES) {
            count++
            if (!entry.isDirectory && entry.name.equals(entryName, ignoreCase = true)) {
                return readManifestBytes(zip)
            }
            zip.closeEntry()
            entry = zip.nextEntry
        }
        return null
    }

    /** Pulls `AndroidManifest.xml` out of a split APK stream — it sits at the very front. */
    private fun readManifestBytes(apkStream: InputStream): ByteArray? {
        ZipInputStream(apkStream.buffered()).use { zip ->
            var entry = zip.nextEntry
            while (entry != null) {
                if (entry.name.equals("AndroidManifest.xml", ignoreCase = true)) return zip.readBytes()
                zip.closeEntry()
                entry = zip.nextEntry
            }
        }
        return null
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
