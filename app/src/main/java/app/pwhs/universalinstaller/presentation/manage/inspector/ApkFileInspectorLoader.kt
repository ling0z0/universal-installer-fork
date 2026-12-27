package app.pwhs.universalinstaller.presentation.manage.inspector

import android.app.Application
import android.content.Context
import android.content.pm.ApplicationInfo
import android.graphics.BitmapFactory
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.provider.OpenableColumns
import androidx.core.graphics.drawable.toBitmap
import app.pwhs.core.install.ApkManifestFallbackParser
import app.pwhs.core.install.BundleArchiveFallbackReader
import app.pwhs.universalinstaller.domain.trust.ApkTrustIntelStore
import app.pwhs.universalinstaller.presentation.install.util.InstallApkSplitsHelper
import app.pwhs.universalinstaller.presentation.install.util.InstallScanHelper
import app.pwhs.universalinstaller.privileged.PrivilegedServiceClient
import app.pwhs.universalinstaller.util.RestrictedApkReader
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.ByteArrayInputStream
import java.io.File
import java.io.FileOutputStream
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Locale
import java.util.jar.JarFile
import java.util.zip.ZipFile

internal object ApkFileInspectorLoader {

    private const val CACHE_ROOT = "inspector_file_cache"
    private val BIT_64_ABIS = setOf("arm64-v8a", "x86_64")
    private val BIT_32_ABIS = setOf("armeabi-v7a", "armeabi", "x86")

    data class ExternalApkLoadResult(
        val uiState: AppInspectorUiState,
        val tempDir: File?,
    )

    suspend fun load(context: Context, uri: Uri): ExternalApkLoadResult = withContext(Dispatchers.IO) {
        val cacheRoot = File(context.cacheDir, CACHE_ROOT).apply { mkdirs() }
        // Clean stale sessions older than 1 hour so interrupted runs never bloat cache.
        val now = System.currentTimeMillis()
        cacheRoot.listFiles()?.forEach { child ->
            if (now - child.lastModified() > 3_600_000L) {
                runCatching { child.deleteRecursively() }
            }
        }
        val sessionDir = File(cacheRoot, "s_${now}").apply { mkdirs() }

        val displayName = resolveDisplayName(context, uri).ifBlank { "app.apk" }

        // 检查器是「按真实路径分析」的：PackageManager.getPackageArchiveInfo、ZipFile、JarFile
        // 都只认文件系统路径，所以不可能像安装链路那样纯流式。能省掉的拷贝先省掉：
        // 来源本身就有可读路径（file://、自家 FileProvider）时直接用原文件，不再整包复制。
        val directFile = InstallScanHelper.resolveDirectFile(context, uri)
        // 受限目录（别的应用的 Android/data、/data/data）：路径拿得到但本 uid 一个字节都读不了。
        // 这里不整包复制进 cacheDir —— root 进程就地解析，退一步再用 accessor 流式读 manifest。
        if (directFile != null && !directFile.canRead()) {
            runCatching { sessionDir.deleteRecursively() }
            return@withContext ExternalApkLoadResult(
                uiState = loadRestricted(context, uri, directFile.path),
                tempDir = null,
            )
        }
        val inputFile: File
        if (directFile != null) {
            inputFile = directFile
        } else {
            val copiedFile = File(sessionDir, sanitizeFileName(displayName))
            val copied = runCatching {
                context.contentResolver.openInputStream(uri)?.use { input ->
                    FileOutputStream(copiedFile).use { output -> input.copyTo(output, 64 * 1024) }
                } ?: return@runCatching false
                copiedFile.exists() && copiedFile.length() > 0L
            }.getOrDefault(false)

            if (!copied) {
                runCatching { sessionDir.deleteRecursively() }
                val path = uri.takeIf { it.scheme == "file" }?.path
                return@withContext ExternalApkLoadResult(
                    uiState = if (path != null) {
                        loadRestricted(context, uri, path)
                    } else {
                        AppInspectorUiState(isLoading = false, error = "Unable to read APK file.")
                    },
                    tempDir = null,
                )
            }
            inputFile = copiedFile
        }

        val splits = resolveSplitsFromFile(context, sessionDir, inputFile, displayName)
        if (splits.isEmpty()) {
            runCatching { sessionDir.deleteRecursively() }
            return@withContext ExternalApkLoadResult(
                uiState = AppInspectorUiState(isLoading = false, error = "No valid APK found inside archive."),
                tempDir = null,
            )
        }

        val baseSplit = splits.firstOrNull { it.category == SplitCategory.Base } ?: splits.first()
        val baseFile = File(baseSplit.path)
        val pm = context.packageManager
        val flags = PackageManager.GET_ACTIVITIES or
            PackageManager.GET_SERVICES or
            PackageManager.GET_RECEIVERS or
            PackageManager.GET_PROVIDERS or
            PackageManager.MATCH_DISABLED_COMPONENTS or
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                PackageManager.GET_SIGNING_CERTIFICATES
            } else {
                @Suppress("DEPRECATION")
                PackageManager.GET_SIGNATURES
            }

        val pkgInfo = runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getPackageArchiveInfo(baseFile.path, PackageManager.PackageInfoFlags.of(flags.toLong()))
            } else {
                @Suppress("DEPRECATION")
                pm.getPackageArchiveInfo(baseFile.path, flags)
            }
        }.getOrNull()

        if (pkgInfo == null) {
            return@withContext loadViaFallbackParser(
                context = context,
                inputFile = inputFile,
                baseFile = baseFile,
                splits = splits,
                sessionDir = sessionDir,
            )
        }

        val appInfo = pkgInfo.applicationInfo?.apply {
            sourceDir = baseFile.path
            publicSourceDir = baseFile.path
        } ?: return@withContext loadViaFallbackParser(
            context = context,
            inputFile = inputFile,
            baseFile = baseFile,
            splits = splits,
            sessionDir = sessionDir,
        )

        val packageName = pkgInfo.packageName.orEmpty()
        val appName = runCatching { appInfo.loadLabel(pm).toString() }
            .getOrDefault(packageName)
            .ifBlank { packageName }
        val iconBitmap = runCatching { appInfo.loadIcon(pm)?.toBitmap(96, 96) }.getOrNull()
            ?: BundleArchiveFallbackReader.decodeBundleIcon(inputFile, maxSizePx = 128)
        val abis = AppInspectorLoader.detectAbis(appInfo, splits)
        val is32BitOnly = abis.isNotEmpty() && abis.none { it in BIT_64_ABIS } && abis.any { it in BIT_32_ABIS }
        val versionCode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            pkgInfo.longVersionCode
        } else {
            @Suppress("DEPRECATION")
            pkgInfo.versionCode.toLong()
        }
        val minSdk = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) appInfo.minSdkVersion else 0
        val compileSdk = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) appInfo.compileSdkVersion else 0

        val manifestXml = BinaryXmlDecoder.extractFromApk(baseFile)
        val parsedInfo = if (!manifestXml.isNullOrBlank()) {
            BinaryXmlDecoder.parseManifestMetadataFromXml(manifestXml, packageName)
        } else {
            BinaryXmlDecoder.ManifestParsedInfo(emptyList(), emptySet(), false)
        }

        val certs = AppInspectorLoader.extractCertificates(pkgInfo, isPlayStore = false)
            .ifEmpty { extractSigningBlockCertInfos(baseFile) }
            .ifEmpty { extractJarFallbackCerts(baseFile) }

        val components = AppInspectorLoader.collectComponents(
            context = context,
            pm = pm,
            packageName = packageName,
            pkgInfo = pkgInfo,
            bootReceivers = parsedInfo.bootReceivers,
        )

        val manifestFlags = ManifestSecurityFlags(
            isDebuggable = (appInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0,
            allowBackup = (appInfo.flags and ApplicationInfo.FLAG_ALLOW_BACKUP) != 0,
            usesCleartextTraffic = (appInfo.flags and ApplicationInfo.FLAG_USES_CLEARTEXT_TRAFFIC) != 0,
            isTestOnly = (appInfo.flags and ApplicationInfo.FLAG_TEST_ONLY) != 0,
            hasNetworkSecurityConfig = parsedInfo.hasNetworkSecurityConfig,
            extractNativeLibs = (appInfo.flags and ApplicationInfo.FLAG_EXTRACT_NATIVE_LIBS) != 0,
        )

        val overview = AppTechnicalOverview(
            appName = appName,
            packageName = packageName,
            versionName = pkgInfo.versionName ?: "",
            versionCode = versionCode,
            minSdk = minSdk,
            targetSdk = appInfo.targetSdkVersion,
            compileSdk = compileSdk,
            uid = 0,
            isSystemApp = false,
            isDebuggable = manifestFlags.isDebuggable,
            enabled = true,
            abis = abis,
            is32BitOnly = is32BitOnly,
            sourceDir = baseFile.path,
            dataDir = "",
            totalApkBytes = splits.sumOf { it.sizeBytes },
            firstInstallTime = 0L,
            lastUpdateTime = 0L,
            installerPackage = null,
            initiatingPackage = null,
            originatingPackage = null,
        )

        ExternalApkLoadResult(
            uiState = AppInspectorUiState(
                isLoading = false,
                isExternalApk = true,
                apkIconBitmap = iconBitmap,
                overview = overview,
                splits = splits,
                certificates = certs,
                components = components,
                deepLinks = parsedInfo.deepLinks.distinctBy { it.activityName to it.uriPattern },
                manifestFlags = manifestFlags,
                manifestXml = manifestXml,
            ),
            tempDir = sessionDir,
        )
    }

    private fun loadViaFallbackParser(
        context: Context,
        inputFile: File,
        baseFile: File,
        splits: List<SplitApkItem>,
        sessionDir: File,
    ): ExternalApkLoadResult {
        val manifest = ApkManifestFallbackParser.parseFromApk(baseFile)
        val bundleMeta = BundleArchiveFallbackReader.readBundleMetadata(inputFile)
        val packageName = manifest?.packageName ?: bundleMeta?.packageName
        if (packageName.isNullOrBlank()) {
            runCatching { sessionDir.deleteRecursively() }
            return ExternalApkLoadResult(
                uiState = AppInspectorUiState(isLoading = false, error = "Invalid or corrupted APK archive."),
                tempDir = null,
            )
        }
        val manifestXml = BinaryXmlDecoder.extractFromApk(baseFile)
        val parsedInfo = if (!manifestXml.isNullOrBlank()) {
            BinaryXmlDecoder.parseManifestMetadataFromXml(manifestXml, packageName)
        } else {
            BinaryXmlDecoder.ManifestParsedInfo(emptyList(), emptySet(), false)
        }
        val iconBitmap = BundleArchiveFallbackReader.decodeBundleIcon(inputFile, maxSizePx = 128)
        val certs = extractSigningBlockCertInfos(baseFile).ifEmpty { extractJarFallbackCerts(baseFile) }
        val components = if (!manifestXml.isNullOrBlank()) {
            BinaryXmlDecoder.parseComponentsFromXml(context, manifestXml, packageName, parsedInfo.bootReceivers)
                .distinctBy { it.type to it.className }
        } else emptyList()
        val abis = splits.mapNotNull { split ->
            val lower = split.name.lowercase(Locale.US)
            when {
                "arm64_v8a" in lower || "arm64-v8a" in lower -> "arm64-v8a"
                "armeabi_v7a" in lower || "armeabi-v7a" in lower -> "armeabi-v7a"
                "x86_64" in lower -> "x86_64"
                "x86" in lower -> "x86"
                else -> null
            }
        }.distinct()
        val is32BitOnly = abis.isNotEmpty() && abis.none { it in BIT_64_ABIS } && abis.any { it in BIT_32_ABIS }
        val overview = AppTechnicalOverview(
            appName = bundleMeta?.appName ?: manifest?.appLabel ?: packageName,
            packageName = packageName,
            versionName = manifest?.versionName ?: bundleMeta?.versionName.orEmpty(),
            versionCode = manifest?.versionCode?.takeIf { it > 0L } ?: bundleMeta?.versionCode ?: 0L,
            minSdk = manifest?.minSdk?.takeIf { it > 0 } ?: bundleMeta?.minSdk ?: 0,
            targetSdk = manifest?.targetSdk?.takeIf { it > 0 } ?: bundleMeta?.targetSdk ?: 0,
            compileSdk = manifest?.compileSdk ?: 0,
            uid = 0,
            isSystemApp = false,
            isDebuggable = parsedInfo.isDebuggable,
            enabled = true,
            abis = abis,
            is32BitOnly = is32BitOnly,
            sourceDir = baseFile.path,
            dataDir = "",
            totalApkBytes = splits.sumOf { it.sizeBytes },
            firstInstallTime = 0L,
            lastUpdateTime = 0L,
            installerPackage = null,
            initiatingPackage = null,
            originatingPackage = null,
        )
        return ExternalApkLoadResult(
            uiState = AppInspectorUiState(
                isLoading = false,
                isExternalApk = true,
                apkIconBitmap = iconBitmap,
                overview = overview,
                splits = splits,
                certificates = certs,
                components = components,
                deepLinks = parsedInfo.deepLinks.distinctBy { it.activityName to it.uriPattern },
                manifestFlags = ManifestSecurityFlags(
                    isDebuggable = parsedInfo.isDebuggable,
                    allowBackup = parsedInfo.allowBackup,
                    usesCleartextTraffic = parsedInfo.usesCleartextTraffic,
                    isTestOnly = parsedInfo.isTestOnly,
                    hasNetworkSecurityConfig = parsedInfo.hasNetworkSecurityConfig,
                    extractNativeLibs = parsedInfo.extractNativeLibs,
                ),
                manifestXml = manifestXml,
            ),
            tempDir = sessionDir,
        )
    }

    /**
     * 受限目录（别的应用的 Android/data、/data/data）里本 uid 打不开的安装包：不复制、不落盘。
     * 1) root 进程就地 `PackageParser`：包名/版本/权限/组件/图标/证书哈希；
     * 2) 退一步用 [ApkContentAccessor] 流式读 `AndroidManifest.xml` + 尾部窗口读签名块。
     */
    private fun loadRestricted(context: Context, uri: Uri, path: String): AppInspectorUiState {
        val bundle = runCatching {
            (context.applicationContext as? Application)
                ?.let { PrivilegedServiceClient.obtain(it)?.readArchiveMeta(path, 160) }
        }.getOrNull()
        val packageName = bundle?.getString("packageName")?.takeIf { it.isNotBlank() }
        if (bundle != null && packageName != null) {
            return stateFromRootBundle(context, uri, path, bundle, packageName)
        }
        return stateFromAccessor(context, uri, path)
    }

    private fun stateFromRootBundle(
        context: Context,
        uri: Uri,
        path: String,
        bundle: android.os.Bundle,
        packageName: String,
    ): AppInspectorUiState {
        val appName = bundle.getString("appLabel")?.takeIf { it.isNotBlank() }
            ?: packageName.substringAfterLast('.')
        val sizeBytes = bundle.getLong("sizeBytes", -1L).coerceAtLeast(0L)
        val icon = bundle.getByteArray("iconPng")?.let { bytes ->
            runCatching { BitmapFactory.decodeByteArray(bytes, 0, bytes.size) }.getOrNull()
        }
        val restrictedAbis = RestrictedApkReader.abis(context, uri)
        val certificates = certificatesFromAccessor(context, uri).ifEmpty {
            val sha256 = bundle.getString("certSha256").orEmpty()
            if (sha256.isBlank()) {
                emptyList()
            } else {
                listOf(
                    CertificateInfo(
                        sha256 = sha256,
                        sha1 = "",
                        md5 = "",
                        subject = packageName,
                        issuer = "",
                        serialNumber = "",
                        sigAlgName = "",
                        validFromMillis = 0L,
                        validUntilMillis = 0L,
                        isDebugCert = false,
                        hasSigningLineage = false,
                        isPlayStoreInstalled = false,
                        communityVote = null,
                    ),
                )
            }
        }
        return AppInspectorUiState(
            isLoading = false,
            loadProgress = 1f,
            isExternalApk = true,
            apkIconBitmap = icon,
            overview = AppTechnicalOverview(
                appName = appName,
                packageName = packageName,
                versionName = bundle.getString("versionName").orEmpty(),
                versionCode = bundle.getLong("versionCode", 0L),
                minSdk = bundle.getInt("minSdk", 0),
                targetSdk = bundle.getInt("targetSdk", 0),
                compileSdk = bundle.getInt("compileSdk", 0),
                uid = 0,
                isSystemApp = false,
                isDebuggable = bundle.getBoolean("isDebuggable", false),
                enabled = true,
                abis = restrictedAbis,
                is32BitOnly = restrictedAbis.isNotEmpty() &&
                    restrictedAbis.none { it in BIT_64_ABIS } &&
                    restrictedAbis.any { it in BIT_32_ABIS },
                sourceDir = path,
                dataDir = "",
                totalApkBytes = bundle.getLong("sizeBytes", -1L),
                firstInstallTime = 0L,
                lastUpdateTime = 0L,
                installerPackage = null,
                initiatingPackage = null,
                originatingPackage = null,
            ),
            splits = listOf(
                SplitApkItem(
                    name = File(path).name,
                    path = path,
                    sizeBytes = sizeBytes,
                    category = SplitCategory.Base,
                ),
            ),
            certificates = certificates,
            components = componentsFromBundle(bundle, packageName),
            manifestFlags = ManifestSecurityFlags(
                isDebuggable = bundle.getBoolean("isDebuggable", false),
                allowBackup = bundle.getBoolean("allowBackup", true),
                usesCleartextTraffic = bundle.getBoolean("usesCleartext", false),
                isTestOnly = bundle.getBoolean("isTestOnly", false),
                hasNetworkSecurityConfig = false,
                extractNativeLibs = bundle.getBoolean("extractNativeLibs", false),
            ),
            manifestXml = RestrictedApkReader.manifestXml(context, uri),
            privilegedReady = true,
        )
    }

    private fun stateFromAccessor(context: Context, uri: Uri, path: String): AppInspectorUiState {
        val meta = RestrictedApkReader.meta(context, uri)
            ?: return AppInspectorUiState(isLoading = false, error = "Unable to read APK file.")
        val parsed = runCatching {
            BinaryXmlDecoder.parseManifestMetadataFromXml(meta.manifestXml, meta.packageName)
        }.getOrNull()
        val components = runCatching {
            BinaryXmlDecoder.parseComponentsFromXml(
                context = context,
                xmlText = meta.manifestXml,
                packageName = meta.packageName,
                bootReceivers = parsed?.bootReceivers.orEmpty(),
            )
        }.getOrDefault(emptyList())
        val sizeBytes = runCatching { File(path).length() }.getOrDefault(0L)
        val restrictedAbis = RestrictedApkReader.abis(context, uri)
        return AppInspectorUiState(
            isLoading = false,
            loadProgress = 1f,
            isExternalApk = true,
            overview = AppTechnicalOverview(
                appName = meta.appLabel.ifBlank { meta.packageName.substringAfterLast('.') },
                packageName = meta.packageName,
                versionName = meta.versionName,
                versionCode = meta.versionCode,
                minSdk = meta.minSdk,
                targetSdk = meta.targetSdk,
                compileSdk = meta.compileSdk,
                uid = 0,
                isSystemApp = false,
                isDebuggable = meta.isDebuggable,
                enabled = true,
                abis = restrictedAbis,
                is32BitOnly = restrictedAbis.isNotEmpty() &&
                    restrictedAbis.none { it in BIT_64_ABIS } &&
                    restrictedAbis.any { it in BIT_32_ABIS },
                sourceDir = path,
                dataDir = "",
                totalApkBytes = sizeBytes,
                firstInstallTime = 0L,
                lastUpdateTime = 0L,
                installerPackage = null,
                initiatingPackage = null,
                originatingPackage = null,
            ),
            splits = listOf(
                SplitApkItem(
                    name = File(path).name,
                    path = path,
                    sizeBytes = sizeBytes,
                    category = SplitCategory.Base,
                ),
            ),
            certificates = certificatesFromAccessor(context, uri),
            components = components,
            deepLinks = parsed?.deepLinks.orEmpty(),
            manifestFlags = ManifestSecurityFlags(
                isDebuggable = meta.isDebuggable,
                allowBackup = meta.allowBackup,
                usesCleartextTraffic = meta.usesCleartextTraffic,
                isTestOnly = meta.isTestOnly,
                hasNetworkSecurityConfig = meta.hasNetworkSecurityConfig,
                extractNativeLibs = meta.extractNativeLibs,
            ),
            manifestXml = meta.manifestXml,
            privilegedReady = false,
        )
    }

    private fun componentsFromBundle(
        bundle: android.os.Bundle,
        packageName: String,
    ): List<AppComponentItem> {
        val types = bundle.getIntArray("componentTypes") ?: return emptyList()
        val names = bundle.getStringArray("componentNames") ?: return emptyList()
        val exported = bundle.getBooleanArray("componentExported")
        val enabled = bundle.getBooleanArray("componentEnabled")
        val permissions = bundle.getStringArray("componentPermissions")
        val result = ArrayList<AppComponentItem>(names.size)
        for (index in names.indices) {
            val name = names[index].takeIf { it.isNotBlank() } ?: continue
            val type = when (types.getOrNull(index)) {
                1 -> ComponentType.Activity
                2 -> ComponentType.Service
                3 -> ComponentType.Receiver
                4 -> ComponentType.Provider
                else -> continue
            }
            val shortName = name.substringAfterLast('.')
            result.add(
                AppComponentItem(
                    className = name,
                    shortName = shortName,
                    label = shortName,
                    packageName = packageName,
                    type = type,
                    exported = exported?.getOrNull(index) ?: false,
                    enabled = enabled?.getOrNull(index) ?: true,
                    permission = permissions?.getOrNull(index)?.takeIf { it.isNotBlank() },
                ),
            )
        }
        return result
    }

    private fun certificatesFromAccessor(context: Context, uri: Uri): List<CertificateInfo> =
        RestrictedApkReader.certs(context, uri).map { info ->
            CertificateInfo(
                sha256 = info.sha256,
                sha1 = info.sha1,
                md5 = info.md5,
                subject = info.subject,
                issuer = info.issuer,
                serialNumber = info.serialNumber,
                sigAlgName = info.algorithm,
                validFromMillis = info.validFromMs,
                validUntilMillis = info.validUntilMs,
                isDebugCert = info.isDebugCertificate,
                hasSigningLineage = info.signingSchemes.size > 1,
                isPlayStoreInstalled = false,
                communityVote = null,
            )
        }

    private fun extractSigningBlockCertInfos(apkFile: File): List<CertificateInfo> {
        val rawCerts = ApkBinaryMetadataReader.extractSigningBlockCerts(apkFile)
        if (rawCerts.isEmpty()) return emptyList()
        val factory = runCatching { CertificateFactory.getInstance("X.509") }.getOrNull() ?: return emptyList()
        val hasLineage = rawCerts.size > 1
        return rawCerts.mapNotNull { raw ->
            runCatching {
                val cert = factory.generateCertificate(ByteArrayInputStream(raw)) as X509Certificate
                certToInfo(cert, raw, hasLineage)
            }.getOrNull()
        }
    }

    private fun certToInfo(cert: X509Certificate, raw: ByteArray, hasLineage: Boolean): CertificateInfo {
        val sha256 = AppInspectorLoader.digestHex("SHA-256", raw)
        val subject = cert.subjectX500Principal?.name.orEmpty()
        val issuer = cert.issuerX500Principal?.name.orEmpty()
        val isDebug = subject.contains("CN=Android Debug", ignoreCase = true) ||
            issuer.contains("CN=Android Debug", ignoreCase = true)
        return CertificateInfo(
            sha256 = sha256,
            sha1 = AppInspectorLoader.digestHex("SHA-1", raw),
            md5 = AppInspectorLoader.digestHex("MD5", raw),
            subject = subject,
            issuer = issuer,
            serialNumber = cert.serialNumber.toString(16).uppercase(Locale.US),
            sigAlgName = cert.sigAlgName.orEmpty(),
            validFromMillis = cert.notBefore?.time ?: 0L,
            validUntilMillis = cert.notAfter?.time ?: 0L,
            isDebugCert = isDebug,
            hasSigningLineage = hasLineage,
            isPlayStoreInstalled = false,
            communityVote = ApkTrustIntelStore.getSubmittedVote(sha256),
        )
    }

    private fun resolveSplitsFromFile(
        context: Context,
        sessionDir: File,
        inputFile: File,
        displayName: String,
    ): List<SplitApkItem> {
        val isSingleApk = runCatching {
            ZipFile(inputFile).use { it.getEntry("AndroidManifest.xml") != null }
        }.getOrDefault(false)

        if (isSingleApk) {
            return listOf(
                SplitApkItem(
                    name = displayName,
                    path = inputFile.path,
                    sizeBytes = inputFile.length(),
                    category = SplitCategory.Base,
                )
            )
        }

        // `.apks`: `toc.pb` says which variant this device needs and which entry is the base.
        // Without it a bundletool container yields all 255 entries, and the base lands on the
        // oldest `minSdk` copy; with it the inspector shows the same 85 splits the installer uses.
        val tocEntries = runCatching {
            InstallApkSplitsHelper.tocSelectedApks(context, Uri.fromFile(inputFile))
        }.getOrNull()
        val tocByPath = tocEntries?.associateBy { it.path }

        // Bundle archive (.apks / .xapk / .apkm / .zip): extract nested *.apk entries safely.
        val extracted = mutableListOf<Pair<File, InstallApkSplitsHelper.TocApkEntry?>>()
        val canonicalRoot = sessionDir.canonicalPath + File.separator
        runCatching {
            ZipFile(inputFile).use { zip ->
                val entries = zip.entries()
                while (entries.hasMoreElements()) {
                    val entry = entries.nextElement()
                    if (entry.isDirectory || !entry.name.lowercase(Locale.US).endsWith(".apk")) continue
                    if (tocByPath != null && entry.name !in tocByPath) continue
                    val safeName = sanitizeFileName(entry.name.substringAfterLast('/'))
                    val target = File(sessionDir, "split_${extracted.size}_$safeName")
                    if (!target.canonicalPath.startsWith(canonicalRoot)) continue
                    zip.getInputStream(entry).use { input ->
                        FileOutputStream(target).use { output -> input.copyTo(output, 64 * 1024) }
                    }
                    extracted.add(target to tocByPath?.get(entry.name))
                }
            }
        }
        if (extracted.isEmpty()) return emptyList()

        // Identify base APK: `toc.pb`'s master split first, then explicit "base.apk",
        // then a manifest without split= attribute, and finally the largest APK.
        val baseFile = extracted
            .firstOrNull { (_, toc) -> toc?.isBase == true }
            ?.first
            ?: extracted.firstOrNull { (file, _) ->
                file.name.lowercase(Locale.US).endsWith("_base.apk")
            }?.first
            ?: extracted.firstOrNull { (file, _) ->
                val xml = BinaryXmlDecoder.extractFromApk(file) ?: return@firstOrNull false
                !BinaryXmlDecoder.parseManifestMetadataFromXml(xml, "").isSplitApk
            }?.first
            ?: extracted.maxByOrNull { (file, _) -> file.length() }!!.first

        return extracted.map { (file, toc) ->
            val cleanName = file.name.substringAfter('_').substringAfter('_').ifBlank { file.name }
            val category = when {
                file.absolutePath == baseFile.absolutePath -> SplitCategory.Base
                toc?.splitName?.isNotBlank() == true ->
                    AppInspectorLoader.classifySplit(toc.splitName)
                else -> AppInspectorLoader.classifySplit(cleanName)
            }
            SplitApkItem(
                name = cleanName,
                path = file.path,
                sizeBytes = file.length(),
                category = category,
            )
        }.sortedBy { if (it.category == SplitCategory.Base) 0 else 1 }
    }

    private fun extractJarFallbackCerts(apkFile: File): List<CertificateInfo> {
        return runCatching {
            JarFile(apkFile, true).use { jar ->
                val seen = linkedMapOf<String, CertificateInfo>()
                val entries = jar.entries()
                while (entries.hasMoreElements()) {
                    val entry = entries.nextElement()
                    if (entry.isDirectory || entry.name.startsWith("META-INF/")) continue
                    jar.getInputStream(entry).use { it.readBytes() }
                    val certs = entry.certificates ?: continue
                    for (c in certs) {
                        val cert = c as? X509Certificate ?: continue
                        val raw = cert.encoded
                        val sha256 = AppInspectorLoader.digestHex("SHA-256", raw)
                        if (sha256 in seen) continue
                        val subject = cert.subjectX500Principal?.name.orEmpty()
                        val issuer = cert.issuerX500Principal?.name.orEmpty()
                        val isDebug = subject.contains("CN=Android Debug", ignoreCase = true) ||
                            issuer.contains("CN=Android Debug", ignoreCase = true)
                        seen[sha256] = CertificateInfo(
                            sha256 = sha256,
                            sha1 = AppInspectorLoader.digestHex("SHA-1", raw),
                            md5 = AppInspectorLoader.digestHex("MD5", raw),
                            subject = subject,
                            issuer = issuer,
                            serialNumber = cert.serialNumber.toString(16).uppercase(Locale.US),
                            sigAlgName = cert.sigAlgName.orEmpty(),
                            validFromMillis = cert.notBefore?.time ?: 0L,
                            validUntilMillis = cert.notAfter?.time ?: 0L,
                            isDebugCert = isDebug,
                            hasSigningLineage = false,
                            isPlayStoreInstalled = false,
                            communityVote = ApkTrustIntelStore.getSubmittedVote(sha256),
                        )
                    }
                    if (seen.isNotEmpty()) break
                }
                seen.values.toList()
            }
        }.getOrDefault(emptyList())
    }

    private fun resolveDisplayName(context: Context, uri: Uri): String {
        if (uri.scheme == "content") {
            runCatching {
                context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
                    if (c.moveToFirst()) return c.getString(0).orEmpty()
                }
            }
        }
        return uri.lastPathSegment?.substringAfterLast('/').orEmpty()
    }

    private fun sanitizeFileName(raw: String): String =
        raw.replace(Regex("[^A-Za-z0-9._-]"), "_").take(80).ifBlank { "input.apk" }
}
