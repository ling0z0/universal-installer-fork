package app.pwhs.universalinstaller.wearos.data

import android.net.Uri
import app.pwhs.core.domain.PackageMetadata
import java.io.File

fun PackageMetadata.toWearApkInfo(
    file: File,
    declaresWatchFeature: Boolean,
    installedVersionCode: Long?,
    contentUri: Uri? = null,
): WearApkInfo = WearApkInfo(
    id = file.name,
    fileName = file.name.substringAfter('_', file.name),
    appName = appName,
    packageName = packageName,
    versionName = versionName,
    versionCode = versionCode,
    minSdk = minSdk,
    targetSdk = targetSdk,
    isBundle = isBundle,
    sizeBytes = file.length(),
    cachedFilePath = file.absolutePath,
    declaresWatchFeature = declaresWatchFeature,
    installedVersionCode = installedVersionCode,
    permissions = permissions,
    receivedAt = file.lastModified(),
    contentUri = contentUri?.toString(),
)
