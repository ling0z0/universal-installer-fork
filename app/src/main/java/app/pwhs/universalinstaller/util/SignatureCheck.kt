package app.pwhs.universalinstaller.util

import android.content.Context
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import timber.log.Timber
import java.io.ByteArrayInputStream
import java.io.File
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.jar.JarFile
import java.util.zip.ZipFile

/**
 * Answers whether an APK can update the copy already installed, or whether Android will reject it
 * because the two were signed with different keys.
 *
 * Worth doing before the install rather than after: a signature mismatch is the one install failure
 * no option can bypass, and the platform only reports it as a generic "conflict" once the session
 * has already failed.
 */
object SignatureCheck {

    /** Flag to add to `getPackageArchiveInfo` so [isMismatch] has certificates to compare. */
    val archiveFlag: Int
        @Suppress("DEPRECATION")
        get() = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            PackageManager.GET_SIGNING_CERTIFICATES
        } else {
            PackageManager.GET_SIGNATURES
        }

    /**
     * - `false` — the APK can update [packageName] (or nothing is installed under that name).
     * - `true` — signed with a different key; the install will fail until the old app is removed.
     * - `null` — **couldn't tell.** Callers must treat this as "no warning", never as a mismatch.
     *   Certificate extraction fails on real devices (see the `getPackageArchiveInfo` fallback in
     *   InstallViewModel), and a false alarm on every install is far worse than a missed one.
     */
    fun isMismatch(context: Context, packageName: String, archive: PackageInfo?): Boolean? {
        if (packageName.isBlank() || archive == null) return null
        val pm = context.packageManager
        // Nothing installed under this name — no update, so nothing to mismatch with.
        if (!isInstalled(pm, packageName)) return false

        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                val signers = archive.signingInfo?.apkContentsSigners
                if (signers.isNullOrEmpty()) return null
                // Ask the platform rather than comparing certificate bytes ourselves: a developer
                // who rotated their signing key has a new cert that the installed package still
                // accepts, and a raw set comparison would flag every one of those as a mismatch.
                val accepted = signers.any { signature ->
                    pm.hasSigningCertificate(
                        packageName,
                        signature.toByteArray(),
                        PackageManager.CERT_INPUT_RAW_X509,
                    )
                }
                !accepted
            } else {
                @Suppress("DEPRECATION")
                val archiveSigs = archive.signatures?.map { it.toCharsString() }?.toSet()
                @Suppress("DEPRECATION")
                val installedSigs = pm.getPackageInfo(packageName, PackageManager.GET_SIGNATURES)
                    .signatures?.map { it.toCharsString() }?.toSet()
                if (archiveSigs.isNullOrEmpty() || installedSigs.isNullOrEmpty()) return null
                // No rotation support before API 28 anyway, so an exact comparison is the answer.
                archiveSigs != installedSigs
            }
        } catch (e: Exception) {
            Timber.w(e, "Could not compare signatures for $packageName")
            null
        }
    }

    /** Whether anything is installed under [packageName] right now. */
    fun isInstalled(context: Context, packageName: String): Boolean =
        packageName.isNotBlank() && isInstalled(context.packageManager, packageName)

    /** Computes the lowercase hex SHA-256 hash of the first signing certificate in [archive]. */
    fun extractCertSha256(archive: PackageInfo?): String {
        return try {
            val signers = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                archive?.signingInfo?.apkContentsSigners
            } else {
                @Suppress("DEPRECATION")
                archive?.signatures
            }
            val rawCert = signers?.firstOrNull()?.toByteArray() ?: return ""
            sha256Hex(rawCert)
        } catch (e: Exception) {
            Timber.w(e, "Could not extract cert SHA-256")
            ""
        }
    }

    /**
     * SHA-256 of the APK signing cert from a real file path.
     *
     * Order:
     * 1. [PackageManager.getPackageArchiveInfo] + [extractCertSha256] (same as readable installs)
     * 2. JAR/v1 certificates via [JarFile]
     * 3. `META-INF/*.RSA|DSA|EC` PKCS#7 blob (v1 block still present on many v2/v3 APKs)
     *
     * Restricted-path installs only have a short-lived staged copy; call this on that file before
     * it is deleted. Pure v2/v3 APKs with no v1 META-INF may still return empty without apksig.
     */
    fun extractCertSha256FromApkFile(context: Context, apkFile: File): String {
        if (!apkFile.exists() || !apkFile.canRead()) return ""
        // 1. PackageManager
        val fromPm = runCatching {
            val pm = context.packageManager
            val flags = (PackageManager.GET_META_DATA or archiveFlag).toLong()
            val info = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getPackageArchiveInfo(apkFile.absolutePath, PackageManager.PackageInfoFlags.of(flags))
            } else {
                @Suppress("DEPRECATION")
                pm.getPackageArchiveInfo(apkFile.absolutePath, flags.toInt())
            }
            extractCertSha256(info)
        }.getOrDefault("")
        if (fromPm.isNotBlank()) return fromPm

        // 2. JarFile (v1)
        val fromJar = runCatching { certSha256FromJar(apkFile) }.getOrDefault("")
        if (fromJar.isNotBlank()) return fromJar

        // 3. META-INF PKCS#7
        return runCatching { certSha256FromMetaInf(apkFile) }.getOrDefault("")
    }

    private fun certSha256FromJar(apkFile: File): String {
        JarFile(apkFile, true).use { jar ->
            val entries = jar.entries()
            while (entries.hasMoreElements()) {
                val entry = entries.nextElement()
                if (entry.isDirectory) continue
                jar.getInputStream(entry).use { input ->
                    val buf = ByteArray(8192)
                    while (input.read(buf) != -1) {
                        // Must drain the stream for certs to be populated.
                    }
                }
                val certs = entry.certificates ?: continue
                if (certs.isEmpty()) continue
                val encoded = when (val c = certs[0]) {
                    is X509Certificate -> c.encoded
                    else -> c.encoded
                }
                return sha256Hex(encoded)
            }
        }
        return ""
    }

    private fun certSha256FromMetaInf(apkFile: File): String {
        ZipFile(apkFile).use { zip ->
            val certEntry = zip.entries().asSequence()
                .firstOrNull { e ->
                    val n = e.name
                    n.startsWith("META-INF/", ignoreCase = true) &&
                        (n.endsWith(".RSA", ignoreCase = true) ||
                            n.endsWith(".DSA", ignoreCase = true) ||
                            n.endsWith(".EC", ignoreCase = true))
                } ?: return ""
            val bytes = zip.getInputStream(certEntry).use { it.readBytes() }
            val factory = CertificateFactory.getInstance("X.509")
            val certs = factory.generateCertificates(ByteArrayInputStream(bytes))
            val cert = certs.filterIsInstance<X509Certificate>().firstOrNull() ?: return ""
            return sha256Hex(cert.encoded)
        }
    }

    private fun sha256Hex(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        return digest.joinToString("") { "%02x".format(it) }
    }

    private fun isInstalled(pm: PackageManager, packageName: String): Boolean = try {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getPackageInfo(packageName, PackageManager.PackageInfoFlags.of(0L))
        } else {
            @Suppress("DEPRECATION") pm.getPackageInfo(packageName, 0)
        }
        true
    } catch (_: PackageManager.NameNotFoundException) {
        false
    }
}
