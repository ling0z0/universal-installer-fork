package app.pwhs.universalinstaller.presentation.install

import android.content.Context
import android.graphics.BitmapFactory
import android.graphics.drawable.BitmapDrawable
import android.graphics.drawable.Drawable
import timber.log.Timber
import java.io.ByteArrayInputStream
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate

/**
 * Reads package metadata straight out of a root-only APK without copying it, by pulling the zip
 * directory and a handful of entries over one root shell session (see [RootShellSession] /
 * [RootZipReader]) and parsing the binary manifest in memory.
 *
 * This is what replaces `PackageManager.getPackageArchiveInfo` on paths the app cannot open: PM needs
 * a real file path, and the point here is to never create one. One session per parse, so a package
 * costs a single `su` handshake instead of one per read.
 *
 * Known limits, all deliberate:
 * - The label is only used when it is a literal; a `@string/...` reference would need
 *   `resources.arsc` resolution against a real path (InstallerX-Revived copies the APK to a temp
 *   file for exactly that reason), so the caller keeps the file name instead.
 * - The icon is picked heuristically from `res/mipmap*` / `res/drawable*` launcher PNG/WebP entries.
 *   Adaptive icons (`ic_launcher.xml`) cannot be decoded here; the caller falls back to the generic
 *   icon.
 * - The certificate is read from the v1 JAR signature (META-INF RSA/DSA/EC entries). An APK that only carries a
 *   v2/v3 signing block has no such entry, so `certSha256` comes back empty for those. Reading the
 *   signing block is the correct fix; it is not implemented here.
 * - `signatureMismatch` is not computed — that needs a parsed `PackageInfo` to compare against.
 */
internal object RootApkParser {

    data class Parsed(
        val packageName: String,
        val splitName: String?,
        val versionCode: Long,
        val versionName: String?,
        val permissions: List<String>,
        val minSdk: Int,
        val targetSdk: Int,
        val label: String?,
        val icon: Drawable?,
        val abis: List<String>,
        val certSha256: String,
        val isAndroidAutoSupported: Boolean,
        val isWearOsSupported: Boolean,
        val sizeBytes: Long,
    )

    private const val ATTR_NAME = 0x01010003
    private const val ATTR_LABEL = 0x01010001
    private const val ATTR_VERSION_CODE = 0x0101021b
    private const val ATTR_VERSION_NAME = 0x0101021c
    private const val ATTR_MIN_SDK = 0x0101020c
    private const val ATTR_TARGET_SDK = 0x01010270

    private const val MAX_CERT_BYTES = 1024 * 1024
    private const val MAX_ICON_BYTES = 512 * 1024

    private val ICON_ENTRY = Regex(
        "^res/(mipmap|drawable)[^/]*/ic_launcher[^/]*\\.(png|webp)" + "$",
        RegexOption.IGNORE_CASE,
    )
    private val CERT_ENTRY = Regex("^META-INF/.*\\.(rsa|dsa|ec)" + "$", RegexOption.IGNORE_CASE)

    fun parse(context: Context, path: String, knownSize: Long = -1L): Parsed? {
        val session = RootShellSession.open() ?: return null
        return session.use { parse(context, path, knownSize, it) }
    }

    private fun parse(
        context: Context,
        path: String,
        knownSize: Long,
        session: RootShellSession,
    ): Parsed? {
        val size = if (knownSize > 0L) knownSize else RootZipReader.sizeOf(session, path)
        if (size <= 0L) return null

        val entries = RootZipReader.entries(session, path) ?: return null
        val manifestEntry = RootZipReader.findEntry(entries, "AndroidManifest.xml") ?: return null
        val manifestBytes = RootZipReader.readEntry(session, path, manifestEntry) ?: return null
        // Platform parser first (exact attribute typing + resource ids), hand-written one as fallback.
        val document = XmlBlockParser.parse(manifestBytes) ?: AxmlParser.parse(manifestBytes) ?: return null

        val manifest = document.elements.firstOrNull { it.name == "manifest" } ?: return null
        val packageName = document.attrString(manifest, 0, "package")
            ?.takeIf { it.isNotBlank() } ?: return null
        val splitName = document.attrString(manifest, 0, "split")
            ?.takeIf { it.isNotBlank() }

        val usesSdk = document.elements.firstOrNull { it.name == "uses-sdk" }
        val permissions = document.elements
            .filter { it.name == "uses-permission" || it.name == "uses-permission-sdk-23" }
            .mapNotNull { document.attrString(it, ATTR_NAME, "name") }
            .distinct()

        val wear = document.elements
            .filter { it.name == "uses-feature" }
            .any { document.attrString(it, ATTR_NAME, "name") == "android.hardware.type.watch" }

        val abis = entries.asSequence()
            .map { it.name }
            .filter { it.startsWith("lib/") }
            .mapNotNull { it.split('/').getOrNull(1) }
            .distinct()
            .sorted()
            .toList()

        return Parsed(
            packageName = packageName,
            splitName = splitName,
            versionCode = document.attrInt(manifest, ATTR_VERSION_CODE, "versionCode")?.toLong() ?: 0L,
            versionName = document.attrString(manifest, ATTR_VERSION_NAME, "versionName"),
            permissions = permissions,
            minSdk = usesSdk?.let { document.attrInt(it, ATTR_MIN_SDK, "minSdkVersion") } ?: 0,
            targetSdk = usesSdk?.let { document.attrInt(it, ATTR_TARGET_SDK, "targetSdkVersion") } ?: 0,
            label = document.attrString(manifest, ATTR_LABEL, "label")
                ?.takeIf { it.isNotBlank() && !it.startsWith("@") },
            icon = readIcon(context, path, entries, session),
            abis = abis,
            certSha256 = readCertSha256(path, entries, session),
            isAndroidAutoSupported = isAndroidAuto(document),
            isWearOsSupported = wear,
            sizeBytes = size,
        )
    }

    private fun isAndroidAuto(document: AxmlParser.Document): Boolean {
        val markers = listOf(
            "com.google.android.gms.car",
            "androidx.car.app",
            "MediaBrowserService",
            "CarAppService",
            "automotive_app_desc",
        )
        if (document.strings.any { s -> markers.any { s.contains(it) } }) return true
        // Metadata values can live in attributes without ever landing in the string pool as a
        // standalone string; check attribute raws too.
        return document.elements.any { element ->
            element.attrs.any { attr -> attr.raw?.let { raw -> markers.any { raw.contains(it) } } == true }
        }
    }

    private fun readIcon(
        context: Context,
        path: String,
        entries: List<RootZipReader.Entry>,
        session: RootShellSession,
    ): Drawable? {
        val candidate = entries.asSequence()
            .filter { ICON_ENTRY.matches(it.name) && it.size in 1L..MAX_ICON_BYTES.toLong() }
            .minByOrNull { it.size }
            ?: return null
        val bytes = RootZipReader.readEntry(session, path, candidate) ?: return null
        val bitmap = runCatching { BitmapFactory.decodeByteArray(bytes, 0, bytes.size) }.getOrNull()
            ?: return null
        return runCatching { BitmapDrawable(context.resources, bitmap) }.getOrNull()
    }

    /**
     * PKCS#7 over the certificate is what the signer block actually is, and `CertificateFactory`
     * parses it. The digest matches what [app.pwhs.universalinstaller.util.SignatureCheck] produces
     * from `SigningInfo.apkContentsSigners[0].toByteArray()`: SHA-256 of the DER cert, lower-case hex.
     */
    private fun readCertSha256(
        path: String,
        entries: List<RootZipReader.Entry>,
        session: RootShellSession,
    ): String {
        val certEntry = entries.firstOrNull { CERT_ENTRY.matches(it.name) && it.size <= MAX_CERT_BYTES }
            ?: return ""
        val bytes = RootZipReader.readEntry(session, path, certEntry) ?: return ""
        return try {
            val factory = CertificateFactory.getInstance("X.509")
            val certificates = factory.generateCertificates(ByteArrayInputStream(bytes))
            val cert = certificates.filterIsInstance<X509Certificate>().firstOrNull() ?: return ""
            MessageDigest.getInstance("SHA-256").digest(cert.encoded)
                .joinToString("") { "%02x".format(it) }
        } catch (t: Throwable) {
            Timber.w(t, "Could not read cert from %s", certEntry.name)
            ""
        }
    }
}
