package app.pwhs.universalinstaller.privileged

import android.content.ComponentName
import android.content.Intent
import android.content.pm.IPackageManager
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.drawable.BitmapDrawable
import android.graphics.drawable.Drawable
import android.os.Build
import android.os.Bundle
import android.os.IBinder
import android.os.ServiceManager
import app.pwhs.universalinstaller.util.DefaultInstallerLogic
import com.topjohnwu.superuser.ipc.RootService
import com.topjohnwu.superuser.nio.FileSystemManager
import java.io.ByteArrayOutputStream
import java.io.File
import java.security.MessageDigest

/**
 * libsu-spawned process running as UID 0. We hand back a Binder implementing
 * [IPrivilegedService]; calls into it execute with root authority, which is the only way
 * to reach hidden `IPackageManager.addPreferredActivity` & friends — those reject shell
 * UID 2000 and certainly reject the app's own UID.
 *
 * It also parses root-only APK archives in place ([readArchiveMeta]): PackageParser reads
 * the file with this process' UID 0 credentials, so nothing has to be staged into the app
 * cache first.
 *
 * [ServiceBinder.getFileSystemService] additionally exposes libsu's nio FileSystemManager,
 * letting the app stream root-only files (e.g. an APK for SHA-256) without copying.
 */
class PrivilegedRootService : RootService() {

    private companion object {
        /** 组件类型码，和 [readArchiveMeta] 回传的 `componentTypes` 对应。 */
        const val COMPONENT_ACTIVITY = 1
        const val COMPONENT_SERVICE = 2
        const val COMPONENT_RECEIVER = 3
        const val COMPONENT_PROVIDER = 4
    }

    override fun onBind(intent: Intent): IBinder {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            org.lsposed.hiddenapibypass.HiddenApiBypass.addHiddenApiExemptions(
                "Landroid/content/pm/IPackageManager",
                "Landroid/os/ServiceManager",
                "Landroid/content/pm/ParceledListSlice",
                "Landroid/content/pm/BaseParceledListSlice"
            )
        }
        return ServiceBinder() as IBinder
    }

    private inner class ServiceBinder : IPrivilegedService.Stub() {

        /**
         * Returns the root process' FileSystemManager Binder. The client wraps it with
         * FileSystemManager.getRemote(binder) to obtain a remote FS handle whose
         * ExtendedFile.newInputStream() / length() / exists() run here as UID 0.
         */
        override fun getFileSystemService(): IBinder {
            return FileSystemManager.getService()
        }

        override fun setDefaultInstaller(component: ComponentName, lock: Boolean) {
            // ServiceManager.getService runs in this root process so the returned binder is
            // not wrapped — direct calls land at PackageManagerService with caller UID = 0.
            val pmBinder = ServiceManager.getService("package")
                ?: error("system_service 'package' returned null in root process")
            val iPm = IPackageManager.Stub.asInterface(pmBinder)
            DefaultInstallerLogic.setDefaultInstaller(
                iPackageManager = iPm,
                component = component,
                lock = lock,
                hasSystemLevelPermission = true,
            )
        }

        override fun setDefaultUninstaller(component: ComponentName, lock: Boolean) {
            val pmBinder = ServiceManager.getService("package")
                ?: error("system_service 'package' returned null in root process")
            val iPm = IPackageManager.Stub.asInterface(pmBinder)
            app.pwhs.universalinstaller.util.DefaultUninstallerLogic.setDefaultUninstaller(
                iPackageManager = iPm,
                component = component,
                lock = lock,
                hasSystemLevelPermission = true,
            )
        }

        override fun readArchiveMeta(path: String, iconSizePx: Int): Bundle {
            val out = Bundle()
            if (!File(path).let { it.exists() && it.canRead() }) {
                out.putString("failure", "unreadable:" + path)
                return out
            }

            val pm = packageManager
            val flags = PackageManager.GET_META_DATA or
                PackageManager.GET_PERMISSIONS or
                PackageManager.GET_CONFIGURATIONS or
                PackageManager.GET_ACTIVITIES or
                PackageManager.GET_SERVICES or
                PackageManager.GET_RECEIVERS or
                PackageManager.GET_PROVIDERS or
                PackageManager.MATCH_DISABLED_COMPONENTS or
                archiveFlag
            val archive = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getPackageArchiveInfo(path, PackageManager.PackageInfoFlags.of(flags.toLong()))
            } else {
                @Suppress("DEPRECATION")
                pm.getPackageArchiveInfo(path, flags)
            } ?: run {
                out.putString("failure", "package_parse_failed:" + path)
                return out
            }

            val appInfo = archive.applicationInfo ?: run {
                out.putString("failure", "no_application_info:" + path)
                return out
            }
            out.putString("packageName", archive.packageName)
            out.putLong(
                "versionCode",
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    archive.longVersionCode
                } else {
                    @Suppress("DEPRECATION") archive.versionCode.toLong()
                },
            )
            out.putString("versionName", archive.versionName)
            out.putStringArray("permissions", archive.requestedPermissions)
            out.putStringArray("features", archive.reqFeatures?.mapNotNull { it.name }?.toTypedArray())
            out.putInt("minSdk", appInfo.minSdkVersion)
            out.putInt("targetSdk", appInfo.targetSdkVersion)
            out.putLong("sizeBytes", File(path).length())
            out.putString("certSha256", certSha256Of(archive))
            out.putString("appLabel", runCatching { appInfo.loadLabel(pm).toString() }.getOrNull())
            out.putInt(
                "compileSdk",
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) appInfo.compileSdkVersion else 0,
            )
            out.putBoolean(
                "extractNativeLibs",
                appInfo.flags and android.content.pm.ApplicationInfo.FLAG_EXTRACT_NATIVE_LIBS != 0,
            )
            out.putBoolean(
                "isDebuggable",
                appInfo.flags and android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE != 0,
            )
            out.putBoolean(
                "allowBackup",
                appInfo.flags and android.content.pm.ApplicationInfo.FLAG_ALLOW_BACKUP != 0,
            )
            out.putBoolean(
                "usesCleartext",
                appInfo.flags and android.content.pm.ApplicationInfo.FLAG_USES_CLEARTEXT_TRAFFIC != 0,
            )
            out.putBoolean(
                "isTestOnly",
                appInfo.flags and android.content.pm.ApplicationInfo.FLAG_TEST_ONLY != 0,
            )
            writeComponents(out, archive)

            // loadIcon resolves resources straight out of this archive; sourceDir must point
            // at the real file for ResourcesManager to open it (root can).
            appInfo.sourceDir = path
            appInfo.publicSourceDir = path
            val icon = runCatching {
                drawableToBitmap(appInfo.loadIcon(pm), iconSizePx).toPngBytes()
            }.getOrNull()
            if (icon != null) out.putByteArray("iconPng", icon)

            return out
        }
    }

    /**
     * 组件清单按「平行数组」传回：类型码 + 全类名 + 导出/启用/权限。
     * 只用名字不传 label，几千个组件也就百来 KB，稳在 1 MB binder 限制内。
     */
    private fun writeComponents(out: Bundle, archive: android.content.pm.PackageInfo) {
        val types = ArrayList<Int>()
        val names = ArrayList<String>()
        val exported = ArrayList<Boolean>()
        val enabled = ArrayList<Boolean>()
        val permissions = ArrayList<String>()

        fun add(list: List<out android.content.pm.ComponentInfo>?, type: Int) {
            list?.forEach { component ->
                if (component == null) return@forEach
                val name = component.name
                if (name.isNullOrBlank()) return@forEach
                types.add(type)
                names.add(name)
                exported.add(component.exported)
                enabled.add(component.enabled)
                permissions.add(componentPermission(component).orEmpty())
            }
        }

        add(archive.activities?.toList(), COMPONENT_ACTIVITY)
        add(archive.services?.toList(), COMPONENT_SERVICE)
        add(archive.receivers?.toList(), COMPONENT_RECEIVER)
        add(archive.providers?.toList(), COMPONENT_PROVIDER)
        if (names.isEmpty()) return

        out.putIntArray("componentTypes", types.toIntArray())
        out.putStringArray("componentNames", names.toTypedArray())
        out.putBooleanArray("componentExported", exported.toBooleanArray())
        out.putBooleanArray("componentEnabled", enabled.toBooleanArray())
        out.putStringArray("componentPermissions", permissions.toTypedArray())
    }

    /** `permission` 只在 ActivityInfo / ServiceInfo / ProviderInfo 上，基类 ComponentInfo 没有。 */
    private fun componentPermission(component: android.content.pm.ComponentInfo): String? = when (component) {
        is android.content.pm.ActivityInfo -> component.permission
        is android.content.pm.ServiceInfo -> component.permission
        // ProviderInfo 没有 permission 字段，manifest 的 android:permission 落在 readPermission 上。
        is android.content.pm.ProviderInfo -> component.readPermission
        else -> null
    }

    private val archiveFlag: Int
        @Suppress("DEPRECATION")
        get() = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            PackageManager.GET_SIGNING_CERTIFICATES
        } else {
            PackageManager.GET_SIGNATURES
        }

    private fun certSha256Of(archive: android.content.pm.PackageInfo): String {
        val signers = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            archive.signingInfo?.apkContentsSigners
        } else {
            @Suppress("DEPRECATION") archive.signatures
        }
        val raw = signers?.firstOrNull()?.toByteArray() ?: return ""
        val digest = MessageDigest.getInstance("SHA-256").digest(raw)
        return digest.joinToString("") { "%02x".format(it) }
    }

    private fun drawableToBitmap(drawable: Drawable, sizePx: Int): Bitmap {
        val edge = sizePx.coerceIn(1, 512)
        if (drawable is BitmapDrawable) {
            val src = drawable.bitmap
            if (src != null && src.width <= edge && src.height <= edge) return src
        }
        val bitmap = Bitmap.createBitmap(edge, edge, Bitmap.Config.ARGB_8888)
        val canvas = Canvas(bitmap)
        drawable.setBounds(0, 0, canvas.width, canvas.height)
        drawable.draw(canvas)
        return bitmap
    }

    /** Keep well under the ~1 MB binder transaction limit. */
    private fun Bitmap.toPngBytes(maxBytes: Int = 256 * 1024): ByteArray? {
        val out = ByteArrayOutputStream()
        compress(Bitmap.CompressFormat.PNG, 100, out)
        val bytes = out.toByteArray()
        return bytes.takeIf { it.isNotEmpty() && it.size <= maxBytes }
    }
}
