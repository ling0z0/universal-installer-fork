// AIDL spoken across the libsu RootService binder. The service runs as UID 0; the app
// process holds the proxy. Both sides see the same Stub generated from this file.
package app.pwhs.universalinstaller.privileged;

import android.os.Bundle;
import android.os.IBinder;

interface IPrivilegedService {
    /**
     * Parse an archive that only root can read, inside this root process — no copy to the
     * app cache is made. Returns an empty Bundle when parsing fails.
     *
     * Keys: packageName, versionCode, versionName, permissions, features,
     *       minSdk, targetSdk, certSha256, sizeBytes, iconPng.
     *
     * `iconSizePx` is the square edge the icon is rasterised to before PNG compression.
     */
    Bundle readArchiveMeta(String path, int iconSizePx);

    /**
     * Return the Binder of the root process' FileSystemManager (libsu nio module).
     * The app process wraps it with FileSystemManager.getRemote(binder) to perform
     * remote root file I/O (e.g. streaming an APK for SHA-256 without any local copy).
     */
    IBinder getFileSystemService();
}
