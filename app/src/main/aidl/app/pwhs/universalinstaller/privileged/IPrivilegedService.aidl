// AIDL spoken across the libsu RootService binder. The service runs as UID 0; the app
// process holds the proxy. Both sides see the same Stub generated from this file.
package app.pwhs.universalinstaller.privileged;

import android.content.ComponentName;
import android.os.Bundle;

interface IPrivilegedService {
    /**
     * Make `component` the preferred handler for APK install intents.
     * lock=true → clear competing preferred activities and install ours (also persistent in root mode).
     * lock=false → clear only our own preferred activities, letting Android's chooser re-engage.
     */
    void setDefaultInstaller(in ComponentName component, boolean lock);

    /**
     * Make `component` the preferred handler for package uninstall intents.
     * lock=true → clear competing preferred activities and set ours as default.
     * lock=false → clear only our own preferred activities, letting Android's chooser re-engage.
     */
    void setDefaultUninstaller(in ComponentName component, boolean lock);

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
}