package app.pwhs.universalinstaller.presentation.sync

import android.net.Uri
import android.os.Build
import android.os.Bundle
import app.pwhs.universalinstaller.base.BaseActivity

/**
 * Mobile client screen for sending APKs to Android TV.
 * Supports optional extras to queue an APK or installed package for automatic upload.
 */
class SendToTvActivity : BaseActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val initialUri = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            intent?.getParcelableExtra(EXTRA_PENDING_PACKAGE_URI, Uri::class.java)
        } else {
            @Suppress("DEPRECATION")
            intent?.getParcelableExtra(EXTRA_PENDING_PACKAGE_URI)
        }
        val initialPackageName = intent?.getStringExtra(EXTRA_PENDING_PACKAGE_NAME)
        val initialPackageLabel = intent?.getStringExtra(EXTRA_PENDING_PACKAGE_LABEL)
        setContentWithTheme {
            SendToTvScreen(
                initialPackageUri = initialUri,
                initialPackageName = initialPackageName,
                initialPackageLabel = initialPackageLabel,
                onBack = { finish() },
            )
        }
    }

    companion object {
        const val EXTRA_PENDING_PACKAGE_URI = "extra_pending_package_uri"
        const val EXTRA_PENDING_PACKAGE_NAME = "extra_pending_package_name"
        const val EXTRA_PENDING_PACKAGE_LABEL = "extra_pending_package_label"
    }
}
