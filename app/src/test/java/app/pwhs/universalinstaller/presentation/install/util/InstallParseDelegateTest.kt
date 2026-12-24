package app.pwhs.universalinstaller.presentation.install.util

import android.app.Application
import android.content.Context
import android.net.Uri
import app.pwhs.core.domain.scanner.ScannerProviderId
import app.pwhs.core.domain.scanner.SecurityScannerOrchestrator
import app.pwhs.core.domain.scanner.impl.MockSecurityScanner
import app.pwhs.core.network.VirusDetecService
import app.pwhs.core.util.ApkContentAccessor
import app.pwhs.core.util.ApkHashResult
import app.pwhs.universalinstaller.data.remote.VirusTotalNotifier
import app.pwhs.universalinstaller.domain.model.ApkInfo
import app.pwhs.universalinstaller.domain.model.VtResult
import app.pwhs.universalinstaller.domain.model.VtStatus
import app.pwhs.universalinstaller.testutil.TestContext
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Before
import org.junit.Test
import java.io.InputStream
import java.nio.channels.FileChannel

class InstallParseDelegateTest {

    private lateinit var context: TestContext
    private lateinit var app: Application
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined)
    private lateinit var mockScanner: MockSecurityScanner
    private lateinit var orchestrator: SecurityScannerOrchestrator
    private lateinit var notifier: VirusTotalNotifier
    private lateinit var obbDelegate: InstallObbDelegate
    private val contentAccessor = object : ApkContentAccessor {
        override fun sha256(context: Context, uri: Uri): ApkHashResult? = null
        override fun openStream(context: Context, uri: Uri, preferPath: String?): InputStream? = null
        override fun openChannel(context: Context, uri: Uri, preferPath: String?): FileChannel? = null
        override fun length(context: Context, uri: Uri, preferPath: String?): Long = 0L
    }

    @Before
    fun setUp() {
        context = TestContext()
        app = Application()
        mockScanner = MockSecurityScanner()
        orchestrator = SecurityScannerOrchestrator(mapOf(ScannerProviderId.MOCK to mockScanner))
        notifier = VirusTotalNotifier(context)
        obbDelegate = InstallObbDelegate(app, scope)
    }

    @Test
    fun primaryConstructor_instantiatesCorrectly() {
        val delegate = InstallParseDelegate(
            application = app,
            scope = scope,
            securityScannerOrchestrator = orchestrator,
            virusTotalNotifier = notifier,
            obbDelegate = obbDelegate,
            onProfileMatched = {},
            onParseFailed = {},
            contentAccessor = contentAccessor,
        )

        assertNotNull(delegate)
        assertNull(delegate.pendingApkInfo.value)
    }

    @Test
    fun secondaryConstructor_instantiatesWithVirusDetecService() {
        val fakeService = VirusDetecService()
        val delegate = InstallParseDelegate(
            application = app,
            scope = scope,
            virusDetecService = fakeService,
            virusTotalNotifier = notifier,
            obbDelegate = obbDelegate,
            onProfileMatched = {},
            onParseFailed = {},
            contentAccessor = contentAccessor,
        )

        assertNotNull(delegate)
        assertNull(delegate.pendingApkInfo.value)
    }

    @Test
    fun dismissPendingInstall_clearsAllPendingInformation() {
        val delegate = InstallParseDelegate(
            application = app,
            scope = scope,
            securityScannerOrchestrator = orchestrator,
            virusTotalNotifier = notifier,
            obbDelegate = obbDelegate,
            onProfileMatched = {},
            contentAccessor = contentAccessor,
        )

        delegate.dismissPendingInstall()

        assertNull(delegate.pendingApkInfo.value)
        assertNull(delegate.pendingApkUris)
        assertNull(delegate.pendingFileName)
        assertNull(delegate.pendingOriginalUri)
    }

    @Test
    fun clearInProgressSecurityChecks_clearsProgressWithoutChangingCompletedVerdicts() {
        val scanning = ApkInfo(
            appName = "App",
            packageName = "app.test",
            versionName = "1",
            versionCode = 1,
            icon = null,
            minSdkVersion = 1,
            targetSdkVersion = 1,
            fileSizeBytes = 1,
            permissions = emptyList(),
            vtResult = VtResult(status = VtStatus.SCANNING),
            isScanningTrackers = true,
        )

        val skipped = scanning.clearInProgressSecurityChecks()

        assertNull(skipped.vtResult)
        assertFalse(skipped.isScanningTrackers)
        assertEquals(scanning.packageName, skipped.packageName)

        val clean = scanning.copy(vtResult = VtResult(status = VtStatus.CLEAN))
        assertEquals(clean.vtResult, clean.clearInProgressSecurityChecks().vtResult)
    }
}
