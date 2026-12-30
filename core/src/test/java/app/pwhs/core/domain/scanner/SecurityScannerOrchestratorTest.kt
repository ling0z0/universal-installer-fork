package app.pwhs.core.domain.scanner

import android.content.Context
import android.net.createTestUri
import app.pwhs.core.domain.scanner.impl.MockSecurityScanner
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 引擎收敛为 VirusTotal 之后，编排器只认一个云端引擎：
 * 没有主/备切换、没有自动回退，离线静态检查作为 Completed 结果的增强项保留。
 */
class SecurityScannerOrchestratorTest {

    private class FakePreferences(
        var scanningDisabled: Boolean = false,
        var offlineChecks: Boolean = false,
    ) : SecurityPreferencesDataSource {
        override suspend fun isScanningDisabled(context: Context): Boolean = scanningDisabled
        override suspend fun isOfflineChecksEnabled(context: Context): Boolean = offlineChecks
    }

    private val context = FakeContext()
    private val fakeUri = createTestUri("content://app.pwhs/test.apk")
    private val metadata = ScanApkMetadata(sha256 = "test_sha256_123", appName = "TestApp")

    private fun virusTotalScanner(
        verdict: ScannerVerdict = ScannerVerdict.SAFE,
        configured: Boolean = true,
        error: ScanError? = null,
    ) = MockSecurityScanner(
        simulatedVerdict = verdict,
        simulatedError = error,
        configured = configured,
        providerId = ScannerProviderId.VIRUSTOTAL,
    )

    private fun orchestrator(
        vararg scanners: ApkSecurityScanner,
        prefs: FakePreferences = FakePreferences(),
    ) = SecurityScannerOrchestrator(
        scanners = scanners.associateBy { it.providerId },
        preferencesDataSource = prefs,
    )

    @Test
    fun scan_configuredVirusTotal_emitsStepsAndCompletes() = runBlocking {
        val scanner = virusTotalScanner()
        val steps = orchestrator(scanner).scan(context, fakeUri, "test.apk", metadata).toList()

        assertEquals(1, scanner.scanCallCount)
        assertTrue(steps.first() is ScanStep.Hashing)
        assertTrue(steps.last() is ScanStep.Completed)
        val completed = steps.last() as ScanStep.Completed
        assertEquals(ScannerVerdict.SAFE, completed.result.verdict)
        assertEquals(ScannerProviderId.VIRUSTOTAL, completed.result.providerId)
    }

    @Test
    fun scan_withoutVirusTotalScanner_emitsNoApiKeyFailure() = runBlocking {
        val steps = orchestrator(MockSecurityScanner()).scan(context, fakeUri, "test.apk", metadata).toList()

        assertEquals(1, steps.size)
        val failed = steps.last() as ScanStep.Failed
        assertTrue(failed.error is ScanError.NoApiKey)
        assertEquals(ScannerProviderId.VIRUSTOTAL, failed.error.provider)
    }

    @Test
    fun scan_virusTotalNotConfigured_emitsNoApiKeyFailure() = runBlocking {
        val scanner = virusTotalScanner(configured = false)
        val steps = orchestrator(scanner).scan(context, fakeUri, "test.apk", metadata).toList()

        assertEquals(0, scanner.scanCallCount)
        val failed = steps.last() as ScanStep.Failed
        assertTrue(failed.error is ScanError.NoApiKey)
        assertEquals(ScannerProviderId.VIRUSTOTAL, failed.error.provider)
    }

    @Test
    fun scan_whenScanningDisabled_emitsNothing() = runBlocking {
        val scanner = virusTotalScanner()
        val steps = orchestrator(scanner, prefs = FakePreferences(scanningDisabled = true))
            .scan(context, fakeUri, "test.apk", metadata)
            .toList()

        assertTrue(steps.isEmpty())
        assertEquals(0, scanner.scanCallCount)
    }

    @Test
    fun scan_scannerError_isPropagatedWithoutFallback() = runBlocking {
        val scanner = virusTotalScanner(
            error = ScanError.RateLimited(ScannerProviderId.VIRUSTOTAL, retryAfterSeconds = 60),
        )
        val steps = orchestrator(scanner).scan(context, fakeUri, "test.apk", metadata).toList()

        assertEquals(1, scanner.scanCallCount)
        assertTrue(steps.none { it is ScanStep.FallbackTriggered })
        val failed = steps.last() as ScanStep.Failed
        assertTrue(failed.error is ScanError.RateLimited)
    }

    @Test
    fun scan_offlineChecksEnabled_mergesOfflineFindings() = runBlocking {
        val cloud = virusTotalScanner()
        val offlineResult = SecurityScanResult(
            providerId = ScannerProviderId.OFFLINE_STATIC,
            sha256 = "test_sha256_123",
            verdict = ScannerVerdict.RISKWARE,
            riskScore = 15,
            findings = listOf(
                ScannerFinding(
                    scanner = "offline_static",
                    ruleId = "TRACKER_ADMOB",
                    title = "Embedded ad tracker",
                    description = "Google AdMob tracker found in DEX",
                    severity = ScannerSeverity.LOW,
                ),
            ),
        )
        val offline = MockSecurityScanner(
            providerId = ScannerProviderId.OFFLINE_STATIC,
            cachedResult = offlineResult,
        )

        val steps = orchestrator(cloud, offline, prefs = FakePreferences(offlineChecks = true))
            .scan(context, fakeUri, "test.apk", metadata)
            .toList()

        val completed = steps.last() as ScanStep.Completed
        assertEquals(ScannerProviderId.VIRUSTOTAL, completed.result.providerId)
        assertEquals(ScannerVerdict.RISKWARE, completed.result.verdict)
        assertEquals(2, completed.result.findings.size)
    }

    @Test
    fun scan_offlineChecksDisabled_keepsCloudResultOnly() = runBlocking {
        val cloud = virusTotalScanner()
        val offline = MockSecurityScanner(
            providerId = ScannerProviderId.OFFLINE_STATIC,
            cachedResult = SecurityScanResult(
                providerId = ScannerProviderId.OFFLINE_STATIC,
                sha256 = "test_sha256_123",
                verdict = ScannerVerdict.RISKWARE,
            ),
        )

        val steps = orchestrator(cloud, offline).scan(context, fakeUri, "test.apk", metadata).toList()

        val completed = steps.last() as ScanStep.Completed
        assertEquals(ScannerVerdict.SAFE, completed.result.verdict)
        assertEquals(1, completed.result.findings.size)
        assertEquals(0, offline.lookupCallCount)
    }

    @Test
    fun lookupHash_withVirusTotal_returnsScannerResult() = runBlocking {
        val cached = SecurityScanResult(
            providerId = ScannerProviderId.VIRUSTOTAL,
            sha256 = "test_sha256_123",
            verdict = ScannerVerdict.SAFE,
            harmlessCount = 70,
            totalEngines = 70,
        )
        val scanner = MockSecurityScanner(
            providerId = ScannerProviderId.VIRUSTOTAL,
            cachedResult = cached,
        )

        val result = orchestrator(scanner).lookupHash(context, "test_sha256_123", metadata)

        assertTrue(result.isSuccess)
        assertNotNull(result.getOrNull())
        assertEquals(ScannerVerdict.SAFE, result.getOrNull()?.verdict)
        assertEquals(1, scanner.lookupCallCount)
    }

    @Test
    fun lookupHash_withoutVirusTotal_returnsFailure() = runBlocking {
        val result = orchestrator(MockSecurityScanner()).lookupHash(context, "test_sha256_123", metadata)

        assertTrue(result.isFailure)
        assertTrue(result.exceptionOrNull() is SecurityScannerOrchestrator.NoConfiguredScannerException)
    }

    @Test
    fun lookupHash_whenScanningDisabled_returnsNullSuccess() = runBlocking {
        val scanner = virusTotalScanner()
        val result = orchestrator(scanner, prefs = FakePreferences(scanningDisabled = true))
            .lookupHash(context, "test_sha256_123", metadata)

        assertTrue(result.isSuccess)
        assertEquals(null, result.getOrNull())
        assertEquals(0, scanner.lookupCallCount)
    }

    @Test
    fun engineQueries_areFixedToVirusTotal() = runBlocking {
        val orchestrator = orchestrator(virusTotalScanner(), MockSecurityScanner())

        assertEquals(ScannerProviderId.VIRUSTOTAL, orchestrator.getActivePrimaryScanner(context))
        assertEquals(ScannerProviderId.VIRUSTOTAL, orchestrator.getActiveBackupScanner(context))
        assertFalse(orchestrator.isAutoFallbackEnabled(context))
        assertEquals(2, orchestrator.getAvailableScanners().size)
    }
}
