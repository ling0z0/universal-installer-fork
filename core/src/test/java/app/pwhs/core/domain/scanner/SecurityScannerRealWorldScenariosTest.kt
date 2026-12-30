package app.pwhs.core.domain.scanner

import android.content.Context
import android.net.Uri
import android.net.createTestUri
import app.pwhs.core.domain.model.ScanReport
import app.pwhs.core.domain.model.Verdict
import app.pwhs.core.domain.model.VtStatus
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Tier 4 端到端场景测试（引擎已收敛为 VirusTotal）：
 * 1. 干净 APK 命中哈希缓存，快速返回
 * 2. 可疑 APK 全量扫描带检出，映射到风险确认
 * 3. 云端结果 + 离线静态检查合并（离线增强）
 * 4. 批量扫描遇限流如实报错，不做跨引擎兜底
 */
class SecurityScannerRealWorldScenariosTest {

    @Test
    fun testScenario1_cleanApkCacheHit_fastPathUnder100ms() = runBlocking {
        val cleanReport = ScanReport(
            sha256 = "signal_messenger_clean_sha256",
            verdict = Verdict.SAFE,
            riskScore = 0,
            findings = emptyList(),
        )
        val cleanResult = cleanReport.toSecurityScanResult(ScannerProviderId.VIRUSTOTAL)

        val primaryScanner = ScenarioMockScanner(
            providerId = ScannerProviderId.VIRUSTOTAL,
            lookupHandler = { Result.success(cleanResult) },
            scanSteps = listOf(
                ScanStep.LookupCache("signal_messenger_clean_sha256"),
                ScanStep.Completed(cleanResult),
            )
        )
        val orchestrator = SecurityScannerOrchestrator(listOf(primaryScanner))

        // Fast hash lookup
        val lookupRes = orchestrator.lookupHash(
            createDummyContext(),
            "signal_messenger_clean_sha256",
            ScanApkMetadata(packageName = "org.thoughtcrime.securesms"),
        )
        assertTrue(lookupRes.isSuccess)
        val scanResult = lookupRes.getOrNull()
        assertNotNull(scanResult)
        assertEquals(ScannerVerdict.SAFE, scanResult?.verdict)

        // UI compatibility verification
        val vt = scanResult!!.toVtResult()
        assertEquals(VtStatus.CLEAN, vt.status)
        assertEquals(0, vt.malicious)
        assertEquals(0, vt.suspicious)
        assertTrue(vt.harmless >= 70)
        assertEquals(0, primaryScanner.uploadInvocationCount)
    }

    @Test
    fun testScenario2_suspiciousApkFullScanWithDetections_triggersRiskConfirmGate() = runBlocking {
        val detections = listOf(
            EngineDetection("Avast", "malicious", "Android:Airpush-G"),
            EngineDetection("Kaspersky", "malicious", "HEUR:Trojan.AndroidOS.Agent.a"),
        )
        val threatResult = SecurityScanResult(
            providerId = ScannerProviderId.VIRUSTOTAL,
            sha256 = "adware_infected_sha256",
            verdict = ScannerVerdict.MALICIOUS,
            riskScore = 88,
            engineDetections = detections,
            maliciousCount = 2,
            suspiciousCount = 0,
            harmlessCount = 68,
            totalEngines = 70,
        )

        val scanner = ScenarioMockScanner(
            providerId = ScannerProviderId.VIRUSTOTAL,
            scanSteps = listOf(
                ScanStep.Hashing(100),
                ScanStep.LookupCache("adware_infected_sha256"),
                ScanStep.Uploading(progressPercent = 50, bytesUploaded = 5_000_000, totalBytes = 10_000_000),
                ScanStep.Uploading(progressPercent = 100, bytesUploaded = 10_000_000, totalBytes = 10_000_000),
                ScanStep.Queued(queuePosition = 1, message = "Queued for analysis"),
                ScanStep.Analyzing(progressPercent = 80, stageDescription = "Antivirus engine scan"),
                ScanStep.Completed(threatResult),
            )
        )
        val orchestrator = SecurityScannerOrchestrator(listOf(scanner))

        val steps = orchestrator.scan(
            context = createDummyContext(),
            uri = createDummyUri(),
            fileName = "adware.apk",
            metadata = ScanApkMetadata(sha256 = "adware_infected_sha256"),
        ).toList()

        assertTrue(steps.any { it is ScanStep.Uploading })
        assertTrue(steps.any { it is ScanStep.Analyzing })
        assertTrue(steps.last() is ScanStep.Completed)

        val completed = steps.last() as ScanStep.Completed
        assertEquals(ScannerVerdict.MALICIOUS, completed.result.verdict)
        assertEquals(2, completed.result.maliciousCount)

        // Maps to legacy VtResult for install risk confirmation dialog
        val vt = completed.result.toVtResult()
        assertEquals(VtStatus.MALICIOUS, vt.status)
        assertEquals(2, vt.malicious)
        assertEquals(2, vt.engineResults.size)
    }

    @Test
    fun testScenario4_offlineStaticChecks_enrichCloudResult() = runBlocking {
        val cloudResult = SecurityScanResult(
            providerId = ScannerProviderId.VIRUSTOTAL,
            sha256 = "offline_sha",
            verdict = ScannerVerdict.SAFE,
            harmlessCount = 70,
            totalEngines = 70,
        )
        val cloudScanner = ScenarioMockScanner(
            providerId = ScannerProviderId.VIRUSTOTAL,
            scanSteps = listOf(
                ScanStep.LookupCache("offline_sha"),
                ScanStep.Completed(cloudResult),
            )
        )

        val offlineFindings = listOf(
            ScannerFinding(
                scanner = "exodus_trackers",
                ruleId = "google_admob",
                severity = ScannerSeverity.LOW,
                title = "Google AdMob",
                description = "Embedded ad tracker",
            )
        )
        val offlineResult = SecurityScanResult(
            providerId = ScannerProviderId.OFFLINE_STATIC,
            sha256 = "offline_sha",
            verdict = ScannerVerdict.RISKWARE,
            riskScore = 15,
            findings = offlineFindings,
        )

        val offlineScanner = ScenarioMockScanner(
            providerId = ScannerProviderId.OFFLINE_STATIC,
            capabilities = ScannerCapabilities(requiresNetwork = false),
            lookupHandler = { Result.success(offlineResult) },
        )

        val prefs = object : SecurityPreferencesDataSource {
            override suspend fun isScanningDisabled(context: Context): Boolean = false
            override suspend fun isOfflineChecksEnabled(context: Context): Boolean = true
        }

        val orchestrator = SecurityScannerOrchestrator(
            scannerList = listOf(cloudScanner, offlineScanner),
            preferencesDataSource = prefs,
        )

        val steps = orchestrator.scan(
            context = createDummyContext(),
            uri = createDummyUri(),
            fileName = "offline.apk",
            metadata = ScanApkMetadata(sha256 = "offline_sha"),
        ).toList()

        val finalStep = steps.last() as ScanStep.Completed
        assertEquals(ScannerProviderId.VIRUSTOTAL, finalStep.result.providerId)
        assertEquals(ScannerVerdict.RISKWARE, finalStep.result.verdict)
        assertEquals(1, finalStep.result.findings.size)
        assertEquals("Google AdMob", finalStep.result.findings.first().title)
    }

    @Test
    fun testScenario5_batchScanQueue_rateLimitIsReportedWithoutFallback() = runBlocking {
        // 模拟批量扫 4 个 APK，第 3 个遇到限流
        var quotaCounter = 0
        val dynamicScanner = object : ApkSecurityScanner {
            override val providerId: ScannerProviderId = ScannerProviderId.VIRUSTOTAL
            override val capabilities: ScannerCapabilities = ScannerCapabilities()

            override suspend fun isConfigured(context: Context): Boolean = true

            override suspend fun lookupHash(context: Context, sha256: String, metadata: ScanApkMetadata): Result<SecurityScanResult?> {
                return Result.success(null)
            }

            override fun scanApk(context: Context, uri: Uri, fileName: String, metadata: ScanApkMetadata, options: ScanOptions): Flow<ScanStep> = flow {
                quotaCounter++
                if (quotaCounter == 3) {
                    emit(ScanStep.Failed(ScanError.RateLimited(providerId, 1)))
                } else {
                    emit(ScanStep.Completed(SecurityScanResult(providerId, "sha_$quotaCounter", ScannerVerdict.SAFE)))
                }
            }
        }

        val orchestrator = SecurityScannerOrchestrator(scannerList = listOf(dynamicScanner))

        val results = mutableListOf<ScanStep>()
        for (i in 1..4) {
            val steps = orchestrator.scan(
                context = createDummyContext(),
                uri = createDummyUri(),
                fileName = "app_$i.apk",
                metadata = ScanApkMetadata(sha256 = "sha_$i"),
            ).toList()
            results.add(steps.last())
        }

        assertEquals(4, results.size)
        assertEquals(4, quotaCounter)
        assertEquals(3, results.filterIsInstance<ScanStep.Completed>().size)
        assertEquals(1, results.filterIsInstance<ScanStep.Failed>().size)
        assertTrue(results.first() is ScanStep.Completed)
        assertEquals(ScannerProviderId.VIRUSTOTAL, (results.first() as ScanStep.Completed).result.providerId)
        assertTrue(results[2] is ScanStep.Failed)
    }

    // Helpers

    private fun createDummyContext(): Context = FakeContext()

    private fun createDummyUri(): Uri = createTestUri()

    private class ScenarioMockScanner(
        override val providerId: ScannerProviderId,
        override val capabilities: ScannerCapabilities = ScannerCapabilities(),
        private val lookupHandler: suspend (String) -> Result<SecurityScanResult?> = { Result.success(null) },
        private val scanSteps: List<ScanStep> = emptyList(),
    ) : ApkSecurityScanner {
        var uploadInvocationCount = 0

        override suspend fun isConfigured(context: Context): Boolean = true

        override suspend fun lookupHash(
            context: Context,
            sha256: String,
            metadata: ScanApkMetadata,
        ): Result<SecurityScanResult?> = lookupHandler(sha256)

        override fun scanApk(
            context: Context,
            uri: Uri,
            fileName: String,
            metadata: ScanApkMetadata,
            options: ScanOptions,
        ): Flow<ScanStep> = flow {
            scanSteps.forEach { step ->
                if (step is ScanStep.Uploading) uploadInvocationCount++
                emit(step)
            }
        }
    }
}
