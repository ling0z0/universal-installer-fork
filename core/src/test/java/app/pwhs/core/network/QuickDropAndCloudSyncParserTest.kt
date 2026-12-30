package app.pwhs.core.network

import app.pwhs.core.network.sync.CloudSyncJsonParser
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Cloud Sync 解析回归测试。Quick Drop 已从产品中移除，只保留云端同步这一部分。
 */
class QuickDropAndCloudSyncParserTest {

    @Test
    fun parseCloudSyncResponses_allVariantsAndTimestampFormats() {
        val meta = CloudSyncJsonParser.parseVaultMeta(
            JSONObject(
                """
                {
                  "exists": true,
                  "revision": 7,
                  "payload_sha256": "sha_vault",
                  "payload_size_bytes": 42100,
                  "updated_at": "2026-12-05T11:00:00Z",
                  "updated_by_device_name": "Pixel 9 Pro",
                  "app_version": "2.2.0",
                  "tracked_apps_count": 14,
                  "profiles_count": 3
                }
                """.trimIndent()
            )
        )
        assertTrue(meta.exists)
        assertEquals("7", meta.revision)
        assertEquals(42100L, meta.payloadSizeBytes)
        assertEquals(14, meta.trackedAppsCount)
        assertEquals(3, meta.profilesCount)

        // VaultDownloadResponse with JSON object encrypted_envelope
        val dlObj = CloudSyncJsonParser.parseVaultDownload(
            JSONObject(
                """
                {
                  "revision": "8",
                  "encrypted_envelope": { "isEncrypted": true, "ciphertext": "YWJj" },
                  "payload_sha256": "sha_8"
                }
                """.trimIndent()
            )
        )
        assertEquals("8", dlObj.revision)
        assertTrue(dlObj.encryptedEnvelopeJson.contains("\"ciphertext\":\"YWJj\""))

        // PairingClaimResponse with ISO-8601 and epoch seconds
        val claimIso = CloudSyncJsonParser.parsePairingClaim(
            JSONObject(
                """
                {
                  "sync_token": "jwt_sync_1",
                  "expires_at": "2027-01-01T00:00:00Z",
                  "vault_id": "vault_99"
                }
                """.trimIndent()
            )
        )
        assertEquals("jwt_sync_1", claimIso.syncToken)
        assertTrue(claimIso.expiresAt > 1_700_000_000_000L)
        assertEquals("vault_99", claimIso.vaultId)

        val claimSec = CloudSyncJsonParser.parsePairingClaim(
            JSONObject("""{"sync_token":"jwt_2","expires_at":1800000000}""")
        )
        assertEquals(1_800_000_000_000L, claimSec.expiresAt)

        // Linked devices wrapped & unwrapped
        val wrappedDevices = CloudSyncJsonParser.parseLinkedDevicesBody(
            """{"devices":[{"link_id":"l1","device_name":"Shield TV","form_factor":"TV","last_sync_at":"2026-12-05T10:00:00Z"}]}"""
        )
        assertEquals(1, wrappedDevices.size)
        assertEquals("l1", wrappedDevices[0].linkId)
        assertEquals("TV", wrappedDevices[0].formFactor)

        val arrayDevices = CloudSyncJsonParser.parseLinkedDevicesBody(
            """[{"link_id":"l2","device_name":"FOSS Phone","form_factor":"PHONE"}]"""
        )
        assertEquals(1, arrayDevices.size)
        assertEquals("l2", arrayDevices[0].linkId)
        assertNotNull(CloudSyncJsonParser.parseVaultSave(JSONObject()))
    }

    @Test
    fun parseCloudSyncAccountSwitchConflictAndTransferPro() {
        val verifyResp = CloudSyncJsonParser.parseEmailOtpVerify(
            JSONObject(
                """
                {
                  "sync_token": "tok_b",
                  "link_id": "link_b",
                  "expires_at": 1799999999000,
                  "email": "bob.free@gmail.com",
                  "is_pro": false,
                  "account_has_pro": false,
                  "has_backup": true,
                  "pro_bound_to_other_account": true,
                  "pro_owner_masked_email": "a***e@gmail.com",
                  "can_transfer_pro": true
                }
                """.trimIndent()
            )
        )
        assertTrue(verifyResp.proBoundToOtherAccount)
        assertEquals("a***e@gmail.com", verifyResp.proOwnerMaskedEmail)
        assertTrue(verifyResp.canTransferPro)
        assertTrue(verifyResp.hasBackup)

        val metaResp = CloudSyncJsonParser.parseVaultMeta(
            JSONObject(
                """
                {
                  "exists": false,
                  "bound_email": "bob.free@gmail.com",
                  "pro_bound_to_other_account": true,
                  "pro_owner_masked_email": "a***e@gmail.com",
                  "can_transfer_pro": false
                }
                """.trimIndent()
            )
        )
        assertTrue(metaResp.proBoundToOtherAccount)
        assertEquals("a***e@gmail.com", metaResp.proOwnerMaskedEmail)
        assertFalse(metaResp.canTransferPro)

        val transferResp = CloudSyncJsonParser.parseTransferPro(
            JSONObject(
                """
                {
                  "success": true,
                  "transferred": true,
                  "email": "bob.free@gmail.com",
                  "is_pro": true,
                  "account_has_pro": true,
                  "pro_tier": "subscription",
                  "max_pro_devices": 3,
                  "active_pro_devices": 1,
                  "extra_device_slots": 0
                }
                """.trimIndent()
            )
        )
        assertTrue(transferResp.transferred)
        assertTrue(transferResp.isPro)
        assertTrue(transferResp.accountHasPro)
        assertEquals("subscription", transferResp.proTier)
        assertEquals(3, transferResp.maxProDevices)
        assertEquals(1, transferResp.activeProDevices)
    }
}
