package app.pwhs.universalinstaller.presentation.sync

import java.io.ByteArrayInputStream
import java.io.IOException
import java.util.zip.CRC32
import java.util.zip.ZipInputStream
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class InstalledApkPayloadTest {

    @Test
    fun storedZipLengthMatchesPipeOutputAndContainsAllApkEntries() {
        val base = "base-apk-bytes".toByteArray()
        val split = "split-apk-bytes".toByteArray()
        val entries = listOf(entry("base.apk", base), entry("split_config.x86.apk", split))

        val archive = InstalledApkPayload.openStoredZip(entries).use { it.readBytes() }

        assertEquals(InstalledApkPayload.storedZipLength(entries), archive.size.toLong())
        ZipInputStream(ByteArrayInputStream(archive)).use { zip ->
            assertEquals("base.apk", zip.nextEntry.name)
            assertTrue(zip.readBytes().contentEquals(base))
            assertEquals("split_config.x86.apk", zip.nextEntry.name)
            assertTrue(zip.readBytes().contentEquals(split))
        }
    }

    @Test
    fun pipeReportsProducerFailureInsteadOfReturningSuccessfulTruncatedArchive() {
        val entry = InstalledApkPayload.Entry(
            name = "base.apk",
            size = 1,
            crc = 0,
            openStream = { throw IOException("source read failed") },
        )

        assertThrows(IOException::class.java) {
            InstalledApkPayload.openStoredZip(listOf(entry)).use { it.readBytes() }
        }
    }

    private fun entry(name: String, bytes: ByteArray): InstalledApkPayload.Entry {
        val crc = CRC32().apply { update(bytes) }.value
        return InstalledApkPayload.Entry(
            name = name,
            size = bytes.size.toLong(),
            crc = crc,
            openStream = { ByteArrayInputStream(bytes) },
        )
    }
}
