package app.pwhs.core.util

import android.content.Context
import android.content.ContextWrapper
import android.net.createTestUri
import java.io.ByteArrayInputStream
import java.nio.channels.FileChannel
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Test

class ApkUploadSourceTest {

    @Test
    fun probe_whenChannelsAreDisabled_usesStreamWithoutOpeningChannel() {
        val accessor = RecordingAccessor()
        val source = ApkUploadSource.probe(
            accessor = accessor,
            context = ContextWrapper(null),
            uri = createTestUri(),
            tag = "test",
            allowChannel = false,
        )

        assertNotNull(source)
        assertFalse(source?.viaChannel ?: true)
        assertEquals(0, accessor.channelOpenCount)
        assertEquals(1, accessor.streamOpenCount)
    }

    private class RecordingAccessor : ApkContentAccessor {
        var channelOpenCount = 0
        var streamOpenCount = 0

        override fun sha256(context: Context, uri: android.net.Uri): ApkHashResult? = null

        override fun openStream(context: Context, uri: android.net.Uri, preferPath: String?) =
            ByteArrayInputStream(byteArrayOf(1, 2, 3)).also { streamOpenCount++ }

        override fun openChannel(context: Context, uri: android.net.Uri, preferPath: String?): FileChannel? {
            channelOpenCount++
            return null
        }

        override fun length(context: Context, uri: android.net.Uri, preferPath: String?) = 3L
    }
}
