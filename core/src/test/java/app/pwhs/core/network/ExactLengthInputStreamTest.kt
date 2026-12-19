package app.pwhs.core.network

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.fail
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.EOFException
import java.io.IOException

class ExactLengthInputStreamTest {
    @Test
    fun exactLengthStream_readsAllBytesAndThenEnds() {
        val expected = "base-and-split-apks".toByteArray()
        val stream = ExactLengthInputStream(ByteArrayInputStream(expected), expected.size.toLong())

        assertArrayEquals(expected, stream.readBytes())
        assertEquals(-1, stream.read())
    }

    @Test
    fun shorterStream_throwsInsteadOfReportingSuccessfulEof() {
        val stream = ExactLengthInputStream(ByteArrayInputStream(byteArrayOf(1, 2)), 3L)

        try {
            stream.readBytes()
            fail("Expected an early EOF to fail")
        } catch (_: EOFException) {
        }
    }

    @Test
    fun longerStream_throwsInsteadOfSilentlyTruncating() {
        val stream = ExactLengthInputStream(ByteArrayInputStream(byteArrayOf(1, 2, 3)), 2L)

        try {
            stream.readBytes()
            fail("Expected bytes beyond the declared length to fail")
        } catch (_: IOException) {
        }
    }
}
