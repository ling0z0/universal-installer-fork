package app.pwhs.core.network

import java.io.EOFException
import java.io.FilterInputStream
import java.io.IOException
import java.io.InputStream

internal class ExactLengthInputStream(
    input: InputStream,
    private val expectedLength: Long,
) : FilterInputStream(input) {
    private var bytesRead = 0L
    private var endVerified = false

    init {
        require(expectedLength >= 0L) { "Expected stream length must be >= 0" }
    }

    override fun read(): Int {
        if (!hasRemaining()) return -1
        val value = super.read()
        if (value < 0) throw unexpectedEof()
        bytesRead++
        return value
    }

    override fun read(buffer: ByteArray, offset: Int, length: Int): Int {
        if (offset < 0 || length < 0 || length > buffer.size - offset) {
            throw IndexOutOfBoundsException()
        }
        if (length == 0) return 0
        if (!hasRemaining()) return -1

        val boundedLength = minOf(length.toLong(), expectedLength - bytesRead).toInt()
        val count = super.read(buffer, offset, boundedLength)
        if (count < 0) throw unexpectedEof()
        if (count == 0) {
            val value = super.read()
            if (value < 0) throw unexpectedEof()
            buffer[offset] = value.toByte()
            bytesRead++
            return 1
        }
        bytesRead += count
        return count
    }

    override fun skip(count: Long): Long {
        if (count <= 0L) return 0L
        val buffer = ByteArray(minOf(count, 8 * 1024L).toInt())
        var skipped = 0L
        while (skipped < count) {
            val read = read(buffer, 0, minOf(buffer.size.toLong(), count - skipped).toInt())
            if (read < 0) break
            skipped += read
        }
        return skipped
    }

    override fun markSupported(): Boolean = false

    override fun reset() {
        throw IOException("mark/reset not supported")
    }

    private fun hasRemaining(): Boolean {
        if (bytesRead < expectedLength) return true
        if (endVerified) return false
        if (super.read() != -1) {
            throw IOException("Stream exceeds declared length of $expectedLength bytes")
        }
        endVerified = true
        return false
    }

    private fun unexpectedEof() =
        EOFException("Stream ended after $bytesRead of $expectedLength declared bytes")
}
