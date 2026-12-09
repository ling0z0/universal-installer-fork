package app.pwhs.universalinstaller.util

import timber.log.Timber
import java.io.File
import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate

/**
 * Reads the first signing certificate's SHA-256 from an on-disk APK without PackageManager.
 *
 * Covers:
 * - JAR / v1 (META-INF)
 * - APK Signature Scheme v2 (block id 0x7109871a) — what most modern APKs use
 *
 * Does not fully verify the signature; it only extracts the certificate bytes for display / trust UI.
 */
object ApkCertSha256 {

    private const val EOCD_SIG = 0x06054b50
    private val APK_SIG_MAGIC = "APK Sig Block 42".toByteArray(Charsets.UTF_8)
    private const val V2_ID = 0x7109871a

    fun fromFile(apk: File): String {
        if (!apk.exists() || !apk.canRead() || apk.length() < 32L) return ""
        return runCatching {
            fromV2SigningBlock(apk).ifBlank { fromV1MetaInf(apk) }
        }.onFailure {
            Timber.w(it, "ApkCertSha256 failed for %s", apk.absolutePath)
        }.getOrDefault("")
    }

    private fun fromV1MetaInf(apk: File): String {
        java.util.zip.ZipFile(apk).use { zip ->
            val entry = zip.entries().asSequence().firstOrNull { e ->
                val n = e.name
                n.startsWith("META-INF/", ignoreCase = true) &&
                    (n.endsWith(".RSA", ignoreCase = true) ||
                        n.endsWith(".DSA", ignoreCase = true) ||
                        n.endsWith(".EC", ignoreCase = true))
            } ?: return ""
            val bytes = zip.getInputStream(entry).use { it.readBytes() }
            val factory = CertificateFactory.getInstance("X.509")
            val cert = factory.generateCertificates(java.io.ByteArrayInputStream(bytes))
                .filterIsInstance<X509Certificate>()
                .firstOrNull()
                ?: return ""
            return sha256Hex(cert.encoded)
        }
    }

    private fun fromV2SigningBlock(apk: File): String {
        RandomAccessFile(apk, "r").use { raf ->
            val eocd = findEocd(raf) ?: return ""
            val cdOffset = eocd.cdOffset
            if (cdOffset < 32) return ""
            // Signing block ends immediately before central directory.
            raf.seek(cdOffset - 16L)
            val magic = ByteArray(16)
            raf.readFully(magic)
            if (!magic.contentEquals(APK_SIG_MAGIC)) return ""

            raf.seek(cdOffset - 24L)
            val sizeOfBlockLo = readUInt64LE(raf)
            // size field is uint64 but values fit in int for normal APKs
            if (sizeOfBlockLo !in 32L..(apk.length())) return ""
            val blockStart = cdOffset - sizeOfBlockLo - 8L
            if (blockStart < 0L) return ""
            raf.seek(blockStart)
            val sizeAtStart = readUInt64LE(raf)
            if (sizeAtStart != sizeOfBlockLo) return ""

            val pairsLen = sizeOfBlockLo - 24L // exclude leading size (8) already consumed... wait
            // Layout: size_of_block (8) | pairs (size_of_block - 24) | size_of_block (8) | magic (16)
            // We already read size at start; remaining pairs length = size_of_block - 24
            val pairsBytes = (sizeOfBlockLo - 24L).toInt().coerceAtLeast(0)
            if (pairsBytes <= 0 || pairsBytes > 64 * 1024 * 1024) return ""
            val pairs = ByteArray(pairsBytes)
            raf.readFully(pairs)
            return parseV2Pairs(pairs)
        }
    }

    private fun parseV2Pairs(pairs: ByteArray): String {
        val buf = ByteBuffer.wrap(pairs).order(ByteOrder.LITTLE_ENDIAN)
        while (buf.remaining() >= 8) {
            val len = buf.long
            if (len < 4L || len > buf.remaining()) break
            val id = buf.int
            val valueLen = (len - 4L).toInt()
            if (valueLen < 0 || valueLen > buf.remaining()) break
            val value = ByteArray(valueLen)
            buf.get(value)
            if (id == V2_ID) {
                val cert = firstCertFromV2Block(value) ?: continue
                return sha256Hex(cert)
            }
        }
        return ""
    }

    /**
     * v2 signature scheme block:
     * length-prefixed sequence of signer:
     *   signed data (length-prefixed):
     *     digests, certificates (length-prefixed sequence of length-prefixed certs), ...
     */
    private fun firstCertFromV2Block(block: ByteArray): ByteArray? {
        val buf = ByteBuffer.wrap(block).order(ByteOrder.LITTLE_ENDIAN)
        if (buf.remaining() < 4) return null
        val signersLen = buf.int
        if (signersLen <= 0 || signersLen > buf.remaining()) return null
        val signersEnd = buf.position() + signersLen
        // first signer
        if (buf.remaining() < 4) return null
        val signerLen = buf.int
        if (signerLen <= 0 || signerLen > buf.remaining()) return null
        val signerEnd = buf.position() + signerLen
        // signed-data
        if (buf.remaining() < 4) return null
        val signedDataLen = buf.int
        if (signedDataLen <= 0 || signedDataLen > buf.remaining()) return null
        val signedData = ByteArray(signedDataLen)
        buf.get(signedData)
        return firstCertFromSignedData(signedData).also {
            // ignore rest of signer
            buf.position(signerEnd.coerceAtMost(buf.limit()))
        }
    }

    private fun firstCertFromSignedData(signedData: ByteArray): ByteArray? {
        val buf = ByteBuffer.wrap(signedData).order(ByteOrder.LITTLE_ENDIAN)
        // digests length-prefixed
        if (buf.remaining() < 4) return null
        val digestsLen = buf.int
        if (digestsLen < 0 || digestsLen > buf.remaining()) return null
        buf.position(buf.position() + digestsLen)
        // certificates length-prefixed sequence
        if (buf.remaining() < 4) return null
        val certsLen = buf.int
        if (certsLen <= 0 || certsLen > buf.remaining()) return null
        val certsEnd = buf.position() + certsLen
        if (buf.remaining() < 4) return null
        val certLen = buf.int
        if (certLen <= 0 || certLen > buf.remaining()) return null
        val cert = ByteArray(certLen)
        buf.get(cert)
        // sanity: X.509 SEQUENCE tag
        if (cert.isEmpty() || cert[0] != 0x30.toByte()) return null
        return cert
    }

    private data class Eocd(val cdOffset: Long)

    private fun findEocd(raf: RandomAccessFile): Eocd? {
        val len = raf.length()
        val maxComment = 0xFFFF
        val searchStart = (len - 22L - maxComment).coerceAtLeast(0L)
        var pos = len - 22L
        while (pos >= searchStart) {
            raf.seek(pos)
            val b0 = raf.read() and 0xff
            val b1 = raf.read() and 0xff
            val b2 = raf.read() and 0xff
            val b3 = raf.read() and 0xff
            val magic = b0 or (b1 shl 8) or (b2 shl 16) or (b3 shl 24)
            if (magic == EOCD_SIG) {
                raf.seek(pos + 16)
                val cdOffset = readUInt32LE(raf).toLong() and 0xffffffffL
                return Eocd(cdOffset)
            }
            pos--
        }
        return null
    }

    private fun readUInt32LE(raf: RandomAccessFile): Int {
        val b0 = raf.read() and 0xff
        val b1 = raf.read() and 0xff
        val b2 = raf.read() and 0xff
        val b3 = raf.read() and 0xff
        return b0 or (b1 shl 8) or (b2 shl 16) or (b3 shl 24)
    }

    private fun readUInt64LE(raf: RandomAccessFile): Long {
        val lo = readUInt32LE(raf).toLong() and 0xffffffffL
        val hi = readUInt32LE(raf).toLong() and 0xffffffffL
        return lo or (hi shl 32)
    }

    private fun sha256Hex(bytes: ByteArray): String {
        val d = MessageDigest.getInstance("SHA-256").digest(bytes)
        return d.joinToString("") { "%02x".format(it) }
    }
}
