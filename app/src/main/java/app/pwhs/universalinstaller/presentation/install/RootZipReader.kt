package app.pwhs.universalinstaller.presentation.install

import timber.log.Timber
import java.io.ByteArrayInputStream
import java.util.zip.InflaterInputStream

/**
 * Reads slices of a root-only file through [RootShellSession], so a package in `Android/data` can be
 * inspected without copying it anywhere. Every byte comes back over the shell's stdout; nothing is
 * written to disk.
 *
 * Only what a zip reader needs is implemented: the end-of-central-directory record (including the
 * zip64 variants), the central directory, and per-entry data. Decompression happens in memory with
 * the JDK inflater, so no native tool (`unzip`, `aapt`) has to exist on the device.
 *
 * All calls go through one shell process; the caller owns its lifetime.
 */
internal object RootZipReader {

    /** The central directory is read in one shot; anything past this is almost certainly junk. */
    private const val MAX_CENTRAL_DIR = 16 * 1024 * 1024

    /** Cap on a single decompressed entry (manifest, cert, icon); never read a whole APK here. */
    private const val MAX_ENTRY = 8 * 1024 * 1024

    private const val EOCD_SIG = 0x06054b50L
    private const val ZIP64_LOCATOR_SIG = 0x07064b50L
    private const val ZIP64_EOCD_SIG = 0x06064b50L
    private const val CENTRAL_SIG = 0x02014b50L
    private const val LOCAL_SIG = 0x04034b50L

    private const val EOCD_MIN = 22
    private const val EOCD_MAX_SEARCH = 65536

    data class Entry(
        val name: String,
        val method: Int,
        val compressedSize: Long,
        val size: Long,
        val localHeaderOffset: Long,
    )

    fun sizeOf(session: RootShellSession, path: String): Long =
        session.line("stat -c %s ${shq(path)} 2>/dev/null")?.toLongOrNull() ?: -1L

    /** Tail of the file, used to locate the EOCD record. */
    fun readTail(session: RootShellSession, path: String, length: Int): ByteArray? {
        val size = sizeOf(session, path)
        if (size <= 0L) return null
        val start = (size - length).coerceAtLeast(0L)
        return readRange(session, path, start, size - start)
    }

    /**
     * `offset` is 0-based; `tail -c +N` is 1-based, hence the +1. `head` closes the pipe as soon as
     * it has enough, which stops `tail` from streaming the rest of a multi-GB file.
     */
    fun readRange(
        session: RootShellSession,
        path: String,
        offset: Long,
        length: Long,
    ): ByteArray? {
        if (length <= 0L) return ByteArray(0)
        // Callers cap their own reads; this only stops a caller asking for the whole file.
        val capped = length.coerceAtMost(MAX_CENTRAL_DIR.toLong())
        val command = "tail -c +${offset + 1} ${shq(path)} 2>/dev/null | head -c $capped"
        return session.bytes(command, capped.toInt())
    }

    fun entries(session: RootShellSession, path: String): List<Entry>? {
        val size = sizeOf(session, path)
        if (size < EOCD_MIN) return null
        val tailLen = minOf(size, EOCD_MAX_SEARCH.toLong()).toInt()
        val tail = readTail(session, path, tailLen) ?: return null
        val tailOffset = size - tail.size

        val eocdInTail = findSignatureBackwards(tail, EOCD_SIG)
        if (eocdInTail < 0) {
            Timber.w("No EOCD in the last %d bytes of %s", tail.size, path)
            return null
        }

        var entryCount = u16(tail, eocdInTail + 10).toLong()
        var cdSize = u32(tail, eocdInTail + 12)
        var cdOffset = u32(tail, eocdInTail + 16)

        if (entryCount == 0xFFFFL || cdSize == 0xFFFFFFFFL || cdOffset == 0xFFFFFFFFL) {
            val zip64 = readZip64End(session, tail, path) ?: return null
            entryCount = zip64.first
            cdSize = zip64.second
            cdOffset = zip64.third
        }

        if (cdSize <= 0L || cdSize > MAX_CENTRAL_DIR) {
            Timber.w("Unreasonable central directory size %d in %s", cdSize, path)
            return null
        }
        val cd = readRange(session, path, cdOffset, cdSize) ?: return null
        val out = ArrayList<Entry>(entryCount.toInt().coerceIn(1, 4096))
        var p = 0
        while (p + 46 <= cd.size) {
            if (u32(cd, p) != CENTRAL_SIG) break
            val method = u16(cd, p + 10)
            var compressed = u32(cd, p + 20)
            var uncompressed = u32(cd, p + 24)
            val nameLen = u16(cd, p + 28)
            val extraLen = u16(cd, p + 30)
            val commentLen = u16(cd, p + 32)
            var localOffset = u32(cd, p + 42)
            val nameBytes = cd.copyOfRange(p + 46, (p + 46 + nameLen).coerceAtMost(cd.size))
            val name = String(nameBytes, Charsets.UTF_8)

            if (compressed == 0xFFFFFFFFL || uncompressed == 0xFFFFFFFFL || localOffset == 0xFFFFFFFFL) {
                val extraStart = p + 46 + nameLen
                val extraEnd = (extraStart + extraLen).coerceAtMost(cd.size)
                val fixed = readZip64Extra(cd, extraStart, extraEnd, uncompressed, compressed, localOffset)
                uncompressed = fixed.first
                compressed = fixed.second
                localOffset = fixed.third
            }

            out += Entry(name, method, compressed, uncompressed, localOffset)
            p += 46 + nameLen + extraLen + commentLen
        }
        if (out.isEmpty()) {
            Timber.w("Central directory of %s produced no entries", path)
            return null
        }
        return out
    }

    /** Reads and inflates one entry, following its local header for the real data offset. */
    fun readEntry(session: RootShellSession, path: String, entry: Entry): ByteArray? {
        if (entry.size > MAX_ENTRY) {
            Timber.w("Entry %s is %d bytes, above the %d cap", entry.name, entry.size, MAX_ENTRY)
            return null
        }
        val header = readRange(session, path, entry.localHeaderOffset, 30) ?: return null
        if (header.size < 30 || u32(header, 0) != LOCAL_SIG) return null
        val nameLen = u16(header, 26)
        val extraLen = u16(header, 28)
        val dataOffset = entry.localHeaderOffset + 30 + nameLen + extraLen
        val raw = readRange(session, path, dataOffset, entry.compressedSize) ?: return null
        if (raw.size.toLong() < entry.compressedSize) {
            Timber.w("Short read for %s: %d of %d", entry.name, raw.size, entry.compressedSize)
            return null
        }
        return when (entry.method) {
            0 -> raw
            8 -> runCatching {
                InflaterInputStream(ByteArrayInputStream(raw)).use { it.readBytes() }
            }.onFailure { Timber.w(it, "Inflate failed for %s", entry.name) }.getOrNull()
            else -> {
                Timber.w("Unsupported compression %d for %s", entry.method, entry.name)
                null
            }
        }
    }

    fun findEntry(entries: List<Entry>, name: String): Entry? =
        entries.firstOrNull { it.name == name }

    // ---- zip64 ----

    private fun readZip64End(
        session: RootShellSession,
        tail: ByteArray,
        path: String,
    ): Triple<Long, Long, Long>? {
        val locator = findSignatureBackwards(tail, ZIP64_LOCATOR_SIG)
        if (locator < 0) {
            Timber.w("EOCD claims zip64 but no locator was found in %s", path)
            return null
        }
        val recordOffset = u64(tail, locator + 8)
        val record = readRange(session, path, recordOffset, 56) ?: return null
        if (record.size < 56 || u32(record, 0) != ZIP64_EOCD_SIG) return null
        return Triple(u64(record, 32), u64(record, 40), u64(record, 48))
    }

    private fun readZip64Extra(
        b: ByteArray,
        start: Int,
        end: Int,
        uncompressed: Long,
        compressed: Long,
        localOffset: Long,
    ): Triple<Long, Long, Long> {
        var p = start
        var u = uncompressed
        var c = compressed
        var o = localOffset
        while (p + 4 <= end) {
            val id = u16(b, p)
            val len = u16(b, p + 2)
            var q = p + 4
            val limit = (q + len).coerceAtMost(end)
            if (id == 0x0001) {
                if (u == 0xFFFFFFFFL && q + 8 <= limit) { u = u64(b, q); q += 8 }
                if (c == 0xFFFFFFFFL && q + 8 <= limit) { c = u64(b, q); q += 8 }
                if (o == 0xFFFFFFFFL && q + 8 <= limit) { o = u64(b, q) }
                break
            }
            p += 4 + len
        }
        return Triple(u, c, o)
    }

    // ---- primitives ----

    private fun findSignatureBackwards(b: ByteArray, signature: Long): Int {
        for (i in b.size - 4 downTo 0) {
            if (u32(b, i) == signature) return i
        }
        return -1
    }

    private fun u16(b: ByteArray, p: Int): Int {
        if (p + 2 > b.size) return 0
        return (b[p].toInt() and 0xFF) or ((b[p + 1].toInt() and 0xFF) shl 8)
    }

    private fun u32(b: ByteArray, p: Int): Long {
        if (p + 4 > b.size) return 0L
        return (b[p].toLong() and 0xFF) or
            ((b[p + 1].toLong() and 0xFF) shl 8) or
            ((b[p + 2].toLong() and 0xFF) shl 16) or
            ((b[p + 3].toLong() and 0xFF) shl 24)
    }

    private fun u64(b: ByteArray, p: Int): Long = u32(b, p) or (u32(b, p + 4) shl 32)

    private fun shq(value: String): String = "'" + value.replace("'", "'\\''") + "'"
}