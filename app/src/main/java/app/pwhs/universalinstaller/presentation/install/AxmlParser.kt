package app.pwhs.universalinstaller.presentation.install

/**
 * Minimal reader for Android's compiled (binary) XML — enough to walk `AndroidManifest.xml`
 * without aapt, PackageManager or a temporary file.
 *
 * Only the chunk types a manifest actually contains are handled: the string pool, the resource map
 * and start-element records. Attribute values are resolved the way the platform does it — by
 * resource id when the map provides one, by attribute name otherwise — because a manifest written by
 * an obfuscating packer may drop the name while keeping the id.
 */
internal object AxmlParser {

    data class Attr(
        val name: String,
        val resId: Int,
        val dataType: Int,
        val data: Int,
        val raw: String?,
    )

    data class Element(val name: String, val attrs: List<Attr>)

    class Document(val strings: List<String>, val elements: List<Element>) {

        /** Resolves a string attribute: literal if present, else a string-pool reference. */
        fun attrString(element: Element, resId: Int, name: String): String? {
            val attr = attr(element, resId, name) ?: return null
            attr.raw?.let { if (it.isNotEmpty()) return it }
            return if (attr.dataType == TYPE_STRING) strings.getOrNull(attr.data) else null
        }

        /** Resolves an integer attribute, including values that were stored as strings. */
        fun attrInt(element: Element, resId: Int, name: String): Int? {
            val attr = attr(element, resId, name) ?: return null
            return when (attr.dataType) {
                TYPE_INT_DEC, TYPE_INT_HEX, TYPE_INT_BOOLEAN -> attr.data
                TYPE_STRING -> attr.raw?.toIntOrNull()
                    ?: strings.getOrNull(attr.data)?.toIntOrNull()
                else -> attr.raw?.toIntOrNull()
            }
        }

        private fun attr(element: Element, resId: Int, name: String): Attr? =
            (if (resId != 0) element.attrs.firstOrNull { it.resId == resId } else null)
                ?: element.attrs.firstOrNull { it.name == name }
    }

    private const val RES_XML_TYPE = 0x0003
    private const val RES_STRING_POOL_TYPE = 0x0001
    private const val RES_XML_RESOURCE_MAP_TYPE = 0x0180
    private const val RES_XML_START_ELEMENT_TYPE = 0x0102

    private const val TYPE_STRING = 0x03
    private const val TYPE_INT_DEC = 0x10
    private const val TYPE_INT_HEX = 0x11
    private const val TYPE_INT_BOOLEAN = 0x12

    private const val UTF8_FLAG = 0x100

    fun parse(bytes: ByteArray): Document? {
        if (bytes.size < 8 || u16(bytes, 0) != RES_XML_TYPE) return null
        var p = u16(bytes, 2)
        var strings: List<String> = emptyList()
        var resourceIds = IntArray(0)
        val elements = ArrayList<Element>()

        while (p + 8 <= bytes.size) {
            val type = u16(bytes, p)
            val size = u32(bytes, p + 4).toInt()
            if (size <= 0 || p + size > bytes.size) break
            when (type) {
                RES_STRING_POOL_TYPE -> strings = parseStringPool(bytes, p)
                RES_XML_RESOURCE_MAP_TYPE -> resourceIds = parseIntArray(bytes, p, size)
                RES_XML_START_ELEMENT_TYPE ->
                    parseStartElement(bytes, p, strings, resourceIds)?.let { elements += it }
            }
            p += size
        }

        if (elements.isEmpty()) return null
        return Document(strings, elements)
    }

    private fun parseStringPool(b: ByteArray, chunk: Int): List<String> {
        val headerSize = u16(b, chunk + 2)
        val count = u32(b, chunk + 8).toInt()
        if (count <= 0 || count > 200_000) return emptyList()
        val flags = u32(b, chunk + 16).toInt()
        val stringsStart = chunk + u32(b, chunk + 20).toInt()
        val utf8 = (flags and UTF8_FLAG) != 0
        val out = ArrayList<String>(minOf(count, 4096))
        for (i in 0 until count) {
            val offsetPos = chunk + headerSize + i * 4
            if (offsetPos + 4 > b.size) break
            val at = stringsStart + u32(b, offsetPos).toInt()
            out += if (utf8) readUtf8(b, at) else readUtf16(b, at)
        }
        return out
    }

    private fun readUtf8(b: ByteArray, at: Int): String {
        var p = at
        if (p >= b.size) return ""
        var len = b[p].toInt() and 0xFF
        p++
        if (len and 0x80 != 0) {
            if (p >= b.size) return ""
            len = ((len and 0x7F) shl 8) or (b[p].toInt() and 0xFF)
            p++
        }
        val end = (p + len).coerceAtMost(b.size)
        return String(b, p, end - p, Charsets.UTF_8)
    }

    private fun readUtf16(b: ByteArray, at: Int): String {
        var p = at
        if (p + 2 > b.size) return ""
        var len = u16(b, p)
        p += 2
        if (len and 0x8000 != 0) {
            if (p + 2 > b.size) return ""
            len = ((len and 0x7FFF) shl 16) or u16(b, p)
            p += 2
        }
        val end = (p + len * 2).coerceAtMost(b.size)
        return String(b, p, end - p, Charsets.UTF_16LE)
    }

    private fun parseIntArray(b: ByteArray, chunk: Int, size: Int): IntArray {
        val count = (size - 8) / 4
        if (count <= 0) return IntArray(0)
        val out = IntArray(count)
        for (i in 0 until count) out[i] = u32(b, chunk + 8 + i * 4).toInt()
        return out
    }

    private fun parseStartElement(
        b: ByteArray,
        chunk: Int,
        strings: List<String>,
        resourceIds: IntArray,
    ): Element? {
        val body = chunk + 8
        if (body + 28 > b.size) return null
        val nameIndex = u32(b, body + 12).toInt()
        val attrStart = u16(b, body + 16)
        val attrSize = u16(b, body + 18)
        val attrCount = u16(b, body + 20)
        if (attrSize < 20) return null

        val attrs = ArrayList<Attr>(attrCount)
        var p = body + attrStart
        for (i in 0 until attrCount) {
            if (p + attrSize > b.size) break
            val attrNameIndex = u32(b, p + 4).toInt()
            val rawIndex = u32(b, p + 8).toInt()
            val dataType = b[p + 15].toInt() and 0xFF
            val data = u32(b, p + 16).toInt()
            attrs += Attr(
                name = strings.getOrElse(attrNameIndex) { "" },
                resId = if (attrNameIndex in resourceIds.indices) resourceIds[attrNameIndex] else 0,
                dataType = dataType,
                data = data,
                raw = if (rawIndex >= 0) strings.getOrNull(rawIndex) else null,
            )
            p += attrSize
        }

        return Element(strings.getOrElse(nameIndex) { "" }, attrs)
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
}