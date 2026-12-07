package app.pwhs.universalinstaller.presentation.install

import android.content.res.XmlResourceParser
import org.xmlpull.v1.XmlPullParser
import timber.log.Timber

/**
 * Parses compiled XML with the platform's own reader instead of a hand-written one.
 *
 * `android.content.res.XmlBlock(byte[])` turns the raw `AndroidManifest.xml` bytes into an
 * [XmlResourceParser], which is what the framework and InstallerX-Revived both use. Attributes come
 * back already coerced to strings and their resource ids are still available, so the extraction code
 * in [RootApkParser] stays the same.
 *
 * This is `@hide` API; [app.pwhs.universalinstaller.App] already installs a hidden-API exemption for
 * the whole process, so reflection works. If a ROM ever refuses it, the call returns null and
 * [RootApkParser] falls back to [AxmlParser] — that is why both exist.
 */
internal object XmlBlockParser {

    /** [AxmlParser.Attr] only distinguishes string values; XmlBlock already gives us coerced text. */
    private const val TYPE_STRING = 0x03

    fun parse(bytes: ByteArray): AxmlParser.Document? = runCatching {
        val blockClass = Class.forName("android.content.res.XmlBlock")
        val constructor = blockClass.getDeclaredConstructor(ByteArray::class.java)
            .apply { isAccessible = true }
        val newParser = blockClass.getDeclaredMethod("newParser")
            .apply { isAccessible = true }

        val block = constructor.newInstance(bytes)
        try {
            val parser = newParser.invoke(block) as XmlResourceParser
            try {
                read(parser)
            } finally {
                runCatching { parser.close() }
            }
        } finally {
            runCatching { (block as? AutoCloseable)?.close() }
        }
    }.onFailure {
        Timber.w(it, "XmlBlock parsing unavailable, falling back to the binary XML parser")
    }.getOrNull()

    private fun read(parser: XmlResourceParser): AxmlParser.Document {
        val elements = ArrayList<AxmlParser.Element>()
        // Attribute values double as the pool the Auto/Wear markers are scanned for.
        val strings = LinkedHashSet<String>()

        var event = parser.eventType
        while (event != XmlPullParser.END_DOCUMENT) {
            if (event == XmlPullParser.START_TAG) {
                val count = parser.attributeCount
                val attrs = ArrayList<AxmlParser.Attr>(count)
                for (i in 0 until count) {
                    val name = parser.getAttributeName(i) ?: ""
                    val raw = runCatching { parser.getAttributeValue(i) }.getOrNull()
                    val resId = runCatching { parser.getAttributeNameResource(i) }.getOrDefault(0)
                    if (!raw.isNullOrEmpty()) strings += raw
                    attrs += AxmlParser.Attr(name, resId, TYPE_STRING, 0, raw)
                }
                elements += AxmlParser.Element(parser.name ?: "", attrs)
            } else if (event == XmlPullParser.TEXT) {
                parser.text?.takeIf { it.isNotBlank() }?.let { strings += it }
            }
            event = parser.next()
        }
        return AxmlParser.Document(strings.toList(), elements)
    }
}