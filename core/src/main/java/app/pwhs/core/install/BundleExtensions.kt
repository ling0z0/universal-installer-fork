package app.pwhs.core.install

import java.util.Locale

/** Archive extensions that hold a split package rather than a single APK. */
val BUNDLE_EXTS = setOf("apks", "xapk", "apkm", "apk+", "zip")

fun String.isBundleFileName(): Boolean =
    substringAfterLast('.', "").lowercase() in BUNDLE_EXTS

/**
 * Picks the real base APK out of a bundle's entry names.
 *
 * The old rule was "exact `base.apk` → name contains `base` → first entry". On bundletool output
 * (`.apks`) that picked `splits/base-af.apk` — an Afghan **language config split**, written first
 * in alphabetical order — so every icon scan looked inside a split that holds no resources.
 *
 * Here config splits (dpi / abi / language) are excluded explicitly, `base-master` wins over the
 * rest and the highest variant suffix is preferred (`base-master_3.apk` = the modern minSdk one).
 */
internal object BaseEntryPicker {

    private val CONFIG_TOKENS = setOf(
        "ldpi", "mdpi", "tvdpi", "hdpi", "xhdpi", "xxhdpi", "xxxhdpi", "nodpi", "anydpi",
        "armeabi", "armeabi_v7a", "arm64_v8a", "x86", "x86_64", "mips", "mips64",
    )

    private val VARIANT_SUFFIX = Regex("_\\d+$")

    /** `af`, `pt-BR`, `zh_TW`, … — bundletool names language splits `base-<locale>`. */
    private val LANGUAGE = Regex("^[a-z]{2,3}([-_][a-z]{2,4})?$")

    fun isConfigSplit(name: String): Boolean {
        val leaf = name.substringAfterLast('/').substringBeforeLast('.').lowercase(Locale.US)
        // bundletool 写 `base-<token>`，APKMirror 写 `split_config.<token>`，两种都要认。
        val raw = leaf.substringAfter("config.", "").ifEmpty { leaf.substringAfter('-', "") }
        val token = raw.replace(VARIANT_SUFFIX, "")
        if (token.isEmpty()) return false
        if (token in CONFIG_TOKENS) return true
        return LANGUAGE.matches(token)
    }

    private fun masterRank(name: String): Int = VARIANT_SUFFIX
        .find(name.substringAfterLast('/').substringBeforeLast('.'))
        ?.value?.drop(1)?.toIntOrNull() ?: -1

    fun pick(names: List<String>): String? {
        val apks = names.filter { it.lowercase(Locale.US).endsWith(".apk") }
        if (apks.isEmpty()) return null
        apks.firstOrNull { it.substringAfterLast('/').equals("base.apk", ignoreCase = true) }
            ?.let { return it }
        apks.filter {
            val leaf = it.substringAfterLast('/').substringBeforeLast('.').lowercase(Locale.US)
            leaf == "base-master" || leaf.startsWith("base-master_")
        }.maxByOrNull { masterRank(it) }?.let { return it }
        apks.firstOrNull { it.contains("base", ignoreCase = true) && !isConfigSplit(it) }
            ?.let { return it }
        return apks.firstOrNull { !isConfigSplit(it) }
    }
}
