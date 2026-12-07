package app.pwhs.universalinstaller.presentation.install.util

import android.content.ContentResolver
import android.content.Context
import android.net.Uri
import android.widget.Toast
import app.pwhs.universalinstaller.R
import app.pwhs.universalinstaller.presentation.install.RestrictedRootFiles
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import timber.log.Timber
import java.io.File

/**
 * App-layer source deletion. The shared `core` helper only knows `File.delete()`, SAF documents
 * and MediaStore — none of which can remove a file under another app's `Android/data`, and the
 * `core` module deliberately has no libsu on its classpath. The privileged fallback therefore
 * lives here, in the module that already ships root support.
 */
object SourceFileDeleter {

    fun deleteSourceFile(context: Context, uri: Uri): Boolean {
        val realSource = AppCacheManager.resolveOriginalSourceForStaged(uri)
        if (realSource != null) {
            // Remove our staged cache copy, then delete the user's real external APK file.
            app.pwhs.core.util.SourceFileDeleter.deleteSourceFile(context, uri)
            val deleted = deleteOriginal(context, realSource)
            if (deleted) {
                AppCacheManager.forgetStagedSource(uri)
            }
            Timber.d("Deleted staged=$uri, realSource=$realSource, success=$deleted")
            return deleted
        }
        return deleteOriginal(context, uri)
    }

    /**
     * Core deletion first, then a uid-0 removal for paths this app cannot unlink. The root helper
     * verifies with `test -e`, so a policy-blocked `rm` is reported as a failure rather than being
     * mistaken for success because `rm -f` exits 0.
     */
    private fun deleteOriginal(context: Context, uri: Uri): Boolean {
        if (app.pwhs.core.util.SourceFileDeleter.deleteSourceFile(context, uri)) return true
        val path = uri.takeIf { it.scheme == ContentResolver.SCHEME_FILE }?.path
            ?: app.pwhs.core.util.SourceFileDeleter.resolveFilePathFromUri(context, uri)
            ?: return false
        val gone = RestrictedRootFiles.deleteAll(listOf(path)).isNotEmpty()
        if (gone) Timber.i("Removed restricted source through root: %s", path)
        return gone
    }

    suspend fun deleteSourceFileAndWarn(context: Context, uri: Uri) {
        val fileSize = resolveUriFileSize(context, uri)
        if (deleteSourceFile(context, uri)) {
            Timber.d("Deleted source file: $uri")
            app.pwhs.universalinstaller.domain.stats.UserStatsTracker.recordSourceFileDeleted(context, fileSize)
            return
        }
        withContext(Dispatchers.Main) {
            Toast.makeText(
                context,
                context.getString(R.string.install_delete_source_failed),
                Toast.LENGTH_LONG,
            ).show()
        }
    }

    private fun resolveUriFileSize(context: Context, uri: Uri): Long = runCatching {
        when (uri.scheme) {
            ContentResolver.SCHEME_FILE -> uri.path?.let { File(it).length() } ?: 0L
            ContentResolver.SCHEME_CONTENT ->
                androidx.documentfile.provider.DocumentFile.fromSingleUri(context, uri)?.length() ?: 0L
            else -> 0L
        }
    }.getOrDefault(0L)
}
