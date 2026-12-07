package app.pwhs.universalinstaller.presentation.install

import timber.log.Timber
import java.io.Closeable
import java.io.InputStream
import java.io.OutputStream

/**
 * One `su -c sh` process shared by every range read of a single parse.
 *
 * Reading a package out of `Android/data` needs half a dozen separate reads (size, tail, central
 * directory, manifest, certificate, icon). Forking `su` once per read costs 6 root handshakes per
 * package; a persistent shell pays for one and then just writes commands into its stdin.
 *
 * The protocol is length-prefixed on purpose: a line command returns one line of text, a binary
 * command must emit exactly the number of bytes the caller asked for. No in-band markers, so binary
 * payloads can contain anything. A short read means the shell died or the command failed mid-stream,
 * and the pipe is out of frame from then on — [broken] latches that, and the caller falls back to a
 * metadata-only entry rather than reading garbage.
 */
internal class RootShellSession private constructor(private val process: Process) : Closeable {

    companion object {
        fun open(): RootShellSession? = try {
            RootShellSession(ProcessBuilder("su", "-c", "sh").start())
        } catch (t: Throwable) {
            Timber.w(t, "Could not start a root shell session")
            null
        }
    }

    private val input: OutputStream = process.outputStream
    private val output: InputStream = process.inputStream

    @Volatile
    private var broken = false

    fun isUsable(): Boolean = !broken && isProcessAlive()

    /**
     * `Process.isAlive()` is API 26 while this module's minSdk is 24, so lint flags it as a fatal
     * NewApi in the release build. `exitValue()` has been available since API 1: it throws while the
     * process is still running and returns its exit code once it has died.
     */
    private fun isProcessAlive(): Boolean = try {
        process.exitValue()
        false
    } catch (_: IllegalThreadStateException) {
        true
    }

    /** Runs [command] and returns its first output line, trimmed. Null if the shell is gone. */
    fun line(command: String): String? {
        if (!isUsable()) return null
        return try {
            send(command)
            val sb = StringBuilder()
            var result: String? = null
            var done = false
            while (!done) {
                val b = output.read()
                if (b < 0) {
                    broken = true
                    return null
                }
                if (b == '\n'.code) {
                    result = sb.toString().trim()
                    done = true
                } else {
                    sb.append(b.toChar())
                }
            }
            result
        } catch (t: Throwable) {
            broken = true
            Timber.w(t, "Root shell line failed: %s", command)
            null
        }
    }

    /** Runs [command], which must emit exactly [length] bytes. Null if it emitted anything else. */
    fun bytes(command: String, length: Int): ByteArray? {
        if (length <= 0) return ByteArray(0)
        if (!isUsable()) return null
        return try {
            send(command)
            val buffer = ByteArray(length)
            var read = 0
            while (read < length) {
                val n = output.read(buffer, read, length - read)
                if (n <= 0) break
                read += n
            }
            if (read != length) {
                broken = true
                Timber.w("Root shell short read: %d of %d bytes for %s", read, length, command)
                null
            } else {
                buffer
            }
        } catch (t: Throwable) {
            broken = true
            Timber.w(t, "Root shell binary read failed: %s", command)
            null
        }
    }

    private fun send(command: String) {
        input.write(command.toByteArray(Charsets.UTF_8))
        input.write('\n'.code)
        input.flush()
    }

    override fun close() {
        runCatching { input.close() }
        runCatching { output.close() }
        runCatching { process.destroy() }
    }
}