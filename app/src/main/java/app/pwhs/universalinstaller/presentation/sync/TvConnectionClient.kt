package app.pwhs.universalinstaller.presentation.sync

import android.os.Build
import android.util.Patterns
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.net.HttpURLConnection
import java.net.URL

object TvConnectionClient {

    sealed interface Result {
        data class Connected(val target: String, val savedAddress: String) : Result
        data object InvalidInput : Result
        data object NotFound : Result
    }

    suspend fun connect(rawInput: String): Result = withContext(Dispatchers.IO) {
        val trimmed = rawInput.trim().removePrefix("http://").removePrefix("https://").trimEnd('/')
        val hostPart = trimmed.substringBefore("/").substringBefore("?")
        val resolvedIp = if (hostPart.length in 4..6 && hostPart.all { it.isLetter() }) {
            app.pwhs.core.receiver.IpEncoder.decode(
                hostPart,
                app.pwhs.core.receiver.LanAddress.siteLocalIpv4(),
            ) ?: hostPart
        } else hostPart
        val host: String
        val port: Int
        if (resolvedIp.contains(":")) {
            host = resolvedIp.substringBefore(":")
            port = resolvedIp.substringAfter(":").toIntOrNull() ?: 8787
        } else {
            host = resolvedIp
            port = 8787
        }

        if (host.isBlank() ||
            !(Patterns.IP_ADDRESS.matcher(host).matches() || host == "localhost" || host.endsWith(".local")) ||
            port !in 1..65535
        ) {
            return@withContext Result.InvalidInput
        }

        val ports = if (resolvedIp.contains(":")) {
            listOf(port) + listOf(8787, 8788, 8789, 8790, 8791, 8792).filter { it != port }
        } else {
            listOf(8787, 8788, 8789, 8790, 8791, 8792)
        }
        for (candidatePort in ports) {
            val connected = runCatching {
                val connection = URL("http://$host:$candidatePort/ping?connect=1")
                    .openConnection() as HttpURLConnection
                try {
                    connection.connectTimeout = 2500
                    connection.readTimeout = 2500
                    connection.setRequestProperty(
                        "User-Agent",
                        "${Build.MANUFACTURER} ${Build.MODEL} (Universal Installer App)",
                    )
                    val code = connection.responseCode
                    val body = if (code == HttpURLConnection.HTTP_OK) {
                        connection.inputStream.bufferedReader().use { it.readText().trim() }
                    } else ""
                    code == HttpURLConnection.HTTP_OK && (body == "pong" || body.isEmpty())
                } finally {
                    connection.disconnect()
                }
            }.getOrDefault(false)
            if (connected) {
                val address = if (resolvedIp.contains(":")) resolvedIp else "$host:$candidatePort"
                return@withContext Result.Connected("http://$host:$candidatePort/", address)
            }
        }
        Result.NotFound
    }

    suspend fun notifyDisconnect(target: String) = withContext(Dispatchers.IO) {
        runCatching {
            val parsed = android.net.Uri.parse(target)
            val host = parsed.host ?: return@runCatching
            val port = parsed.port.takeIf { it > 0 } ?: 8787
            val connection = URL("http://$host:$port/disconnect").openConnection() as HttpURLConnection
            try {
                connection.connectTimeout = 2000
                connection.readTimeout = 2000
                connection.responseCode
            } finally {
                connection.disconnect()
            }
        }
    }

    suspend fun isDisconnected(target: String): Boolean = withContext(Dispatchers.IO) {
        val parsed = runCatching { android.net.Uri.parse(target) }.getOrNull()
            ?: return@withContext false
        val host = parsed.host ?: return@withContext false
        val port = parsed.port.takeIf { it > 0 } ?: 8787
        runCatching {
            val connection = URL("http://$host:$port/ping").openConnection() as HttpURLConnection
            try {
                connection.connectTimeout = 3000
                connection.readTimeout = 3000
                connection.setRequestProperty(
                    "User-Agent",
                    "${Build.MANUFACTURER} ${Build.MODEL} (Universal Installer App)",
                )
                connection.responseCode == HttpURLConnection.HTTP_GONE
            } finally {
                connection.disconnect()
            }
        }.getOrDefault(false)
    }
}
