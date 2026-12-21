package io.netsentry.mobile

import androidx.compose.foundation.layout.Column
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.res.stringResource
import kotlinx.coroutines.*
import java.net.HttpURLConnection
import java.net.URL
import java.util.Locale

data class Speed(val down: Double, val up: Double, val delayMillis: Long)

const val SPEED_SERVER = "https://speed.cloudflare.com"

fun megabits(bytes: Long, nanos: Long) = bytes * 8_000.0 / maxOf(1L, nanos)

/** Bounded in size and time. Upload sends zeros only. */
suspend fun measureSpeed(base: String, down: Int = 25_000_000, up: Int = 5_000_000): Speed {
    fun open(path: String) = (URL(base + path).openConnection() as HttpURLConnection).apply {
        connectTimeout = 5000
        readTimeout = 10000
        useCaches = false
    }
    val buffer = ByteArray(65536)
    suspend fun receive(bytes: Int): Pair<Long, Long> {
        val connection = open("/__down?bytes=$bytes")
        try {
            val start = System.nanoTime()
            check(connection.responseCode == 200)
            var total = 0L
            connection.inputStream.use { input ->
                while (System.nanoTime() - start < 10_000_000_000) {
                    currentCoroutineContext().ensureActive()
                    val n = input.read(buffer)
                    if (n < 0) break
                    total += n
                }
            }
            return total to System.nanoTime() - start
        } finally { connection.disconnect() }
    }
    val delay = receive(0).second / 1_000_000
    val (received, receiving) = receive(down)
    val connection = open("/__up")
    try {
        connection.requestMethod = "POST"
        connection.doOutput = true
        connection.setFixedLengthStreamingMode(up)
        connection.setRequestProperty("Content-Type", "application/octet-stream")
        val zeros = ByteArray(65536)
        val start = System.nanoTime()
        connection.outputStream.use { output ->
            var left = up
            while (left > 0) {
                currentCoroutineContext().ensureActive()
                val n = minOf(left, zeros.size)
                output.write(zeros, 0, n)
                left -= n
            }
        }
        check(connection.responseCode == 200)
        return Speed(megabits(received, receiving), megabits(up.toLong(), System.nanoTime() - start), delay)
    } finally { connection.disconnect() }
}

@Composable
fun SpeedDialog(close: () -> Unit) {
    val scope = rememberCoroutineScope()
    var job by remember { mutableStateOf<Job?>(null) }
    var result by remember { mutableStateOf<Speed?>(null) }
    var failed by remember { mutableStateOf(false) }
    AlertDialog(onDismissRequest = { job?.cancel(); close() }, title = { Text(stringResource(R.string.speed_title)) },
        text = {
            Column {
                Text(stringResource(R.string.speed_note))
                if (job != null) LinearProgressIndicator()
                if (failed) Text(stringResource(R.string.speed_failed), color = MaterialTheme.colorScheme.error)
                result?.let {
                    Text(stringResource(R.string.speed_result, String.format(Locale.getDefault(), "%.1f", it.down),
                        String.format(Locale.getDefault(), "%.1f", it.up), it.delayMillis),
                        style = MaterialTheme.typography.titleMedium)
                }
            }
        },
        confirmButton = {
            Button(enabled = job == null, onClick = {
                failed = false
                result = null
                job = scope.launch {
                    try {
                        result = withContext(Dispatchers.IO) { measureSpeed(SPEED_SERVER) }
                    } catch (e: CancellationException) {
                        throw e
                    } catch (_: Exception) {
                        failed = true
                    } finally { job = null }
                }
            }) { Text(stringResource(R.string.speed_start)) }
        },
        dismissButton = { TextButton(onClick = { job?.cancel(); close() }) { Text(stringResource(R.string.close)) } })
}
