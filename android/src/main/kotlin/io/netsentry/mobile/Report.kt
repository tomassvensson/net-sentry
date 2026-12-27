package io.netsentry.mobile

import androidx.core.content.edit
import android.app.ActivityManager
import android.app.Application
import android.app.ApplicationExitInfo
import android.content.Context
import android.content.Intent
import android.os.Build
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import java.io.File

/** Crash details stay in app-private storage until the user chooses to share them. */
object Crashes {
    private fun file(context: Context) = File(context.filesDir, "crash.txt")
    private fun prefs(context: Context) = context.getSharedPreferences("report", Context.MODE_PRIVATE)

    fun install(context: Context) {
        val previous = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { thread, error ->
            runCatching { file(context).writeText(scrub(error.stackTraceToString()).take(8000)) }
            previous?.uncaughtException(thread, error)
        }
    }

    /** The crash or freeze that has not been offered to the user yet. */
    fun pending(context: Context): String? {
        file(context).takeIf { it.isFile }?.let { return it.readText() }
        // Freezes and native crashes never reach the handler; Android records them.
        val seen = prefs(context).getLong("seen", 0)
        val exit = context.getSystemService(ActivityManager::class.java)
            .getHistoricalProcessExitReasons(context.packageName, 0, 5)
            .firstOrNull { it.timestamp > seen && (it.reason == ApplicationExitInfo.REASON_ANR ||
                it.reason == ApplicationExitInfo.REASON_CRASH_NATIVE) } ?: return null
        val kind = if (exit.reason == ApplicationExitInfo.REASON_ANR) "App not responding" else "Native crash"
        return scrub("$kind: ${exit.description.orEmpty()}")
    }

    fun dismiss(context: Context) {
        file(context).delete()
        prefs(context).edit { putLong("seen", System.currentTimeMillis()) }
    }
}

private val addresses = Regex(
    """\b(?:\d{1,3}\.){3}\d{1,3}\b|\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b|(?<![\w:.])(?=:{0,2}[0-9A-Fa-f])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\w:])""")

/** Removes IP and MAC addresses. Line numbers such as `File.kt:12` are not addresses. */
fun scrub(text: String) = addresses.replace(text, "[address]")

fun problemReport(version: String, android: String, model: String, description: String, crash: String?,
                  where: String? = null) =
    listOfNotNull("Net Sentry $version", "Android $android", model, where?.let { "Where: $it" },
        description.trim().takeIf { it.isNotEmpty() }?.let { "\nWhat I was doing:\n${scrub(it)}" },
        crash?.let { "\nError:\n$it" }).joinToString("\n")

class NetSentryApp : Application() {
    override fun onCreate() {
        super.onCreate()
        Crashes.install(this)
    }
}

@Composable
fun ReportDialog(version: String, crash: String?, where: String? = null, close: () -> Unit) {
    val context = LocalContext.current
    var description by rememberSaveable { mutableStateOf("") }
    val report = problemReport(version, Build.VERSION.RELEASE, "${Build.MANUFACTURER} ${Build.MODEL}", description, crash, where)
    AlertDialog(onDismissRequest = close, title = { Text(stringResource(R.string.report_title)) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState())) {
                Text(stringResource(R.string.report_note))
                OutlinedTextField(description, { description = it.take(1000) },
                    label = { Text(stringResource(R.string.report_what)) })
                Text(report, style = MaterialTheme.typography.bodySmall)
            }
        },
        confirmButton = {
            Button(onClick = {
                val send = Intent(Intent.ACTION_SEND).setType("text/plain")
                    .putExtra(Intent.EXTRA_SUBJECT, "Net Sentry $version").putExtra(Intent.EXTRA_TEXT, report)
                context.startActivity(Intent.createChooser(send, null))
                close()
            }) { Text(stringResource(R.string.report_share)) }
        },
        dismissButton = { TextButton(onClick = close) { Text(stringResource(R.string.cancel)) } })
}

/** Offers the report once after a crash or freeze. */
@Composable
fun CrashPrompt(version: String) {
    val context = LocalContext.current
    var crash by remember { mutableStateOf(Crashes.pending(context)) }
    var review by rememberSaveable { mutableStateOf(false) }
    val found = crash ?: return
    fun done() {
        Crashes.dismiss(context)
        crash = null
    }
    if (review) ReportDialog(version, found, close = ::done)
    else AlertDialog(onDismissRequest = ::done, title = { Text(stringResource(R.string.crash_title)) },
        text = { Text(stringResource(R.string.crash_text)) },
        confirmButton = { Button(onClick = { review = true }) { Text(stringResource(R.string.crash_review)) } },
        dismissButton = { TextButton(onClick = ::done) { Text(stringResource(R.string.crash_discard)) } })
}
