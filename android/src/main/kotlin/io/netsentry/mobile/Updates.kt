package io.netsentry.mobile

import android.app.Application
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.Uri
import android.provider.Settings
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.core.content.FileProvider
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.*
import java.io.File
import java.net.HttpURLConnection
import java.net.Proxy
import java.net.URL
import java.security.MessageDigest

private fun File.digest(): String {
    val digest = MessageDigest.getInstance("SHA-256")
    inputStream().buffered().use { input ->
        val buffer = ByteArray(65536)
        while (true) {
            val n = input.read(buffer)
            if (n < 0) break
            digest.update(buffer, 0, n)
        }
    }
    return digest.digest().joinToString("") { "%02x".format(it) }
}

// A stored empty string is an explicit opt-out. Only absent settings inherit the local build default.
fun preferredHost(saved: String?, local: String) = saved ?: local.takeIf { privateHost(it) != null }.orEmpty()

class Updates(private val app: Application) : AndroidViewModel(app) {
    private val prefs = app.getSharedPreferences("updates", Context.MODE_PRIVATE)
    private val apk = File(app.cacheDir, "updates/NetSentry.apk")
    private val pm = app.packageManager
    private val flags = PackageManager.GET_SIGNING_CERTIFICATES
    private val installed = pm.getPackageInfo(app.packageName, flags)
    val version = installed.versionName
    private fun stamp(time: Long) = java.text.DateFormat.getDateTimeInstance().format(java.util.Date(time))
    val installedAt = stamp(installed.lastUpdateTime)
    val installHistory = buildList {
        val action = if (installed.firstInstallTime == installed.lastUpdateTime) "Installed" else "Updated"
        add("$action to $version · $installedAt")
        addAll(prefs.getString("history", "").orEmpty().lines().filter { it.isNotBlank() })
    }.distinct().take(6)
    var lastCheck by mutableStateOf(prefs.getString("lastCheck", "No completed check yet."))
    var host by mutableStateOf(preferredHost(prefs.getString("host", null), BuildConfig.DEFAULT_UPDATE_HOST))
    var busy by mutableStateOf(false)
        private set
    var ready by mutableStateOf(false)
        private set
    var status by mutableStateOf("Enable app updates on your dashboard’s Android APK page.")
        private set

    init {
        prefs.edit().putString("history", installHistory.joinToString("\n")).apply()
        if (host.isNotEmpty()) checkNow(save = false)
    }

    fun forget() {
        prefs.edit().putString("host", "").apply()
        host = ""
        ready = false
        status = "Automatic checks off."
        apk.delete()
    }

    fun checkNow(save: Boolean = true) {
        if (busy) return
        val address = host.trim()
        if (privateHost(address) == null) {
            status = "Enter the dashboard’s private IPv4 address without a port."
            return
        }
        if (save) prefs.edit().putString("host", address).apply()
        busy = true
        ready = false
        status = "Checking the dashboard…"
        viewModelScope.launch {
            try {
                val update = withContext(Dispatchers.IO) { fetch(address) }
                ready = update != null
                status = if (update == null) "Up to date with this dashboard." else "Version $update verified and ready."
            } catch (e: Exception) {
                status = when (e) {
                    is java.io.IOException -> "Cannot reach $address. Check your home network and the dashboard update switch."
                    else -> e.message ?: "Could not verify the update."
                }
            } finally {
                lastCheck = "${stamp(System.currentTimeMillis())} · $status"
                prefs.edit().putString("lastCheck", lastCheck).apply()
                busy = false
            }
        }
    }

    @Suppress("DEPRECATION")
    private fun fetch(address: String): String? {
        val cm = app.getSystemService(ConnectivityManager::class.java)
        val network = cm.activeNetwork ?: error("No active network.")
        val state = cm.status(network)
        check(state.blockers.isEmpty()) { state.report() }
        val server = requireNotNull(privateHost(address))
        check(state.addresses.orEmpty().any { it.sameSubnet(server) }) {
            "Dashboard is outside the connected subnet."
        }
        fun read(path: String, limit: Long, output: java.io.OutputStream) {
            val url = URL("http://$address:8785/updates/$path")
            val conn = network.openConnection(url, Proxy.NO_PROXY) as HttpURLConnection
            try {
                conn.connectTimeout = 4000
                conn.readTimeout = 10000
                conn.instanceFollowRedirects = false
                conn.useCaches = false
                check(conn.responseCode == 200) { "Update feed unavailable (HTTP ${conn.responseCode})." }
                conn.inputStream.use { input ->
                    val buffer = ByteArray(65536)
                    var total = 0L
                    while (true) {
                        val n = input.read(buffer)
                        if (n < 0) break
                        total += n
                        check(total <= limit) { "Download too large." }
                        output.write(buffer, 0, n)
                    }
                }
            } finally { conn.disconnect() }
        }
        val body = java.io.ByteArrayOutputStream()
        read("sha256", 128, body)
        val hash = body.toString("UTF-8").trim()
        check(hash.matches(Regex("[a-f0-9]{64}"))) { "Invalid dashboard response." }
        if (File(app.applicationInfo.sourceDir).digest() == hash) return null
        apk.parentFile!!.mkdirs()
        if (!apk.isFile || apk.digest() != hash) {
            apk.outputStream().use { read("NetSentry.apk", 128L * 1024 * 1024, it) }
            check(apk.digest() == hash) { "Download changed. Check again." }
        }
        val candidate = pm.getPackageArchiveInfo(apk.absolutePath, flags) ?: error("Invalid APK.")
        val trusted = installed.signingInfo?.apkContentsSigners?.toSet().orEmpty()
        check(candidate.packageName == installed.packageName && trusted.isNotEmpty() &&
            candidate.signingInfo?.apkContentsSigners?.toSet() == trusted) { "Package or signing certificate mismatch." }
        return if (candidate.longVersionCode > installed.longVersionCode)
            candidate.versionName ?: candidate.longVersionCode.toString() else null
    }

    fun install(context: Context) {
        if (!ready || busy) return
        try {
            if (!pm.canRequestPackageInstalls()) {
                status = "Allow installs from Net Sentry, return here and tap Install again."
                context.startActivity(Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, Uri.parse("package:${app.packageName}")))
                return
            }
            val uri = FileProvider.getUriForFile(context, "${app.packageName}.updates", apk)
            context.startActivity(Intent(Intent.ACTION_VIEW).setDataAndType(uri, "application/vnd.android.package-archive")
                .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION))
        } catch (_: RuntimeException) { status = "Could not open Android installer. Check permissions and retry." }
    }
}

@Composable
fun UpdateButton(model: Updates) {
    val context = LocalContext.current
    var open by rememberSaveable { mutableStateOf(false) }
    TextButton(onClick = { open = true }) { Text(if (model.ready) "Install update" else "Updates") }
    if (open) AlertDialog(onDismissRequest = { open = false }, title = { Text("Net Sentry ${model.version}") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState())) {
                Text("Running ${model.version} · installed ${model.installedAt}")
                Text("Last check · ${model.lastCheck}")
                model.installHistory.drop(1).forEach { Text(it) }
                Text("Save your dashboard IP to check on launch over local HTTP. Use a trusted network.")
                OutlinedTextField(value = model.host, onValueChange = { model.host = it.take(15) },
                    singleLine = true, enabled = !model.busy && !model.ready, label = { Text("Dashboard IPv4") })
                Text(model.status)
                TextButton(enabled = !model.busy, onClick = model::forget) { Text("Forget dashboard") }
            }
        },
        confirmButton = {
            Button(enabled = !model.busy, onClick = {
                if (model.ready) model.install(context) else model.checkNow()
            }) { Text(if (model.ready) "Install" else "Save & check") }
        },
        dismissButton = { TextButton(onClick = { open = false }) { Text("Close") } })
}
