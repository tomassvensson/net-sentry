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
import androidx.compose.ui.res.stringResource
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
        val action = if (installed.firstInstallTime == installed.lastUpdateTime) R.string.upd_installed
            else R.string.upd_updated
        add(app.getString(action, version, installedAt))
        addAll(prefs.getString("history", "").orEmpty().lines().filter { it.isNotBlank() })
    }.distinctBy { it.substringAfterLast(" · ") }.take(6)
    var lastCheck by mutableStateOf(prefs.getString("lastCheck", null))
    var host by mutableStateOf(preferredHost(prefs.getString("host", null), BuildConfig.DEFAULT_UPDATE_HOST))
    var busy by mutableStateOf(false)
        private set
    var ready by mutableStateOf(false)
        private set
    var status by mutableStateOf(ui(R.string.upd_enable))
        private set

    init {
        prefs.edit().putString("history", installHistory.joinToString("\n")).apply()
        if (host.isNotEmpty()) checkNow(save = false)
    }

    fun forget() {
        prefs.edit().putString("host", "").apply()
        host = ""
        ready = false
        status = ui(R.string.upd_off)
        apk.delete()
    }

    fun checkNow(save: Boolean = true) {
        if (busy) return
        val address = host.trim()
        if (privateHost(address) == null) {
            status = ui(R.string.upd_enter_ip)
            return
        }
        if (save) prefs.edit().putString("host", address).apply()
        busy = true
        ready = false
        status = ui(R.string.upd_checking)
        viewModelScope.launch {
            try {
                val update = withContext(Dispatchers.IO) { fetch(address) }
                ready = update != null
                status = if (update == null) ui(R.string.upd_current) else ui(R.string.upd_ready, update)
            } catch (e: Exception) {
                status = when (e) {
                    is java.io.IOException -> ui(R.string.upd_unreachable, address)
                    is UserError -> e.text
                    else -> ui(R.string.upd_failed)
                }
            } finally {
                lastCheck = "${stamp(System.currentTimeMillis())} · ${status(app.resources)}"
                prefs.edit().putString("lastCheck", lastCheck).apply()
                busy = false
            }
        }
    }

    @Suppress("DEPRECATION")
    private fun fetch(address: String): String? {
        val cm = app.getSystemService(ConnectivityManager::class.java)
        val network = cm.activeNetwork ?: throw UserError(ui(R.string.net_none))
        val state = cm.status(network)
        if (state.blockers.isNotEmpty()) throw UserError { res -> state.report(res::getString) }
        val server = requireNotNull(privateHost(address))
        ensure(state.addresses.orEmpty().any { it.sameSubnet(server) }, R.string.upd_outside)
        fun read(path: String, limit: Long, output: java.io.OutputStream) {
            val url = URL("http://$address:8785/updates/$path")
            val conn = network.openConnection(url, Proxy.NO_PROXY) as HttpURLConnection
            try {
                conn.connectTimeout = 4000
                conn.readTimeout = 10000
                conn.instanceFollowRedirects = false
                conn.useCaches = false
                if (conn.responseCode != 200) throw UserError(ui(R.string.upd_feed, conn.responseCode))
                conn.inputStream.use { input ->
                    val buffer = ByteArray(65536)
                    var total = 0L
                    while (true) {
                        val n = input.read(buffer)
                        if (n < 0) break
                        total += n
                        ensure(total <= limit, R.string.upd_too_large)
                        output.write(buffer, 0, n)
                    }
                }
            } finally { conn.disconnect() }
        }
        val body = java.io.ByteArrayOutputStream()
        read("sha256", 128, body)
        val hash = body.toString("UTF-8").trim()
        ensure(hash.matches(Regex("[a-f0-9]{64}")), R.string.upd_bad_response)
        if (File(app.applicationInfo.sourceDir).digest() == hash) return null
        apk.parentFile!!.mkdirs()
        if (!apk.isFile || apk.digest() != hash) {
            apk.outputStream().use { read("NetSentry.apk", 128L * 1024 * 1024, it) }
            ensure(apk.digest() == hash, R.string.upd_changed)
        }
        val candidate = pm.getPackageArchiveInfo(apk.absolutePath, flags) ?: throw UserError(ui(R.string.upd_bad_apk))
        val trusted = installed.signingInfo?.apkContentsSigners?.toSet().orEmpty()
        ensure(candidate.packageName == installed.packageName && trusted.isNotEmpty() &&
            candidate.signingInfo?.apkContentsSigners?.toSet() == trusted, R.string.upd_signature)
        return if (candidate.longVersionCode > installed.longVersionCode)
            candidate.versionName ?: candidate.longVersionCode.toString() else null
    }

    fun install(context: Context) {
        if (!ready || busy) return
        try {
            if (!pm.canRequestPackageInstalls()) {
                status = ui(R.string.upd_allow)
                context.startActivity(Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, Uri.parse("package:${app.packageName}")))
                return
            }
            val uri = FileProvider.getUriForFile(context, "${app.packageName}.updates", apk)
            context.startActivity(Intent(Intent.ACTION_VIEW).setDataAndType(uri, "application/vnd.android.package-archive")
                .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION))
        } catch (_: RuntimeException) { status = ui(R.string.upd_installer_failed) }
    }
}

@Composable
fun UpdateButton(model: Updates) {
    val context = LocalContext.current
    var open by rememberSaveable { mutableStateOf(false) }
    TextButton(onClick = { open = true }) {
        Text(stringResource(if (model.ready) R.string.upd_install_button else R.string.upd_button))
    }
    if (open) AlertDialog(onDismissRequest = { open = false }, title = { Text("Net Sentry ${model.version}") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState())) {
                Text(stringResource(R.string.upd_running, model.version.orEmpty(), model.installedAt))
                Text(stringResource(R.string.upd_last_check, model.lastCheck ?: stringResource(R.string.upd_never)))
                model.installHistory.drop(1).forEach { Text(it) }
                Text(stringResource(R.string.upd_note))
                OutlinedTextField(value = model.host, onValueChange = { model.host = it.take(15) },
                    singleLine = true, enabled = !model.busy && !model.ready, label = { Text(stringResource(R.string.upd_ip)) })
                Text(model.status(context.resources))
                TextButton(enabled = !model.busy, onClick = model::forget) { Text(stringResource(R.string.upd_forget)) }
            }
        },
        confirmButton = {
            Button(enabled = !model.busy, onClick = {
                if (model.ready) model.install(context) else model.checkNow()
            }) { Text(stringResource(if (model.ready) R.string.upd_install else R.string.upd_save_check)) }
        },
        dismissButton = { TextButton(onClick = { open = false }) { Text(stringResource(R.string.close)) } })
}
