package io.netsentry.mobile

import androidx.activity.compose.LocalActivity
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import androidx.compose.foundation.*
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.*
import java.net.InetAddress

private fun profiles(c: Context) = c.getSharedPreferences("inventories", Context.MODE_PRIVATE)
private fun profile(c: Context) = profiles(c).getString("active", "Default") ?: "Default"
fun inventoryFile(c: Context): String {
    val name = profile(c)
    return if (name == "Default") "sentry.db" else "profile-$name.db"
}

@Composable
fun ToolsBar(s: Screen) {
    val context = LocalContext.current
    val activity = (LocalActivity.current as MainActivity)
    var show by remember { mutableStateOf(false) }
    val active = profile(context)
    val cameras = remember(s.rows, s.radio) { if (s.radio == Radio.LAN) s.rows.filter(::cameraEvidence) else emptyList() }
    TextButton(onClick = { show = true }, enabled = !s.busy && s.seconds == 0) {
        Text("Network · $active   /   " + when (s.radio) {
            Radio.LAN -> "Tools · ${cameras.size} camera hints"
            Radio.WIFI -> "Channel chart"
            else -> "Inventories"
        })
    }
    if (!show) return
    var name by remember { mutableStateOf("") }
    val prefs = profiles(context)
    val names = prefs.getStringSet("names", setOf("Default")).orEmpty()
    fun switch(value: String) {
        prefs.edit().putStringSet("names", names + value).putString("active", value).apply()
        activity.startActivity(Intent(context, MainActivity::class.java))
        activity.finish()
    }
    AlertDialog(onDismissRequest = { show = false }, title = { Text("Network · $active") },
        text = { Column(Modifier.verticalScroll(rememberScrollState())) {
            if (s.radio == Radio.WIFI) {
                val counts = channelCounts(s.rows.filter { it.recent(System.currentTimeMillis()) })
                Text("Access points seen in five minutes")
                if (counts.isEmpty()) Text("Run a Wi-Fi scan first.")
                for ((channel, n) in counts) {
                    Text("$channel · $n")
                    LinearProgressIndicator(progress = { n.toFloat()/counts.first().second }, modifier = Modifier.fillMaxWidth())
                }
                Text("Counts show channel use, not airtime or noise.")
                s.rows.filter { it.detail.contains("Open ·") && !it.detail.contains("Enhanced Open") ||
                    it.detail.contains("WEP") }.forEach { Text("Review Wi-Fi security · ${it.name ?: it.address}") }
            }
            if (s.radio == Radio.LAN) {
                Text("Possible cameras · ${cameras.size}")
                cameras.forEach { Text(Directory.identify(it, Radio.LAN).title + " · " + it.address) }
                Text("Based on names, vendors and services. Offline and hidden cameras may be missed.")
                Text("Expand a device for diagnostics. Select the gateway for router checks.")
                if (!s.demo) NetworkTools(null)
            }
            HorizontalDivider()
            Text("Switch inventories manually when changing networks. This does not change Wi-Fi.")
            names.sorted().forEach { label ->
                TextButton(enabled = label != active, onClick = { switch(label) }) { Text(label) }
            }
            OutlinedTextField(name, { name = it.take(24) }, label = { Text("New inventory") }, singleLine = true)
            TextButton(enabled = name.matches(Regex("[A-Za-z0-9][A-Za-z0-9 _-]{0,23}")) &&
                names.none { it.equals(name, true) }, onClick = { switch(name) }) { Text("Create and switch") }
        } }, confirmButton = { TextButton(onClick = { show = false }) { Text("Close") } })
}

@Composable
fun NetworkTools(row: Reading?) {
    val scanner = androidx.lifecycle.ViewModelProvider((LocalActivity.current as MainActivity))[Scanner::class.java]
    val context = LocalContext.current
    var show by remember { mutableStateOf(false) }
    TextButton(onClick = { show = true }) { Text(if (row == null) "DNS and traceroute" else "Device diagnostics") }
    if (!show) return
    val scope = rememberCoroutineScope()
    var job by remember { mutableStateOf<Job?>(null) }
    var result by remember { mutableStateOf("") }
    var host by remember { mutableStateOf(row?.address.orEmpty()) }
    var mac by remember { mutableStateOf(row?.mac.orEmpty()) }
    var community by remember { mutableStateOf("") }
    var values by remember { mutableStateOf(listOf<Long?>()) }
    fun close() { job?.cancel(); show = false }
    fun run(kind: String? = null, block: suspend () -> String) {
        result = "Working…"
        values = emptyList()
        job = scope.launch {
            try {
                result = withContext(Dispatchers.IO) { block() }
                if (kind != null && row != null) {
                    scanner.annotate(row.address, kind, result)
                    if (kind == "NetBIOS") normalizeMac(result.lines().last())?.let { mac = it }
                }
            } catch (_: CancellationException) {
                result = if (values.isEmpty()) "Stopped." else "$result · stopped"
            }
            catch (e: Exception) { result = e.message ?: "No reply." }
            finally { job = null }
        }
    }
    val lifecycle = (LocalActivity.current as MainActivity).lifecycle
    DisposableEffect(lifecycle) {
        val observer = androidx.lifecycle.LifecycleEventObserver { _, event ->
            if (event == androidx.lifecycle.Lifecycle.Event.ON_STOP) job?.cancel()
        }
        lifecycle.addObserver(observer)
        onDispose { lifecycle.removeObserver(observer) }
    }
    val cm = context.getSystemService(ConnectivityManager::class.java)
    fun tools() = LocalTools(cm, requireNotNull(row).address)
    fun resolve(): List<InetAddress> {
        val name = host.trim()
        require(name.matches(Regex("[A-Za-z0-9.:-]{1,253}"))) { "Enter a hostname or IP." }
        return InetAddress.getAllByName(name).toList()
    }
    AlertDialog(onDismissRequest = ::close, title = { Text(row?.address ?: "Network tools") }, text = {
        Column(Modifier.verticalScroll(rememberScrollState())) {
            if (job != null) LinearProgressIndicator()
            if (result.isNotEmpty()) Text(result)
            if (values.isNotEmpty()) {
                val top = values.filterNotNull().maxOrNull()?.coerceAtLeast(1) ?: 1L
                val good = MaterialTheme.colorScheme.primary
                val bad = MaterialTheme.colorScheme.error
                Canvas(Modifier.fillMaxWidth().height(64.dp)) {
                    val dx = size.width/60
                    values.forEachIndexed { index, value ->
                        val h = if (value == null) 5f else (size.height * value/top).coerceAtLeast(2f)
                        drawRect(if (value == null) bad else good, androidx.compose.ui.geometry.Offset(index*dx, size.height-h),
                            androidx.compose.ui.geometry.Size(dx*.8f, h))
                    }
                }
            }
            if (job == null) {
                if (row == null) OutlinedTextField(host, { host = it }, label = { Text("Hostname or IP") })
                Row {
                    TextButton(onClick = { run { resolve().joinToString("\n") { "${it.hostAddress} · ${it.canonicalHostName}" } } }) { Text("DNS") }
                    TextButton(onClick = { run {
                        val ip = resolve().filterIsInstance<java.net.Inet4Address>().firstOrNull()?.hostAddress ?: error("No IPv4 address.")
                        val hops = mutableListOf<String>()
                        for (ttl in 1..24) {
                            currentCoroutineContext().ensureActive()
                            val (line, done) = routeHop(ip, ttl)
                            hops.add("$ttl · $line")
                            withContext(Dispatchers.Main) { result = hops.joinToString("\n") }
                            if (done) break
                        }
                        hops.joinToString("\n")
                    } }) { Text("Traceroute") }
                }
                if (row != null) {
                    Text("Use only on your own local devices.")
                    TextButton(onClick = { run {
                        val ping = tools().ping()
                        val history = ArrayDeque<Long?>()
                        var sent = 0
                        var lost = 0
                        try {
                            while (currentCoroutineContext().isActive) {
                                val sample = ping.echo(requireNotNull(privateHost(row.address)))
                                sent++
                                if (sample == null) lost++
                                if (history.size == 60) history.removeFirst()
                                history.add(sample)
                                withContext(Dispatchers.Main) {
                                    values = history.takeLast(60)
                                    result = "${sample?.let { "${it/1000.0} ms" } ?: "Timeout"} · $lost/$sent lost (${lost*100/sent}%)"
                                }
                                delay(1000)
                            }
                        } finally { ping.close() }
                        result
                    } }) { Text("Continuous ping") }
                    TextButton(onClick = { run("NetBIOS") { tools().netbios() } }) { Text("NetBIOS name and MAC") }
                    TextButton(onClick = { run("UPnP") { tools().ssdp() } }) { Text("UPnP / SSDP identity") }
                    TextButton(onClick = { run("TCP") { portReport(tools().ports(), row.detail.contains("gateway", true)) } }) {
                        Text(if (row.detail.contains("gateway", true)) "Check router · 13 TCP ports" else "Check 13 common TCP ports")
                    }
                    OutlinedTextField(mac, { mac = it }, label = { Text("Wake MAC") })
                    TextButton(onClick = { run { tools().wake(mac) } }) { Text("Wake on LAN") }
                    OutlinedTextField(community, { community = it }, label = { Text("Read-only community") },
                        visualTransformation = PasswordVisualTransformation())
                    Text("SNMP v2c is unencrypted. Use a trusted LAN.")
                    TextButton(onClick = { run("SNMP") { tools().snmp(community) } }) { Text("SNMP identity") }
                }
            }
        }
    }, confirmButton = {
        TextButton(onClick = { if (job == null) close() else job?.cancel() }) { Text(if (job == null) "Close" else "Stop") }
    })
}
