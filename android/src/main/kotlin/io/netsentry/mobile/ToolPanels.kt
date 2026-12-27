package io.netsentry.mobile

import androidx.core.content.edit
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
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.*
import java.net.InetAddress

private fun profiles(c: Context) = c.getSharedPreferences("inventories", Context.MODE_PRIVATE)
private fun profile(c: Context) = profiles(c).getString("active", "Default") ?: "Default"
fun activeInventory(c: Context) = profile(c)
fun inventoryFile(name: String) = if (name == "Default") "sentry.db" else "profile-$name.db"
fun inventoryFile(c: Context) = inventoryFile(profile(c))

@Composable
fun ToolsBar(s: Screen) {
    val context = LocalContext.current
    val activity = (LocalActivity.current as MainActivity)
    var show by remember { mutableStateOf(false) }
    val active = profile(context)
    val defaultName = stringResource(R.string.inventory_default)
    fun shown(name: String) = if (name == "Default") defaultName else name
    val cameras = remember(s.rows, s.radio) { if (s.radio == Radio.LAN) s.rows.filter(::cameraEvidence) else emptyList() }
    TextButton(onClick = { show = true }, enabled = !s.busy && s.seconds == 0) {
        Text(when (s.radio) {
            Radio.LAN -> stringResource(R.string.tools_network, shown(active), cameras.size)
            Radio.WIFI -> stringResource(R.string.tools_channels, shown(active))
            else -> stringResource(R.string.tools_inventories, shown(active))
        })
    }
    if (!show) return
    var name by remember { mutableStateOf("") }
    val prefs = profiles(context)
    val names = prefs.getStringSet("names", setOf("Default")).orEmpty() + "Default"
    fun switch(value: String) {
        prefs.edit {
            putStringSet("names", names + value)
            putString("active", value)
        }
        activity.startActivity(Intent(context, MainActivity::class.java))
        activity.finish()
    }
    AlertDialog(onDismissRequest = { show = false }, title = { Text(stringResource(R.string.tools_title, shown(active))) },
        text = { Column(Modifier.verticalScroll(rememberScrollState())) {
            if (s.radio == Radio.WIFI) {
                if (!s.demo) DirectTest()
                val counts = channelCounts(s.rows.filter { it.recent(System.currentTimeMillis()) })
                Text(stringResource(R.string.channels_title))
                if (counts.isEmpty()) Text(stringResource(R.string.channels_empty))
                for ((channel, n) in counts) {
                    Text("$channel · $n")
                    LinearProgressIndicator(progress = { n.toFloat()/counts.first().second }, modifier = Modifier.fillMaxWidth())
                }
                Text(stringResource(R.string.channels_note))
                s.rows.filter { it.detail.contains("Open ·") && !it.detail.contains("Enhanced Open") ||
                    it.detail.contains("WEP") }.forEach { Text(stringResource(R.string.wifi_review, it.name ?: it.address)) }
            }
            if (s.radio == Radio.LAN) {
                Text(stringResource(R.string.cameras_title, cameras.size))
                cameras.forEach { Text(context.resources.title(Directory.identify(it, Radio.LAN)) + " · " + it.address) }
                Text(stringResource(R.string.cameras_note))
                if (!s.demo) NetworkTools(null)
            }
            HorizontalDivider()
            Text(stringResource(R.string.inventory_note))
            names.sorted().forEach { label ->
                TextButton(enabled = label != active, onClick = { switch(label) }) { Text(shown(label)) }
            }
            OutlinedTextField(name, { name = it.take(24) }, label = { Text(stringResource(R.string.inventory_new)) }, singleLine = true)
            TextButton(enabled = name.matches(inventoryName) &&
                names.none { it.equals(name, true) }, onClick = { switch(name) }) { Text(stringResource(R.string.inventory_create)) }
        } }, confirmButton = { TextButton(onClick = { show = false }) { Text(stringResource(R.string.close)) } })
}

@Composable
fun NetworkTools(row: Reading?) {
    val scanner = androidx.lifecycle.ViewModelProvider((LocalActivity.current as MainActivity))[Scanner::class.java]
    val context = LocalContext.current
    val text = context.resources
    var show by remember { mutableStateOf(false) }
    TextButton(onClick = { show = true }) {
        Text(stringResource(if (row == null) R.string.tools_dns_trace else R.string.tools_diagnostics))
    }
    if (!show) return
    val scope = rememberCoroutineScope()
    var job by remember { mutableStateOf<Job?>(null) }
    var result by remember { mutableStateOf("") }
    var host by remember { mutableStateOf(row?.address.orEmpty()) }
    var mac by remember { mutableStateOf(row?.mac.orEmpty()) }
    var community by remember { mutableStateOf("") }
    var values by remember { mutableStateOf(listOf<Long?>()) }
    fun close() { job?.cancel(); show = false }
    fun run(kind: String? = null, empty: Int = R.string.no_reply, block: suspend () -> String) {
        result = text.getString(R.string.working)
        values = emptyList()
        job = scope.launch {
            try {
                val answer = withContext(Dispatchers.IO) { block() }
                result = answer.ifBlank { text.getString(empty) }
                if (kind != null && row != null && answer.isNotBlank()) {
                    scanner.annotate(row.address, kind, answer)
                    if (kind == "NetBIOS") normalizeMac(answer.lines().last())?.let { mac = it }
                }
            } catch (_: CancellationException) {
                result = if (values.isEmpty()) text.getString(R.string.stopped)
                    else text.getString(R.string.stopped_suffix, result)
            }
            catch (e: UserError) { result = e.text(text) }
            // Messages from Android and libraries are not translated.
            catch (e: Exception) { result = e.message ?: text.getString(R.string.no_reply) }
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
    fun tools() = LocalTools(cm, requireNotNull(row).address, text)
    fun resolve(): List<InetAddress> {
        val name = host.trim()
        ensure(name.matches(Regex("[A-Za-z0-9.:-]{1,253}")), R.string.enter_host)
        return InetAddress.getAllByName(name).toList()
    }
    AlertDialog(onDismissRequest = ::close, title = { Text(row?.address ?: stringResource(R.string.tools_dialog)) }, text = {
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
                if (row == null) OutlinedTextField(host, { host = it }, label = { Text(stringResource(R.string.host_label)) })
                Row {
                    TextButton(onClick = { run { resolve().joinToString("\n") { "${it.hostAddress} · ${it.canonicalHostName}" } } }) { Text("DNS") }
                    TextButton(onClick = { run {
                        val ip = resolve().filterIsInstance<java.net.Inet4Address>().firstOrNull()?.hostAddress
                            ?: throw UserError(ui(R.string.no_ipv4))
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
                    Text(stringResource(R.string.own_devices))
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
                                    result = text.getString(R.string.ping_stats,
                                        sample?.let { "${it/1000.0} ms" } ?: text.getString(R.string.timeout),
                                        lost, sent, lost*100/sent)
                                }
                                delay(1000)
                            }
                        } finally { ping.close() }
                        result
                    } }) { Text(stringResource(R.string.ping_continuous)) }
                    TextButton(onClick = { run("NetBIOS", R.string.no_netbios) { tools().netbios() } }) { Text(stringResource(R.string.netbios)) }
                    TextButton(onClick = { run("UPnP") { tools().ssdp() } }) { Text(stringResource(R.string.ssdp)) }
                    val gateway = row.detail.contains("gateway", true)
                    TextButton(onClick = { run("TCP") { portReport(tools().ports(), gateway, text) } }) {
                        Text(stringResource(if (gateway) R.string.ports_router else R.string.ports_common))
                    }
                    OutlinedTextField(mac, { mac = it }, label = { Text(stringResource(R.string.wake_mac)) })
                    TextButton(onClick = { run { tools().wake(mac) } }) { Text(stringResource(R.string.wake)) }
                    OutlinedTextField(community, { community = it }, label = { Text(stringResource(R.string.community)) },
                        visualTransformation = PasswordVisualTransformation())
                    Text(stringResource(R.string.snmp_warning))
                    TextButton(onClick = { run("SNMP") { tools().snmp(community) } }) { Text(stringResource(R.string.snmp_identity)) }
                }
            }
        }
    }, confirmButton = {
        TextButton(onClick = { if (job == null) close() else job?.cancel() }) {
            Text(stringResource(if (job == null) R.string.close else R.string.stop))
        }
    })
}
