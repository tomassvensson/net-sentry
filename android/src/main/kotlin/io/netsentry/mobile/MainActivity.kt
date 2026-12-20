package io.netsentry.mobile

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.rememberScrollState
import kotlinx.coroutines.delay
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import java.text.DateFormat
import java.util.Date

private val Night = Color(0xFF0B1421)
private val Panel = Color(0xFF162638)
private val Light = Color(0xFFEAF2FB)
private val Mist = Color(0xFFA8BBD0)
private val Mint = Color(0xFF60E0C0)
private val Sky = Color(0xFF92C7FF)

class MainActivity : ComponentActivity() {
    private val scanner by viewModels<Scanner>()
    private val updates by viewModels<Updates>()
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            val state by scanner.state.collectAsStateWithLifecycle()
            val request = rememberLauncherForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) {
                scanner.start()
            }
            MaterialTheme(colorScheme = darkColorScheme(primary = Mint, background = Night,
                surface = Panel, onSurface = Light, onBackground = Light)) {
                Dashboard(state, updates, scanner::select, scanner::clear, scanner::pingLan, scanner::personalize) {
                    when {
                        state.seconds > 0 -> scanner.stop()
                        state.demo || scanner.allowed() -> scanner.start()
                        else -> request.launch(scanner.permissions())
                    }
                }
            }
        }
    }

    override fun onStop() {
        scanner.stop()
        super.onStop()
    }
}

@Composable
private fun Dashboard(s: Screen, updates: Updates, select: (Radio, Boolean) -> Unit, clear: () -> Unit, ping: () -> Unit, edit: (String, String?, Boolean) -> Unit, action: () -> Unit) {
    var confirm by remember { mutableStateOf(false) }
    val tint = if (s.radio == Radio.WIFI) Mint else Sky
    val scanning = s.seconds > 0
    val lan = s.radio == Radio.LAN
    val scope = when (s.radio) {
        Radio.WIFI -> "access points"
        Radio.LAN -> "LAN addresses"
        Radio.CLASSIC -> "Bluetooth devices"
        Radio.BLE -> "BLE addresses"
    }
    val count = s.rows.size
    var query by rememberSaveable(s.radio, s.demo) { mutableStateOf("") }
    var favorites by rememberSaveable(s.radio, s.demo) { mutableStateOf(false) }
    var recent by rememberSaveable(s.radio, s.demo) { mutableStateOf(false) }
    var order by rememberSaveable(lan) { mutableStateOf(if (lan) SortOrder.RECENT else SortOrder.SIGNAL) }
    var showSort by remember { mutableStateOf(false) }
    var editing by remember(s.radio, s.demo) { mutableStateOf<Reading?>(null) }
    var now by remember { mutableLongStateOf(System.currentTimeMillis()) }
    LaunchedEffect(s.rows) {
        while (true) {
            now = System.currentTimeMillis()
            delay(15000)
        }
    }
    var onlyReplies by remember(s.replies == null) { mutableStateOf(false) }
    val visible = remember(s.rows, onlyReplies, s.replies, query, favorites, recent, order, now) {
        browse(if (onlyReplies) s.rows.filter { s.replies?.contains(it.address) == true } else s.rows, query, favorites, recent, order, now, s.radio)
    }
    Column(Modifier.fillMaxSize().background(Night).safeDrawingPadding().padding(horizontal = 16.dp),
        horizontalAlignment = Alignment.CenterHorizontally) {
        Row(Modifier.fillMaxWidth().padding(vertical = 8.dp), verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text("Net Sentry ${updates.version}", color = Light, fontSize = 19.sp, fontWeight = FontWeight.Bold)
                Text(if (s.demo) "DEMO  /  SIMULATED" else "STANDALONE  /  ON DEVICE",
                    color = tint, letterSpacing = 1.sp, fontSize = 10.sp, fontWeight = FontWeight.Bold)
            }
            UpdateButton(updates)
            TextButton(onClick = { select(s.radio, !s.demo) }, enabled = !s.busy && !scanning) {
                Text(if (s.demo) "Exit demo" else "Try demo")
            }
        }
        Row(Modifier.fillMaxWidth().background(Panel, RoundedCornerShape(16.dp)).padding(4.dp)) {
            Radio.entries.forEach { radio ->
                val selected = radio == s.radio
                Button(onClick = { select(radio, s.demo) }, modifier = Modifier.weight(1f),
                    enabled = !s.busy && !scanning, shape = RoundedCornerShape(12.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = if (selected) tint else Panel,
                        contentColor = if (selected) Night else Mist),
                    contentPadding = PaddingValues(8.dp)) { Text(radio.title) }
            }
        }
        ToolsBar(s)
        LazyColumn(Modifier.weight(1f).fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(10.dp),
            contentPadding = PaddingValues(vertical = 14.dp)) {
            item {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text("${visible.size} of $count $scope", color = Light, fontWeight = FontWeight.Bold, fontSize = 20.sp)
                        Text("${s.rows.count { it.recent(now) }} seen in 5 min  ·  ${s.rows.count { it.favorite }} starred", color = Mist, fontSize = 13.sp)
                    }
                    if (!s.demo && count > 0) TextButton(onClick = { confirm = true }, enabled = !scanning && !s.busy) {
                        Text("Clear", color = Mist)
                    }
                }
                if (count > 0) {
                    OutlinedTextField(value = query, onValueChange = { query = it }, singleLine = true,
                        modifier = Modifier.fillMaxWidth(), shape = RoundedCornerShape(14.dp),
                        placeholder = { Text("Search name, address or details") },
                        trailingIcon = {
                            if (query.isNotEmpty()) TextButton(onClick = { query = "" }) { Text("Reset") }
                        })
                    Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        if (s.replies != null) FilterChip(selected = onlyReplies, onClick = { onlyReplies = !onlyReplies },
                            label = { Text("Replied · ${s.replies.size}") })
                        FilterChip(selected = favorites, onClick = { favorites = !favorites }, label = { Text("★ Starred") })
                        FilterChip(selected = recent, onClick = { recent = !recent }, label = { Text("Last 5 min") })
                        Box {
                            TextButton(onClick = { showSort = true }) { Text("Sort · ${order.title} ▾") }
                            DropdownMenu(expanded = showSort, onDismissRequest = { showSort = false }) {
                                SortOrder.entries.filterNot { lan && it == SortOrder.SIGNAL }.forEach { value ->
                                    DropdownMenuItem(text = { Text(value.title) }, onClick = {
                                        order = value
                                        showSort = false
                                    })
                                }
                            }
                        }
                    }
                    if (visible.isEmpty()) TextButton(onClick = {
                        query = ""; onlyReplies = false; favorites = false; recent = false
                    }) { Text("No matches · Reset filters") }
                }
                if (s.storageError) Text("Storage unavailable. Readings may only last this session.", color = Color(0xFFFFAC91))
                if (count == 0 && !s.busy) {
                    Canvas(Modifier.fillMaxWidth().height(170.dp)) {
                        val radius = size.minDimension * .43f
                        for (i in 1..3) drawCircle(tint.copy(alpha = .28f), radius * i / 3,
                            style = androidx.compose.ui.graphics.drawscope.Stroke(1.5.dp.toPx()))
                        drawLine(tint, center, center + Offset(radius * .7f, -radius * .7f), 2.dp.toPx())
                        drawCircle(tint, 5.dp.toPx(), center)
                        drawCircle(tint, 4.dp.toPx(), center + Offset(-radius * .4f, radius * .26f))
                    }
                    Text("Scan nearby $scope", color = Light, fontSize = 19.sp, fontWeight = FontWeight.Bold)
                    Text(if (lan) "Shows the gateway and services advertised on this network. IP addresses can change or be reused." else "Tap a result for first and last sightings. Signals closer to 0 dBm are stronger.",
                        color = Mist, modifier = Modifier.padding(top = 6.dp))
                }
            }
            items(visible, key = { "${s.demo}-${s.radio}-${it.address}" }) { entry ->
                SignalCard(entry, tint, s.radio, entry.recent(now), !s.demo && !scanning,
                    star = { edit(entry.address, entry.alias, !entry.favorite) },
                    rename = { editing = entry })
            }
        }
        if (scanning) LinearProgressIndicator(progress = { if (s.pingTotal > 0) s.pingDone.toFloat() / s.pingTotal else (15 - s.seconds) / 15f },
            modifier = Modifier.fillMaxWidth(), color = tint)
        Text(s.message, color = Mist, fontSize = 13.sp, modifier = Modifier.heightIn(max = 144.dp)
            .verticalScroll(rememberScrollState()).padding(vertical = 8.dp))
        if (lan && !s.demo && !scanning) OutlinedButton(onClick = ping, enabled = !s.busy,
            modifier = Modifier.fillMaxWidth()) { Text("Ping local addresses · up to 253") }
        Button(onClick = action, enabled = !s.busy, colors = ButtonDefaults.buttonColors(
            containerColor = tint, contentColor = Night), shape = RoundedCornerShape(16.dp),
            modifier = Modifier.fillMaxWidth().padding(bottom = 10.dp).heightIn(min = 52.dp)) {
            Text(when {
                s.pingTotal > 0 -> "Stop ping · ${s.pingDone}/${s.pingTotal}"
                scanning -> "Stop scan  ·  ${s.seconds}s"
                s.demo -> "Resample"
                lan -> "Discover Bonjour services"
                else -> "Scan ${s.radio.title}"
            }, fontWeight = FontWeight.Bold, fontSize = 16.sp)
        }
    }
    editing?.let { row ->
        var alias by remember(row.address) { mutableStateOf(row.alias.orEmpty()) }
        AlertDialog(onDismissRequest = { editing = null }, title = { Text("Name this device") },
            text = {
                Column {
                    Text(row.address)
                    OutlinedTextField(value = alias, onValueChange = { alias = it.take(64) },
                        singleLine = true, label = { Text("Local name") },
                        supportingText = { Text("Leave blank to restore the advertised name.") })
                }
            },
            confirmButton = { TextButton(onClick = {
                edit(row.address, alias, row.favorite)
                editing = null
            }) { Text("Save") } },
            dismissButton = { TextButton(onClick = { editing = null }) { Text("Cancel") } })
    }
    if (confirm) AlertDialog(onDismissRequest = { confirm = false },
        title = { Text("Clear ${s.radio.title} history?") },
        text = { Text("Remove all $count $scope, including starred and filtered-out entries, names and readings?") },
        confirmButton = { TextButton(onClick = { confirm = false; clear() }) { Text("Clear history") } },
        dismissButton = { TextButton(onClick = { confirm = false }) { Text("Cancel") } })
}

private fun date(time: Long) = DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.MEDIUM).format(Date(time))

@Composable
private fun SignalCard(row: Reading, tint: Color, radio: Radio, recent: Boolean, tools: Boolean, star: () -> Unit, rename: () -> Unit) {
    var expanded by remember { mutableStateOf(false) }
    val identity = remember(row, radio) { Directory.identify(row, radio) }
    Column(Modifier.fillMaxWidth().background(Panel, RoundedCornerShape(16.dp))
        .clickable { expanded = !expanded }.padding(16.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            IconButton(onClick = star) {
                Text(if (row.favorite) "★" else "☆", color = if (row.favorite) Color(0xFFFFCD66) else Mist, fontSize = 24.sp)
            }
            Text(deviceIcon(identity.category, radio), fontSize = 17.sp, modifier = Modifier.padding(end = 6.dp))
            Text(identity.title,
                modifier = Modifier.weight(1f), maxLines = 1, overflow = TextOverflow.Ellipsis,
                color = Light, fontWeight = FontWeight.SemiBold, fontSize = 17.sp)
            row.signal?.let { Text("  $it dBm", color = tint, fontWeight = FontWeight.Bold) }
        }
        val summary = listOfNotNull(identity.category.takeUnless { it == "Unknown" }, identity.vendor)
            .filterNot { identity.title.startsWith(it) }.joinToString("  ·  ")
        if (summary.isNotEmpty()) Text(summary, color = tint, fontSize = 13.sp)
        val address = row.address.takeUnless { identity.title == it && it.length <= 16 }
        Text(listOfNotNull(row.detail, address).joinToString("  ·  "), color = Mist, fontSize = 12.sp)
        val signal = row.signal
        if (signal != null) Canvas(Modifier.fillMaxWidth().height(46.dp)) {
            val w = size.width
            val h = size.height
            val bar = w * .44f
            drawLine(Night, Offset(0f,h/2), Offset(bar,h/2), 6.dp.toPx(), StrokeCap.Round)
            drawLine(tint, Offset(0f,h/2), Offset(bar * strength(signal),h/2), 6.dp.toPx(), StrokeCap.Round)
            var last: Offset? = null
            row.history.forEachIndexed { index, dbm ->
                val x = w * (.99f - .43f * (row.history.lastIndex - index) / maxOf(1, row.history.lastIndex))
                val point = Offset(x, h * (.85f - .7f * strength(dbm)))
                last?.let { drawLine(tint, it, point, 2.dp.toPx(), StrokeCap.Round) }
                last = point
            }
            last?.let { drawCircle(tint, 3.dp.toPx(), it) }
        }
        Text((if (recent) "Recent" else "History") + "  ·  ${date(row.last)}", fontSize = 12.sp,
            color = if (recent) tint else Mist)
        if (expanded) {
            HorizontalDivider(Modifier.padding(vertical = 10.dp), color = Mist.copy(alpha = .2f))
            if (tools && radio == Radio.LAN) NetworkTools(row)
            TextButton(onClick = rename) { Text(if (row.alias == null) "Add local name" else "Edit local name") }
            Text("Name  ·  ${row.alias ?: row.name ?: row.hostname ?: "Unknown"}", color = Light)
            if (row.alias != null && row.name != null) Text("Advertised as ${row.name}", color = Mist)
            row.hostname?.let { Text("Hostname  ·  $it", color = Mist) }
            Text("Type  ·  ${identity.type}", color = Light)
            Text("Category  ·  ${identity.category}", color = Light)
            val platform = Regex("(?i)Android|Windows|Linux|Darwin|macOS|iOS|FreeBSD|OpenWrt|RouterOS")
                .find(row.detail)?.value
            if (platform != null) Text("Reported platform  ·  $platform", color = Light)
            Text("Vendor  ·  " + (identity.vendor?.let { "$it (${identity.vendorSource})" } ?: "Unknown"), color = Light)
            if (radio == Radio.LAN) Text("IP  ·  ${row.address}", color = Light)
            Text("MAC  ·  " + (identity.mac ?: "Unavailable"), color = Light)
            if (identity.mac == null && radio == Radio.LAN)
                Text("Ping supplies an IP address. A service may also advertise a MAC.", color = Mist, fontSize = 12.sp)
            if (radio == Radio.BLE)
                Text("BLE addresses can rotate. The advertiser may use another company’s format.", color = Mist, fontSize = 12.sp)
            Text("First seen  ·  ${date(row.first)}", fontSize = 13.sp, color = Light)
            if (signal == null) Text("${row.count} sightings", color = Mist)
            else Text("${row.count} readings  ·  Last ${row.history.size} plotted", color = Mist, fontSize = 13.sp)
            if (signal != null) Text("Range  ${row.history.min()} to ${row.history.max()} dBm", color = Mist, fontSize = 13.sp)
        }
    }
}
