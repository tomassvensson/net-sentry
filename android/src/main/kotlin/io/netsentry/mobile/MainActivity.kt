package io.netsentry.mobile

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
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

private class Actions(
    val select: (Radio, Boolean) -> Unit, val clear: () -> Unit, val edit: (String, String?, Boolean) -> Unit,
    val discover: () -> Unit, val export: () -> Unit, val restore: () -> Unit, val scan: () -> Unit
)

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
            val export = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/json")) {
                if (it != null) scanner.exportBackup(it)
            }
            val restore = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) {
                if (it != null) scanner.importBackup(it)
            }
            var explain by rememberSaveable { mutableStateOf(false) }
            MaterialTheme(colorScheme = darkColorScheme(primary = Mint, background = Night,
                surface = Panel, onSurface = Light, onBackground = Light)) {
                val actions = Actions(select = scanner::select, clear = scanner::clear, edit = scanner::personalize,
                    discover = { scanner.discover() }, export = { export.launch("net-sentry-backup.json") },
                    restore = { restore.launch(arrayOf("application/json", "application/octet-stream")) }) {
                    when {
                        state.seconds > 0 -> scanner.stop()
                        state.demo || scanner.allowed() -> scanner.start()
                        else -> explain = true
                    }
                }
                Dashboard(state, updates, actions)
                if (explain) Rationale(
                    location = android.Manifest.permission.ACCESS_FINE_LOCATION in scanner.permissions(),
                    proceed = { explain = false; request.launch(scanner.permissions()) },
                    demo = { explain = false; scanner.select(state.radio, true) },
                    dismiss = { explain = false })
            }
        }
    }

    override fun onStop() {
        scanner.stop()
        super.onStop()
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun Dashboard(s: Screen, updates: Updates, actions: Actions) {
    val text = LocalContext.current.resources
    var confirm by remember { mutableStateOf(false) }
    val tint = if (s.radio == Radio.WIFI) Mint else Sky
    val scanning = s.seconds > 0
    val lan = s.radio == Radio.LAN
    val count = s.rows.size
    var query by rememberSaveable(s.radio, s.demo) { mutableStateOf("") }
    var favorites by rememberSaveable(s.radio, s.demo) { mutableStateOf(false) }
    var recent by rememberSaveable(s.radio, s.demo) { mutableStateOf(false) }
    var order by rememberSaveable(lan) { mutableStateOf(if (lan) SortOrder.RECENT else SortOrder.SIGNAL) }
    var showSort by remember { mutableStateOf(false) }
    var advanced by rememberSaveable { mutableStateOf(false) }
    var editing by remember(s.radio, s.demo) { mutableStateOf<Reading?>(null) }
    var now by remember { mutableLongStateOf(System.currentTimeMillis()) }
    LaunchedEffect(s.rows) {
        while (true) {
            now = System.currentTimeMillis()
            delay(15000)
        }
    }
    var onlyReplies by remember(s.replies == null) { mutableStateOf(false) }
    val visible = remember(s.rows, onlyReplies, s.replies, query, favorites, recent, order, now, text) {
        browse(if (onlyReplies) s.rows.filter { s.replies?.contains(it.address) == true } else s.rows, query,
            favorites, recent, order, now, s.radio, text::category)
    }
    Column(Modifier.fillMaxSize().background(Night).safeDrawingPadding().padding(horizontal = 16.dp),
        horizontalAlignment = Alignment.CenterHorizontally) {
        // Wraps rather than squeezes when fonts are large or words are long.
        FlowRow(Modifier.fillMaxWidth().padding(vertical = 8.dp), horizontalArrangement = Arrangement.SpaceBetween) {
            Column {
                Text("Net Sentry ${updates.version}", color = Light, fontSize = 19.sp, fontWeight = FontWeight.Bold,
                    modifier = Modifier.semantics { heading() })
                Text(stringResource(if (s.demo) R.string.mode_demo else R.string.mode_local),
                    color = tint, letterSpacing = 1.sp, fontSize = 10.sp, fontWeight = FontWeight.Bold)
            }
            Row {
                if (updates.ready) UpdateButton(updates)
                TextButton(onClick = { actions.select(s.radio, !s.demo) }, enabled = !s.busy && !scanning) {
                    Text(stringResource(if (s.demo) R.string.exit_demo else R.string.try_demo))
                }
            }
        }
        FlowRow(Modifier.fillMaxWidth().background(Panel, RoundedCornerShape(16.dp)).padding(4.dp),
            horizontalArrangement = Arrangement.SpaceBetween) {
            Radio.entries.forEach { radio ->
                val chosen = radio == s.radio
                Button(onClick = { actions.select(radio, s.demo) },
                    modifier = Modifier.semantics { selected = chosen; role = Role.Tab },
                    enabled = !s.busy && !scanning, shape = RoundedCornerShape(12.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = if (chosen) tint else Panel,
                        contentColor = if (chosen) Night else Mist),
                    contentPadding = PaddingValues(12.dp, 8.dp)) { Text(stringResource(radio.title)) }
            }
        }
        LazyColumn(Modifier.weight(1f).fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(10.dp),
            contentPadding = PaddingValues(vertical = 14.dp)) {
            item {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text(stringResource(when (s.radio) {
                            Radio.LAN -> R.string.count_lan
                            Radio.WIFI -> R.string.count_wifi
                            Radio.BLE -> R.string.count_ble
                            Radio.CLASSIC -> R.string.count_classic
                        }, visible.size, count), color = Light, fontWeight = FontWeight.Bold, fontSize = 20.sp,
                            modifier = Modifier.semantics { heading() })
                        Text(stringResource(R.string.summary, s.rows.count { it.recent(now) }, s.rows.count { it.favorite }),
                            color = Mist, fontSize = 13.sp)
                    }
                    if (!s.demo && count > 0) TextButton(onClick = { confirm = true }, enabled = !scanning && !s.busy) {
                        Text(stringResource(R.string.clear), color = Mist)
                    }
                }
                // Two lines keep the results in view; a tap shows the rest.
                var allLimits by rememberSaveable(s.radio) { mutableStateOf(false) }
                Text(stringResource(when (s.radio) {
                    Radio.LAN -> R.string.limits_lan
                    Radio.WIFI -> R.string.limits_wifi
                    Radio.BLE -> R.string.limits_ble
                    Radio.CLASSIC -> R.string.limits_classic
                }), color = Mist, fontSize = 13.sp, maxLines = if (allLimits) Int.MAX_VALUE else 2,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.clickable(onClickLabel = stringResource(
                        if (allLimits) R.string.hide_details else R.string.show_details)) { allLimits = !allLimits })
                TextButton(onClick = { advanced = !advanced }) {
                    Text(stringResource(R.string.advanced) + if (advanced) " ▴" else " ▾")
                }
                if (advanced) Column(Modifier.fillMaxWidth().background(Panel, RoundedCornerShape(16.dp)).padding(12.dp)) {
                    if (lan && !s.demo) TextButton(onClick = actions.discover, enabled = !s.busy && !scanning) {
                        Text(stringResource(R.string.discover_only))
                    }
                    ToolsBar(s)
                    UpdateButton(updates)
                    Text(stringResource(R.string.backup_title), color = Light, fontWeight = FontWeight.Bold,
                        modifier = Modifier.semantics { heading() })
                    Text(stringResource(R.string.backup_note), color = Mist, fontSize = 13.sp)
                    FlowRow {
                        TextButton(onClick = actions.export, enabled = !s.busy && !scanning) {
                            Text(stringResource(R.string.backup_export))
                        }
                        TextButton(onClick = actions.restore, enabled = !s.busy && !scanning) {
                            Text(stringResource(R.string.backup_import))
                        }
                    }
                }
                s.problem?.let { ProblemCard(it, s.radio, actions.scan) }
                if (count > 0) {
                    OutlinedTextField(value = query, onValueChange = { query = it }, singleLine = true,
                        modifier = Modifier.fillMaxWidth(), shape = RoundedCornerShape(14.dp),
                        label = { Text(stringResource(R.string.search_hint)) },
                        trailingIcon = {
                            if (query.isNotEmpty()) TextButton(onClick = { query = "" }) { Text(stringResource(R.string.reset)) }
                        })
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        if (s.replies != null) FilterChip(selected = onlyReplies, onClick = { onlyReplies = !onlyReplies },
                            label = { Text(stringResource(R.string.filter_replied, s.replies.size)) })
                        FilterChip(selected = favorites, onClick = { favorites = !favorites },
                            label = { Text(stringResource(R.string.filter_starred)) })
                        FilterChip(selected = recent, onClick = { recent = !recent },
                            label = { Text(stringResource(R.string.filter_recent)) })
                        Box {
                            TextButton(onClick = { showSort = true }) {
                                Text(stringResource(R.string.sort_by, stringResource(order.title)))
                            }
                            DropdownMenu(expanded = showSort, onDismissRequest = { showSort = false }) {
                                SortOrder.entries.filterNot { lan && it == SortOrder.SIGNAL }.forEach { value ->
                                    DropdownMenuItem(text = { Text(stringResource(value.title)) }, onClick = {
                                        order = value
                                        showSort = false
                                    })
                                }
                            }
                        }
                    }
                    if (visible.isEmpty()) TextButton(onClick = {
                        query = ""; onlyReplies = false; favorites = false; recent = false
                    }) { Text(stringResource(R.string.no_matches)) }
                }
                if (s.storageError) Text(stringResource(R.string.storage_error), color = Color(0xFFFFAC91))
                if (count == 0 && !s.busy && s.problem == null) {
                    Canvas(Modifier.fillMaxWidth().height(170.dp)) {
                        val radius = size.minDimension * .43f
                        for (i in 1..3) drawCircle(tint.copy(alpha = .28f), radius * i / 3,
                            style = androidx.compose.ui.graphics.drawscope.Stroke(1.5.dp.toPx()))
                        drawLine(tint, center, center + Offset(radius * .7f, -radius * .7f), 2.dp.toPx())
                        drawCircle(tint, 5.dp.toPx(), center)
                        drawCircle(tint, 4.dp.toPx(), center + Offset(-radius * .4f, radius * .26f))
                    }
                    Text(stringResource(R.string.empty_title), color = Light, fontSize = 19.sp, fontWeight = FontWeight.Bold)
                    Text(stringResource(R.string.empty_text), color = Mist, modifier = Modifier.padding(top = 6.dp))
                }
            }
            items(visible, key = { "${s.demo}-${s.radio}-${it.address}" }) { entry ->
                SignalCard(entry, tint, s.radio, entry.recent(now), !s.demo && !scanning,
                    star = { actions.edit(entry.address, entry.alias, !entry.favorite) },
                    rename = { editing = entry })
            }
        }
        if (scanning) LinearProgressIndicator(progress = { if (s.pingTotal > 0) s.pingDone.toFloat() / s.pingTotal else (15 - s.seconds) / 15f },
            modifier = Modifier.fillMaxWidth(), color = tint)
        Text(s.message(text), color = Mist, fontSize = 13.sp, modifier = Modifier.heightIn(max = 96.dp)
            .verticalScroll(rememberScrollState()).padding(vertical = 8.dp))
        Button(onClick = actions.scan, enabled = !s.busy, colors = ButtonDefaults.buttonColors(
            containerColor = tint, contentColor = Night), shape = RoundedCornerShape(16.dp),
            modifier = Modifier.fillMaxWidth().padding(bottom = 10.dp).heightIn(min = 52.dp)) {
            Text(when {
                s.pingTotal > 0 -> stringResource(R.string.stop_ping, s.pingDone, s.pingTotal)
                scanning -> stringResource(R.string.stop_scan, s.seconds)
                s.demo -> stringResource(R.string.resample)
                else -> stringResource(when (s.radio) {
                    Radio.LAN -> R.string.scan_lan
                    Radio.WIFI -> R.string.scan_wifi
                    Radio.BLE -> R.string.scan_ble
                    Radio.CLASSIC -> R.string.scan_classic
                })
            }, fontWeight = FontWeight.Bold, fontSize = 16.sp)
        }
    }
    editing?.let { row ->
        var alias by remember(row.address) { mutableStateOf(row.alias.orEmpty()) }
        AlertDialog(onDismissRequest = { editing = null }, title = { Text(stringResource(R.string.name_title)) },
            text = {
                Column {
                    Text(row.address)
                    OutlinedTextField(value = alias, onValueChange = { alias = it.take(64) },
                        singleLine = true, label = { Text(stringResource(R.string.name_label)) },
                        supportingText = { Text(stringResource(R.string.name_help)) })
                }
            },
            confirmButton = { TextButton(onClick = {
                actions.edit(row.address, alias, row.favorite)
                editing = null
            }) { Text(stringResource(R.string.save)) } },
            dismissButton = { TextButton(onClick = { editing = null }) { Text(stringResource(R.string.cancel)) } })
    }
    if (confirm) AlertDialog(onDismissRequest = { confirm = false },
        title = { Text(stringResource(R.string.clear_title, stringResource(s.radio.title))) },
        text = { Text(stringResource(R.string.clear_text, count)) },
        confirmButton = { TextButton(onClick = { confirm = false; actions.clear() }) { Text(stringResource(R.string.clear_confirm)) } },
        dismissButton = { TextButton(onClick = { confirm = false }) { Text(stringResource(R.string.cancel)) } })
}

private fun date(time: Long) = DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.MEDIUM).format(Date(time))

@Composable
private fun SignalCard(row: Reading, tint: Color, radio: Radio, recent: Boolean, tools: Boolean, star: () -> Unit, rename: () -> Unit) {
    var expanded by rememberSaveable { mutableStateOf(false) }
    var advanced by rememberSaveable { mutableStateOf(false) }
    val identity = remember(row, radio) { Directory.identify(row, radio) }
    val text = LocalContext.current.resources
    val title = text.title(identity)
    val unknown = stringResource(R.string.unknown)
    val favorite = stringResource(if (row.favorite) R.string.star_remove else R.string.star_add)
    Column(Modifier.fillMaxWidth().background(Panel, RoundedCornerShape(16.dp))
        .clickable(onClickLabel = stringResource(if (expanded) R.string.hide_details else R.string.show_details)) {
            expanded = !expanded
        }.padding(16.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            IconButton(onClick = star, modifier = Modifier.semantics { contentDescription = favorite }) {
                Text(if (row.favorite) "★" else "☆", color = if (row.favorite) Color(0xFFFFCD66) else Mist, fontSize = 24.sp,
                    modifier = Modifier.clearAndSetSemantics {})
            }
            // Decorative: the category is also written out below.
            Text(deviceIcon(identity.category, radio), fontSize = 17.sp,
                modifier = Modifier.padding(end = 6.dp).clearAndSetSemantics {})
            Text(title, modifier = Modifier.weight(1f), maxLines = 2, overflow = TextOverflow.Ellipsis,
                color = Light, fontWeight = FontWeight.SemiBold, fontSize = 17.sp)
            row.signal?.let { Text("  $it dBm", color = tint, fontWeight = FontWeight.Bold) }
        }
        val summary = listOfNotNull(identity.category.takeUnless { it == "Unknown" }?.let(text::category), identity.vendor)
            .filterNot { title.startsWith(it) }.joinToString("  ·  ")
        if (summary.isNotEmpty()) Text(summary, color = tint, fontSize = 13.sp)
        val address = row.address.takeUnless { title == it && it.length <= 16 }
        Text(listOfNotNull(text.detail(row.detail), address).joinToString("  ·  "), color = Mist, fontSize = 12.sp)
        val signal = row.signal
        if (signal != null) {
            val graph = stringResource(R.string.signal_graph, signal, row.history.min(), row.history.max())
            Canvas(Modifier.fillMaxWidth().height(46.dp).semantics { contentDescription = graph }) {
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
        }
        Text(stringResource(if (recent) R.string.recent else R.string.history) + "  ·  ${date(row.last)}", fontSize = 12.sp,
            color = if (recent) tint else Mist)
        if (expanded) {
            HorizontalDivider(Modifier.padding(vertical = 10.dp), color = Mist.copy(alpha = .2f))
            TextButton(onClick = rename) { Text(stringResource(if (row.alias == null) R.string.name_add else R.string.name_edit)) }
            Text(stringResource(R.string.field_name, row.alias ?: row.name ?: row.hostname ?: unknown), color = Light)
            if (row.alias != null && row.name != null) Text(stringResource(R.string.advertised_as, row.name), color = Mist)
            Text(stringResource(R.string.field_category, text.category(identity.category)), color = Light)
            val source = when (identity.vendorSource) {
                "Bonjour" -> R.string.source_bonjour
                "advertisement format" -> R.string.source_advert
                "possible address prefix" -> R.string.source_possible
                else -> R.string.source_ieee
            }
            Text(stringResource(R.string.field_vendor,
                identity.vendor?.let { "$it (${stringResource(source)})" } ?: unknown), color = Light)
            if (radio == Radio.LAN) Text(stringResource(R.string.field_ip, row.address), color = Light)
            Text(stringResource(R.string.first_seen, date(row.first)), fontSize = 13.sp, color = Light)
            TextButton(onClick = { advanced = !advanced }) {
                Text(stringResource(R.string.advanced) + if (advanced) " ▴" else " ▾")
            }
            if (advanced) {
                if (tools && radio == Radio.LAN) NetworkTools(row)
                Text(stringResource(R.string.field_type, stringResource(when (radio) {
                    Radio.LAN -> R.string.type_network
                    Radio.WIFI -> R.string.type_wifi
                    Radio.BLE -> R.string.type_ble
                    Radio.CLASSIC -> R.string.type_classic
                })), color = Light)
                row.hostname?.let { Text(stringResource(R.string.field_hostname, it), color = Mist) }
                val platform = Regex("(?i)Android|Windows|Linux|Darwin|macOS|iOS|FreeBSD|OpenWrt|RouterOS")
                    .find(row.detail)?.value
                if (platform != null) Text(stringResource(R.string.field_platform, platform), color = Light)
                Text(stringResource(R.string.field_mac, identity.mac ?: stringResource(R.string.unavailable)), color = Light)
                if (identity.mac == null && radio == Radio.LAN)
                    Text(stringResource(R.string.mac_hint), color = Mist, fontSize = 12.sp)
                if (radio == Radio.BLE) Text(stringResource(R.string.ble_hint), color = Mist, fontSize = 12.sp)
                if (signal == null) Text(stringResource(R.string.sightings, row.count), color = Mist)
                else {
                    Text(stringResource(R.string.readings_plotted, row.count, row.history.size), color = Mist, fontSize = 13.sp)
                    Text(stringResource(R.string.range, row.history.min(), row.history.max()), color = Mist, fontSize = 13.sp)
                }
            }
        }
    }
}
