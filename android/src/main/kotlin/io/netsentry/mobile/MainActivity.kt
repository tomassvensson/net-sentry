package io.netsentry.mobile

import androidx.core.content.edit
import android.Manifest
import android.content.Intent
import android.net.ConnectivityManager
import androidx.core.net.toUri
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
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.runtime.saveable.rememberSaveableStateHolder
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.platform.LocalFocusManager
import androidx.activity.compose.BackHandler
import kotlinx.coroutines.launch
import androidx.compose.foundation.lazy.items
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

private class Actions(
    val select: (Radio, Boolean) -> Unit, val clear: () -> Unit, val edit: (String, String?, Boolean) -> Unit,
    val discover: () -> Unit, val export: () -> Unit, val restore: () -> Unit,
    val known: (Collection<String>, Boolean) -> Unit, val watch: (Boolean) -> Unit, val router: () -> Unit,
    val scan: () -> Unit
)

class MainActivity : ComponentActivity() {
    private val scanner by viewModels<Scanner>()
    private val updates by viewModels<Updates>()
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (savedInstanceState == null) handle(intent)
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
            var alerts by remember { mutableStateOf(Watch.enabled(this)) }
            fun startAlerts() {
                alerts = Watch.enable(this, activeInventory(this))
                if (alerts) scanner.setKnown(state.rows.map { it.address }, true)
                else scanner.notice(R.string.alerts_need_lan)
            }
            val notifications = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) {
                if (it) startAlerts() else scanner.notice(R.string.alerts_denied)
            }
            NetSentryTheme {
                val actions = Actions(select = scanner::select, clear = scanner::clear, edit = scanner::personalize,
                    discover = { scanner.discover() }, export = { export.launch("net-sentry-backup.json") },
                    restore = { restore.launch(arrayOf("application/json", "application/octet-stream")) },
                    known = scanner::setKnown,
                    watch = { on ->
                        if (!on) {
                            Watch.disable(this)
                            alerts = false
                        } else notifications.launch(Manifest.permission.POST_NOTIFICATIONS)
                    },
                    router = { if (!openRouter()) scanner.notice(R.string.router_missing) }) {
                    when {
                        state.seconds > 0 -> scanner.stop()
                        state.demo || scanner.allowed() -> scanner.start()
                        else -> explain = true
                    }
                }
                val views = rememberSaveableStateHolder()
                views.SaveableStateProvider("${state.radio.name}:${state.demo}") {
                    Dashboard(state, updates, alerts, actions)
                }
                CrashPrompt(updates.version.orEmpty())
                if (explain) Rationale(
                    location = Manifest.permission.ACCESS_FINE_LOCATION in scanner.permissions(),
                    proceed = { explain = false; request.launch(scanner.permissions()) },
                    demo = { explain = false; scanner.select(state.radio, true) },
                    dismiss = { explain = false })
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handle(intent)
    }

    private fun handle(intent: Intent) {
        if (intent.getBooleanExtra(EXTRA_SCAN, false)) scanner.requestScan()
    }

    /** Opens the gateway's web page, only if it has a private address. */
    private fun openRouter(): Boolean {
        val cm = getSystemService(ConnectivityManager::class.java)
        val gateway = cm.getLinkProperties(cm.activeNetwork)?.routes.orEmpty().filter { it.isDefaultRoute }
            .mapNotNull { it.gateway?.hostAddress }.firstOrNull { privateHost(it) != null } ?: return false
        return runCatching { startActivity(Intent(Intent.ACTION_VIEW, "http://$gateway/".toUri())) }.isSuccess
    }

    override fun onStart() {
        super.onStart()
        scanner.reload()
    }

    override fun onStop() {
        scanner.stop()
        super.onStop()
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun Dashboard(s: Screen, updates: Updates, alerts: Boolean, actions: Actions) {
    val context = LocalContext.current
    val text = context.resources
    val colors = MaterialTheme.colorScheme
    var report by rememberSaveable { mutableStateOf(false) }
    // Set while reporting from an empty or unexpected result, to say which one it was.
    var missing by rememberSaveable { mutableStateOf<String?>(null) }
    var speed by remember { mutableStateOf(false) }
    var onlyUnknown by rememberSaveable(s.radio) { mutableStateOf(false) }
    var confirm by remember { mutableStateOf(false) }
    val tint = if (s.radio == Radio.WIFI) colors.primary else colors.secondary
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
    val visible = remember(s.rows, onlyReplies, onlyUnknown, s.replies, query, favorites, recent, order, now, text) {
        val replied = if (onlyReplies) s.rows.filter { s.replies?.contains(it.address) == true } else s.rows
        browse(if (onlyUnknown) replied.filterNot { it.known } else replied, query,
            favorites, recent, order, now, s.radio, text::category)
    }
    val list = rememberLazyListState()
    val scope = rememberCoroutineScope()
    val focus = LocalFocusManager.current
    val belowFilters by remember { derivedStateOf { list.firstVisibleItemIndex > 1 } }
    val filtered = query.isNotBlank() || favorites || recent || onlyReplies || onlyUnknown
    fun resetFilters() {
        focus.clearFocus()
        query = ""
        onlyReplies = false
        onlyUnknown = false
        favorites = false
        recent = false
    }
    BackHandler(enabled = advanced && editing == null && !report && !speed && !confirm) {
        advanced = false
    }
    Column(Modifier.fillMaxSize().background(colors.background).safeDrawingPadding().imePadding().padding(horizontal = 16.dp),
        horizontalAlignment = Alignment.CenterHorizontally) {
        // Wraps rather than squeezes when fonts are large or words are long.
        FlowRow(Modifier.fillMaxWidth().padding(vertical = 8.dp), horizontalArrangement = Arrangement.SpaceBetween) {
            Column {
                Text("Net Sentry ${updates.version}", color = colors.onSurface, style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.SemiBold,
                    modifier = Modifier.semantics { heading() })
                Text(stringResource(if (s.demo) R.string.mode_demo else R.string.mode_local),
                    color = tint, style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.SemiBold)
            }
            Row {
                if (updates.ready) UpdateButton(updates)
                TextButton(onClick = { actions.select(s.radio, !s.demo) }, enabled = !s.busy && !scanning) {
                    Text(stringResource(if (s.demo) R.string.exit_demo else R.string.try_demo))
                }
            }
        }
        FlowRow(Modifier.fillMaxWidth().background(colors.surface, MaterialTheme.shapes.medium).padding(4.dp),
            horizontalArrangement = Arrangement.SpaceBetween) {
            Radio.entries.forEach { radio ->
                val chosen = radio == s.radio
                Button(onClick = { actions.select(radio, s.demo) },
                    modifier = Modifier.semantics { selected = chosen; role = Role.Tab },
                    enabled = !s.busy && !scanning, shape = MaterialTheme.shapes.small,
                    colors = ButtonDefaults.buttonColors(containerColor = if (chosen) tint else colors.surface,
                        contentColor = if (chosen) colors.background else colors.onSurfaceVariant),
                    contentPadding = PaddingValues(12.dp, 8.dp)) { Text(stringResource(radio.title), fontWeight = if (chosen) FontWeight.Bold else FontWeight.Medium) }
            }
        }
        LazyColumn(Modifier.weight(1f).fillMaxWidth(), state = list, verticalArrangement = Arrangement.spacedBy(6.dp),
            contentPadding = PaddingValues(vertical = 10.dp)) {
            item {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text(stringResource(when (s.radio) {
                            Radio.LAN -> R.string.count_lan
                            Radio.WIFI -> R.string.count_wifi
                            Radio.BLE -> R.string.count_ble
                            Radio.CLASSIC -> R.string.count_classic
                        }, visible.size, count), color = colors.onSurface, fontWeight = FontWeight.Bold, fontSize = 20.sp,
                            modifier = Modifier.semantics { heading() })
                        Text(stringResource(R.string.summary, s.rows.count { it.recent(now) }, s.rows.count { it.favorite }),
                            color = colors.onSurfaceVariant, fontSize = 13.sp)
                    }
                    if (!s.demo && count > 0) TextButton(onClick = { confirm = true }, enabled = !scanning && !s.busy) {
                        Text(stringResource(R.string.clear), color = colors.onSurfaceVariant)
                    }
                }
                // Two lines keep the results in view; a tap shows the rest.
                var allLimits by rememberSaveable(s.radio) { mutableStateOf(false) }
                Text(stringResource(when (s.radio) {
                    Radio.LAN -> R.string.limits_lan
                    Radio.WIFI -> R.string.limits_wifi
                    Radio.BLE -> R.string.limits_ble
                    Radio.CLASSIC -> R.string.limits_classic
                }), color = colors.onSurfaceVariant, fontSize = 13.sp, maxLines = if (allLimits) Int.MAX_VALUE else 2,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.clickable(onClickLabel = stringResource(
                        if (allLimits) R.string.hide_details else R.string.show_details)) { allLimits = !allLimits })
                TextButton(onClick = { advanced = !advanced }) {
                    Text(stringResource(R.string.advanced) + if (advanced) " ▴" else " ▾")
                }
                if (advanced) Column(Modifier.fillMaxWidth().background(colors.surface, MaterialTheme.shapes.medium).padding(12.dp)) {
                    if (lan && !s.demo) TextButton(onClick = actions.discover, enabled = !s.busy && !scanning) {
                        Text(stringResource(R.string.discover_only))
                    }
                    ToolsBar(s)
                    if (lan && !s.demo) {
                        Row(Modifier.fillMaxWidth().toggleable(alerts, role = Role.Switch, onValueChange = actions.watch),
                            verticalAlignment = Alignment.CenterVertically) {
                            Text(stringResource(R.string.alerts_switch), Modifier.weight(1f), color = colors.onSurface)
                            Switch(alerts, onCheckedChange = null)
                        }
                        Text(stringResource(R.string.alerts_note), color = colors.onSurfaceVariant, fontSize = 13.sp)
                        TextButton(onClick = actions.router) { Text(stringResource(R.string.router_page)) }
                        TextButton(onClick = { speed = true }) { Text(stringResource(R.string.speed_title)) }
                    }
                    if (count > 0) FlowRow {
                        TextButton(onClick = { shareCsv(context, visible, s.radio) }) { Text(stringResource(R.string.share_csv)) }
                        if (lan) TextButton(onClick = { actions.known(s.rows.map { it.address }, true) },
                            enabled = !s.busy && !scanning) { Text(stringResource(R.string.mark_all_known)) }
                    }
                    UpdateButton(updates)
                    TextButton(onClick = { report = true }) { Text(stringResource(R.string.report_problem)) }
                    Text(stringResource(R.string.backup_title), color = colors.onSurface, fontWeight = FontWeight.Bold,
                        modifier = Modifier.semantics { heading() })
                    Text(stringResource(R.string.backup_note), color = colors.onSurfaceVariant, fontSize = 13.sp)
                    FlowRow {
                        TextButton(onClick = actions.export, enabled = !s.busy && !scanning) {
                            Text(stringResource(R.string.backup_export))
                        }
                        TextButton(onClick = actions.restore, enabled = !s.busy && !scanning) {
                            Text(stringResource(R.string.backup_import))
                        }
                    }
                }
                s.problem?.let { ProblemCard(it, s.radio, actions.scan) { missing = "${s.radio.name}: ${it.name}" } }
            }
            item(key = "filters") {
                if (count > 0) {
                    OutlinedTextField(value = query, onValueChange = { query = it }, singleLine = true,
                        modifier = Modifier.fillMaxWidth(), shape = MaterialTheme.shapes.small,
                        label = { Text(stringResource(R.string.search_hint)) },
                        keyboardOptions = KeyboardOptions(imeAction = ImeAction.Search),
                        keyboardActions = KeyboardActions(onSearch = {
                            focus.clearFocus()
                            scope.launch { list.scrollToItem(1) }
                        }),
                        trailingIcon = {
                            if (query.isNotEmpty()) TextButton(onClick = { query = "" }) { Text(stringResource(R.string.reset)) }
                        })
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        if (s.replies != null) FilterChip(selected = onlyReplies, onClick = { onlyReplies = !onlyReplies },
                            label = { Text(stringResource(R.string.filter_replied, s.replies.size)) })
                        if (lan) FilterChip(selected = onlyUnknown, onClick = { onlyUnknown = !onlyUnknown },
                            label = { Text(stringResource(R.string.filter_unknown)) })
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
                    if (filtered || visible.isEmpty()) {
                        FlowRow(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                            Text(stringResource(R.string.match_total, visible.size, count),
                                modifier = Modifier.padding(vertical = 12.dp), color = colors.onSurfaceVariant)
                            TextButton(onClick = { resetFilters() }) {
                                Text(stringResource(if (visible.isEmpty()) R.string.no_matches else R.string.reset_filters))
                            }
                        }
                    }
                    if (visible.isEmpty()) TextButton(onClick = { missing = "${s.radio.name}: no matches" }) {
                        Text(stringResource(R.string.missing_link))
                    }
                }
                if (s.storageError) Text(stringResource(R.string.storage_error), color = colors.error)
                if (count == 0 && !s.busy && s.problem == null) {
                    Canvas(Modifier.fillMaxWidth().height(170.dp)) {
                        val radius = size.minDimension * .43f
                        for (i in 1..3) drawCircle(tint.copy(alpha = .28f), radius * i / 3,
                            style = androidx.compose.ui.graphics.drawscope.Stroke(1.5.dp.toPx()))
                        drawLine(tint, center, center + Offset(radius * .7f, -radius * .7f), 2.dp.toPx())
                        drawCircle(tint, 5.dp.toPx(), center)
                        drawCircle(tint, 4.dp.toPx(), center + Offset(-radius * .4f, radius * .26f))
                    }
                    Text(stringResource(R.string.empty_title), color = colors.onSurface, style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.SemiBold)
                    Text(stringResource(R.string.empty_text), color = colors.onSurfaceVariant, modifier = Modifier.padding(top = 6.dp))
                }
            }
            items(visible, key = { "${s.demo}-${s.radio}-${it.address}" }) { entry ->
                SignalCard(entry, tint, s.radio, entry.recent(now), !s.demo && !scanning,
                    star = { actions.edit(entry.address, entry.alias, !entry.favorite) },
                    known = { actions.known(listOf(entry.address), !entry.known) },
                    rename = { editing = entry })
            }
        }
        if (belowFilters && count > 0) {
            TextButton(onClick = { scope.launch { list.scrollToItem(1) } },
                modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) {
                Text(stringResource(R.string.find_devices, visible.size, count))
            }
        }
        if (scanning) LinearProgressIndicator(progress = { if (s.pingTotal > 0) s.pingDone.toFloat() / s.pingTotal else (15 - s.seconds) / 15f },
            modifier = Modifier.fillMaxWidth(), color = tint)
        Text(s.message(text), color = colors.onSurfaceVariant, fontSize = 13.sp, modifier = Modifier.heightIn(max = 96.dp)
            .verticalScroll(rememberScrollState()).padding(vertical = 8.dp))
        Button(onClick = actions.scan, enabled = !s.busy, colors = ButtonDefaults.buttonColors(
            containerColor = tint, contentColor = colors.background), shape = MaterialTheme.shapes.medium,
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
    if (report) ReportDialog(updates.version.orEmpty(), null) { report = false }
    missing?.let { where -> ReportDialog(updates.version.orEmpty(), null, where) { missing = null } }
    if (speed) SpeedDialog { speed = false }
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
private fun SignalCard(row: Reading, tint: Color, radio: Radio, recent: Boolean, tools: Boolean, star: () -> Unit,
                       known: () -> Unit, rename: () -> Unit) {
    var expanded by rememberSaveable { mutableStateOf(false) }
    var advanced by rememberSaveable { mutableStateOf(false) }
    val identity = remember(row, radio) { Directory.identify(row, radio) }
    val text = LocalContext.current.resources
    val title = text.title(identity)
    val unknown = stringResource(R.string.unknown)
    val favorite = stringResource(if (row.favorite) R.string.star_remove else R.string.star_add)
    val colors = MaterialTheme.colorScheme
    Column(Modifier.fillMaxWidth().background(colors.surface, MaterialTheme.shapes.medium)
        .clickable(onClickLabel = stringResource(if (expanded) R.string.hide_details else R.string.show_details)) {
            expanded = !expanded
        }.padding(horizontal = 12.dp, vertical = 8.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            IconButton(onClick = star, modifier = Modifier.semantics { contentDescription = favorite }) {
                Text(if (row.favorite) "★" else "☆", color = if (row.favorite) colors.tertiary else colors.onSurfaceVariant, fontSize = 24.sp,
                    modifier = Modifier.clearAndSetSemantics {})
            }
            // Decorative: the category is also written out below.
            Text(deviceIcon(identity.category, radio), fontSize = 17.sp,
                modifier = Modifier.padding(end = 6.dp).clearAndSetSemantics {})
            Text(title, modifier = Modifier.weight(1f), maxLines = 2, overflow = TextOverflow.Ellipsis,
                color = colors.onSurface, fontWeight = FontWeight.SemiBold, fontSize = 17.sp)
            row.signal?.let { Text("  $it dBm", color = tint, fontWeight = FontWeight.Bold) }
        }
        val summary = listOfNotNull(identity.category.takeUnless { it == "Unknown" }?.let(text::category), identity.vendor)
            .filterNot { title.startsWith(it) }.joinToString("  ·  ")
        if (summary.isNotEmpty()) Text(summary, color = tint, fontSize = 13.sp)
        if (radio == Radio.LAN && !row.known) Text(stringResource(R.string.badge_new), color = colors.tertiary, style = MaterialTheme.typography.bodySmall)
        val address = row.address.takeUnless { title == it && it.length <= 16 }
        Text(listOfNotNull(text.detail(row.detail), address).joinToString("  ·  "), color = colors.onSurfaceVariant, style = MaterialTheme.typography.bodySmall)
        val signal = row.signal
        if (signal != null) {
            val graph = stringResource(R.string.signal_graph, signal, row.history.min(), row.history.max())
            Canvas(Modifier.fillMaxWidth().height(38.dp).semantics { contentDescription = graph }) {
                val w = size.width
                val h = size.height
                val bar = w * .44f
                drawLine(colors.background, Offset(0f,h/2), Offset(bar,h/2), 6.dp.toPx(), StrokeCap.Round)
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
        Text(stringResource(if (recent) R.string.recent else R.string.history) + "  ·  ${date(row.last)}", style = MaterialTheme.typography.bodySmall,
            color = if (recent) tint else colors.onSurfaceVariant)
        if (expanded) {
            HorizontalDivider(Modifier.padding(vertical = 10.dp), color = colors.onSurfaceVariant.copy(alpha = .2f))
            if (radio == Radio.LAN) TextButton(onClick = known) {
                Text(stringResource(if (row.known) R.string.unmark_known else R.string.mark_known))
            }
            TextButton(onClick = rename) { Text(stringResource(if (row.alias == null) R.string.name_add else R.string.name_edit)) }
            Text(stringResource(R.string.field_name, row.alias ?: row.name ?: row.hostname ?: unknown), color = colors.onSurface)
            if (row.alias != null && row.name != null) Text(stringResource(R.string.advertised_as, row.name), color = colors.onSurfaceVariant)
            Text(stringResource(R.string.field_category, text.category(identity.category)), color = colors.onSurface)
            val source = when (identity.vendorSource) {
                "Bonjour" -> R.string.source_bonjour
                "advertisement format" -> R.string.source_advert
                "possible address prefix" -> R.string.source_possible
                else -> R.string.source_ieee
            }
            Text(stringResource(R.string.field_vendor,
                identity.vendor?.let { "$it (${stringResource(source)})" } ?: unknown), color = colors.onSurface)
            if (radio == Radio.LAN) Text(stringResource(R.string.field_ip, row.address), color = colors.onSurface)
            Text(stringResource(R.string.first_seen, date(row.first)), fontSize = 13.sp, color = colors.onSurface)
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
                })), color = colors.onSurface)
                row.hostname?.let { Text(stringResource(R.string.field_hostname, it), color = colors.onSurfaceVariant) }
                val platform = Regex("(?i)Android|Windows|Linux|Darwin|macOS|iOS|FreeBSD|OpenWrt|RouterOS")
                    .find(row.detail)?.value
                if (platform != null) Text(stringResource(R.string.field_platform, platform), color = colors.onSurface)
                Text(stringResource(R.string.field_mac, identity.mac ?: stringResource(R.string.unavailable)), color = colors.onSurface)
                if (identity.mac == null && radio == Radio.LAN)
                    Text(stringResource(R.string.mac_hint), color = colors.onSurfaceVariant, style = MaterialTheme.typography.bodySmall)
                if (radio == Radio.BLE) Text(stringResource(R.string.ble_hint), color = colors.onSurfaceVariant, style = MaterialTheme.typography.bodySmall)
                if (signal == null) Text(stringResource(R.string.sightings, row.count), color = colors.onSurfaceVariant)
                else {
                    Text(stringResource(R.string.readings_plotted, row.count, row.history.size), color = colors.onSurfaceVariant, fontSize = 13.sp)
                    Text(stringResource(R.string.range, row.history.min(), row.history.max()), color = colors.onSurfaceVariant, fontSize = 13.sp)
                }
            }
        }
    }
}
