package io.netsentry.mobile

import android.Manifest.permission.*
import android.annotation.SuppressLint
import android.app.Application
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothClass
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.nsd.NsdManager
import android.bluetooth.le.*
import android.content.*
import android.content.pm.PackageManager
import android.net.Uri
import android.location.LocationManager
import android.net.wifi.WifiManager
import android.os.*
import androidx.lifecycle.AndroidViewModel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import java.io.ByteArrayOutputStream
import java.util.concurrent.Executors

data class Screen(
    val radio: Radio = Radio.LAN, val demo: Boolean = false, val busy: Boolean = true,
    val pingTotal: Int = 0, val pingDone: Int = 0, val replies: Set<String>? = null,
    val seconds: Int = 0, val rows: List<Reading> = emptyList(),
    val message: UiText = ui(R.string.msg_loading), val storageError: Boolean = false,
    val problem: Problem? = null
)

@SuppressLint("MissingPermission")
class Scanner(private val app: Application) : AndroidViewModel(app) {
    private val ui = MutableStateFlow(Screen())
    val state = ui.asStateFlow()
    private val db = LocalStore(app)
    private val worker = Executors.newSingleThreadExecutor()
    private val main = Handler(Looper.getMainLooper())
    private val saved = Radio.entries.associateWith { Readings() }.toMutableMap()
    private val changed = mutableSetOf<String>()
    // Addresses that announced a service during a sweep without answering the ping.
    private val announced = mutableSetOf<String>()
    private var found: Problem? = null
    private val wifi = app.getSystemService(WifiManager::class.java)
    private var ble: BluetoothLeScanner? = null
    private var callback: ScanCallback? = null
    private var receiver: BroadcastReceiver? = null
    private var ping: Ping? = null
    private var lan: Lan? = null
    private var classic: BluetoothAdapter? = null
    private var started = 0L
    private var scanWhenLoaded = false
    private val current get() = ui.value.radio

    init {
        worker.execute {
            Directory.load(app.assets.open("identity.tsv"))
            val result = runCatching { Radio.entries.associateWith(db::load) }
            main.post {
                result.getOrNull()?.let { saved.putAll(it) }
                ui.update { it.copy(busy = false, storageError = result.isFailure) }
                select(Radio.LAN, false)
                if (scanWhenLoaded) requestScan()
            }
        }
    }

    /** Scan the network as soon as the saved list is there, for the quick settings tile. */
    fun requestScan() {
        scanWhenLoaded = ui.value.busy
        if (scanWhenLoaded || ui.value.seconds > 0) return
        select(Radio.LAN, false)
        start()
    }

    /** Picks up what a background check saved while the app was not in front. */
    fun reload() {
        if (ui.value.busy || ui.value.seconds > 0 || ui.value.demo) return
        worker.execute {
            val result = runCatching { db.load(Radio.LAN) }.getOrNull() ?: return@execute
            main.post {
                if (ui.value.seconds > 0) return@post
                saved[Radio.LAN] = result
                if (current == Radio.LAN && !ui.value.demo) ui.update { it.copy(rows = result.sorted()) }
            }
        }
    }

    fun setKnown(addresses: Collection<String>, known: Boolean) {
        val radio = current
        val simulated = ui.value.demo
        val list = if (simulated) Readings(ui.value.rows) else saved.getValue(radio)
        val edited = addresses.mapNotNull { list.setKnown(it, known) }
        ui.update { it.copy(rows = list.sorted()) }
        if (!simulated) worker.execute {
            if (runCatching { db.save(radio, edited) }.isFailure) ui.update { it.copy(storageError = true) }
        }
    }

    fun notice(id: Int) = ui.update { it.copy(message = ui(id)) }

    fun select(radio: Radio, simulated: Boolean) {
        stop()
        val rows = if (simulated) demo(radio, System.currentTimeMillis()).sorted() else saved.getValue(radio).sorted()
        val hint = ui(if (simulated) R.string.msg_demo else R.string.msg_ready)
        ui.update { it.copy(replies = null, radio = radio, demo = simulated, rows = rows, message = hint, problem = null) }
    }

    fun personalize(address: String, alias: String?, favorite: Boolean) {
        val radio = current
        val simulated = ui.value.demo
        val list = if (simulated) Readings(ui.value.rows) else saved.getValue(radio)
        val edited = list.personalize(address, alias, favorite) ?: return
        ui.update { it.copy(rows = list.sorted()) }
        if (!simulated) worker.execute {
            if (runCatching { db.save(radio, listOf(edited)) }.isFailure)
                ui.update { it.copy(storageError = true) }
        }
    }

    fun annotate(ip: String, kind: String, value: String) {
        if (current != Radio.LAN || ui.value.demo || ui.value.busy) return
        val list = saved.getValue(current)
        val row = list.annotate(ip, kind, value) ?: return
        ui.update { it.copy(rows = list.sorted()) }
        worker.execute {
            if (runCatching { db.save(Radio.LAN, listOf(row)) }.isFailure)
                ui.update { it.copy(storageError = true) }
        }
    }

    fun clear() {
        val radio = current
        if (ui.value.demo || ui.value.busy || ui.value.seconds > 0) return
        ui.update { it.copy(busy = true, replies = null) }
        worker.execute {
            val success = runCatching { db.clear(radio) }.isSuccess
            main.post {
                if (success) saved[radio] = Readings()
                ui.update { it.copy(busy = false, rows = saved.getValue(radio).sorted(),
                    message = ui(if (success) R.string.msg_cleared else R.string.msg_clear_failed), problem = null) }
            }
        }
    }

    fun permissions(): Array<String> =
        if (current == Radio.LAN) emptyArray()
        else if (current == Radio.WIFI) arrayOf(ACCESS_COARSE_LOCATION, ACCESS_FINE_LOCATION)
        else arrayOf(BLUETOOTH_SCAN, BLUETOOTH_CONNECT)

    fun allowed() = permissions().all { app.checkSelfPermission(it) == PackageManager.PERMISSION_GRANTED }

    fun start() {
        if (ui.value.busy || ui.value.seconds > 0) return
        if (ui.value.demo) return select(current, true)
        if (!allowed()) {
            ui.update { it.copy(problem = Problem.PERMISSION) }
            return
        }
        if (ACCESS_FINE_LOCATION in permissions() &&
            app.getSystemService(LocationManager::class.java)?.isLocationEnabled != true) {
            ui.update { it.copy(problem = Problem.LOCATION) }
            return
        }
        started = SystemClock.elapsedRealtime()
        changed.clear()
        announced.clear()
        found = null
        if (current == Radio.LAN) return scanLan()
        ui.update { it.copy(seconds = 15, replies = null, problem = null, message = ui(R.string.msg_scanning)) }
        try {
            when (current) {
                Radio.WIFI -> startWifi()
                Radio.BLE -> startBle()
                Radio.CLASSIC -> startClassic()
                Radio.LAN -> Unit
            }
            if (ui.value.seconds > 0) main.postDelayed(tick, 1000)
        } catch (_: SecurityException) {
            stop(problem = Problem.PERMISSION)
        } catch (_: IllegalStateException) {
            stop(problem = if (current == Radio.WIFI) Problem.WIFI else Problem.BLUETOOTH)
        }
    }

    private val tick = object : Runnable {
        override fun run() {
            if (ui.value.seconds == 0) return
            val left = 15 - ((SystemClock.elapsedRealtime() - started) / 1000).toInt()
            if (left <= 0) return stop(ui(R.string.msg_complete), found ?: when {
                current == Radio.WIFI -> Problem.THROTTLED
                changed.isEmpty() -> Problem.NOTHING
                else -> null
            })
            ui.update { it.copy(seconds = left, rows = saved.getValue(current).sorted()) }
            main.postDelayed(this, 1000)
        }
    }

    private fun record(address: String?, name: String?, detail: String, signal: Int?, elapsed: Long) {
        if (address == null || elapsed <= 0) return
        val time = System.currentTimeMillis() - (SystemClock.elapsedRealtime() - elapsed).coerceAtLeast(0)
        if (saved.getValue(current).add(address, name, detail, signal, time)) changed.add(address)
    }

    @Suppress("DEPRECATION")
    private fun startWifi() {
        val manager = wifi ?: return stop(problem = Problem.WIFI)
        if (!manager.isWifiEnabled) return stop(problem = Problem.WIFI)
        val listener = object : BroadcastReceiver() {
            override fun onReceive(context: Context, intent: Intent) {
                if (receiver !== this || intent.action != WifiManager.SCAN_RESULTS_AVAILABLE_ACTION) return
                if (!intent.getBooleanExtra(WifiManager.EXTRA_RESULTS_UPDATED, false))
                    return stop(problem = Problem.THROTTLED)
                try {
                    for (r in manager.scanResults) {
                        val time = r.timestamp / 1000
                        if (time >= started) record(r.BSSID, r.SSID, wifiDetail(r.frequency, r.capabilities.orEmpty()) + wifiWidth(r.channelWidth), r.level, time)
                    }
                    stop(ui(R.string.msg_complete), if (changed.isEmpty()) Problem.NOTHING else null)
                } catch (_: SecurityException) { stop(problem = Problem.PERMISSION) }
            }
        }
        val filter = IntentFilter(WifiManager.SCAN_RESULTS_AVAILABLE_ACTION)
        app.registerReceiver(listener, filter, Context.RECEIVER_NOT_EXPORTED)
        receiver = listener
        if (!manager.startScan()) stop(problem = Problem.THROTTLED)
    }

    /** The main LAN action: ping the subnet and collect announced services, or only the latter if ping cannot run. */
    private fun scanLan() {
        val cm = app.getSystemService(ConnectivityManager::class.java)
        val network = cm.activeNetwork
        val caps = cm.getNetworkCapabilities(network)
        val status = cm.status(network)
        val local = status.local
        val source = local?.address as? java.net.Inet4Address
        if (network == null || caps == null || !(caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ||
                caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET))) {
            ui.update { it.copy(problem = Problem.LAN, replies = null, message = { res -> status.report(res::getString) }) }
            return
        }
        val targets = if (source == null || status.blockers.isNotEmpty()) emptyList()
            else neighbors(source, local.prefix)
        if (source == null || targets.isEmpty()) return discover(Problem.PING)
        val scope = if (local.prefix < 24) ui(R.string.subnet_24) else ui(R.string.subnet, local.prefix)
        ui.update { it.copy(seconds = 1, pingTotal = targets.size, pingDone = 0, replies = emptySet(), problem = null,
            message = { res -> res.getString(R.string.msg_pinging, scope(res), targets.size) }) }
        var errors = 0
        val session = Ping(network, source)
        ping = session
        // Supplement replies with local DNS-SD data. These are never counted as ping replies.
        val list = saved.getValue(Radio.LAN)
        val hints = mutableMapOf<String, MutableList<Pair<ServiceHints, String>>>()
        fun enrich(ip: String, hint: ServiceHints, service: String) {
            list.addLan(ip, hint.name, service, System.currentTimeMillis(), true)
            list.enrich(ip, hint)
        }
        app.getSystemService(NsdManager::class.java)?.let { manager ->
            lan = Lan(manager, network) { ip, hint, service ->
                if (ip in changed) enrich(ip, hint, service)
                else hints.getOrPut(ip) { mutableListOf() }.add(hint to service)
            }
            lan?.start()
        }
        val gateways = cm.getLinkProperties(network)?.routes.orEmpty().filter { it.isDefaultRoute }
            .mapNotNull { it.gateway?.hostAddress }
        // Devices that block ping still count when they announce a service or are the gateway.
        fun addSilent() {
            gateways.filterNot { it in changed }.forEach {
                list.addLan(it, null, "Configured gateway", System.currentTimeMillis(), false)
                announced.add(it)
            }
            hints.forEach { (ip, services) ->
                services.forEach { (hint, service) -> enrich(ip, hint, service) }
                announced.add(ip)
            }
            hints.clear()
        }
        session.start(targets) { ip, micros, error, hostname ->
            if (error) errors++
            val done = ui.value.pingDone + 1
            if (micros != null && list.pingReply(ip, micros, System.currentTimeMillis())) {
                changed.add(ip)
                if (hostname != null) list.enrich(ip, hostname = hostname)
                if (ip in gateways) list.addLan(ip, null, "Configured gateway", System.currentTimeMillis(), true)
                hints.remove(ip)?.forEach { (hint, service) -> enrich(ip, hint, service) }
            }
            val replies = changed.size
            val failed = errors
            val summary: UiText = { res ->
                val text = res.getString(R.string.msg_progress, scope(res), done, targets.size, replies)
                if (failed == 0) text else res.getString(R.string.msg_errors, text, failed)
            }
            ui.update { it.copy(pingDone = done, message = summary,
                replies = if (micros == null) it.replies else changed.toSet(),
                rows = if (micros == null) it.rows else saved.getValue(Radio.LAN).sorted()) }
            when {
                errors == done && done >= minOf(10, targets.size) -> {
                    addSilent()
                    stop(summary, Problem.PING)
                }
                done == targets.size -> {
                    addSilent()
                    stop(summary, if ((changed + announced).all { it in gateways }) Problem.NOTHING else null)
                }
                done % 10 == 0 && cm.activeNetwork != network -> stop(ui(R.string.msg_stopped), Problem.LAN)
            }
        }
    }

    /** Announced services and the gateway only, without pinging anything. */
    fun discover(reason: Problem? = null) {
        if (current != Radio.LAN || ui.value.run { busy || demo || seconds > 0 }) return
        val cm = app.getSystemService(ConnectivityManager::class.java)
        val network = cm.activeNetwork
        val caps = cm.getNetworkCapabilities(network)
        if (network == null || caps == null || !(caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ||
                caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET))) {
            ui.update { it.copy(problem = Problem.LAN, replies = null) }
            return
        }
        started = SystemClock.elapsedRealtime()
        changed.clear()
        announced.clear()
        found = reason
        ui.update { it.copy(seconds = 15, replies = null, problem = null, message = ui(R.string.msg_scanning)) }
        fun found(ip: String, hint: ServiceHints?, service: String) {
            val list = saved.getValue(Radio.LAN)
            if (list.addLan(ip, hint?.name, service, System.currentTimeMillis(), ip in changed)) {
                if (hint != null) list.enrich(ip, hint)
                changed.add(ip)
            }
        }
        cm.getLinkProperties(network)?.routes?.filter { it.isDefaultRoute }?.forEach { route ->
            route.gateway?.hostAddress?.let { found(it, null, "Configured gateway") }
        }
        app.getSystemService(NsdManager::class.java)?.let { manager ->
            lan = Lan(manager, network, ::found)
            lan?.start()
        }
        main.postDelayed(tick, 1000)
    }

    @Suppress("DEPRECATION")
    private fun startClassic() {
        val adapter = app.getSystemService(BluetoothManager::class.java)?.adapter
            ?: return stop(problem = Problem.BLUETOOTH)
        if (!adapter.isEnabled) return stop(problem = Problem.BLUETOOTH)
        if (adapter.isDiscovering) return stop(problem = Problem.THROTTLED)
        val listener = object : BroadcastReceiver() {
            override fun onReceive(context: Context, intent: Intent) {
                if (receiver !== this || intent.action != BluetoothDevice.ACTION_FOUND) return
                val device = intent.getParcelableExtra<BluetoothDevice>(BluetoothDevice.EXTRA_DEVICE) ?: return
                val kind = intent.getParcelableExtra<BluetoothClass>(BluetoothDevice.EXTRA_CLASS)
                val rssi = intent.getShortExtra(BluetoothDevice.EXTRA_RSSI, Short.MIN_VALUE).toInt()
                val label = when (kind?.majorDeviceClass) {
                    BluetoothClass.Device.Major.AUDIO_VIDEO -> "Audio / video"
                    BluetoothClass.Device.Major.PHONE -> "Phone"
                    BluetoothClass.Device.Major.COMPUTER -> "Computer"
                    BluetoothClass.Device.Major.PERIPHERAL -> "Peripheral"
                    else -> "Bluetooth Classic"
                }
                val name = intent.getStringExtra(BluetoothDevice.EXTRA_NAME)?.takeIf { it.isNotBlank() }
                    ?: runCatching { device.name }.getOrNull()
                record(device.address, name,
                    label, rssi.takeIf { it in -127..-1 }, SystemClock.elapsedRealtime())
            }
        }
        val filter = IntentFilter(BluetoothDevice.ACTION_FOUND)
        app.registerReceiver(listener, filter, Context.RECEIVER_EXPORTED)
        receiver = listener
        if (!adapter.startDiscovery()) return stop(problem = Problem.BLUETOOTH)
        classic = adapter
    }

    private fun startBle() {
        val scanner = app.getSystemService(BluetoothManager::class.java)?.adapter?.bluetoothLeScanner
            ?: return stop(problem = Problem.BLUETOOTH)
        val listener = object : ScanCallback() {
            override fun onScanResult(type: Int, result: ScanResult) {
                if (callback !== this) return
                try {
                    val ad = result.scanRecord
                    val ids = ad?.manufacturerSpecificData
                    val company = if (ids != null && ids.size() > 0) ids.keyAt(0) else null
                    val detail = bleDetail(company, ad?.serviceUuids.orEmpty().map { it.toString() },
                        result.isConnectable, ad?.txPowerLevel)
                    record(result.device.address, ad?.deviceName?.takeIf { it.isNotBlank() } ?: result.device.name, detail, result.rssi,
                        result.timestampNanos / 1_000_000)
                } catch (_: SecurityException) { stop(problem = Problem.PERMISSION) }
            }
            override fun onScanFailed(errorCode: Int) {
                if (callback === this) stop(problem = Problem.BLUETOOTH)
            }
        }
        ble = scanner
        callback = listener
        scanner.startScan(null, ScanSettings.Builder().setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY).build(), listener)
    }

    fun stop(message: UiText = ui(R.string.msg_stopped), problem: Problem? = null) {
        if (ui.value.seconds == 0) return
        val wasPing = ping != null
        ping?.close()
        ping = null
        main.removeCallbacks(tick)
        receiver?.let { app.unregisterReceiver(it) }
        receiver = null
        classic?.let { runCatching { it.cancelDiscovery() } }
        classic = null
        val summary = lan?.close()
        lan = null
        val previous = callback
        callback = null
        if (previous != null) runCatching { ble?.stopScan(previous) }
        ble = null
        val radio = current
        val rows = saved.getValue(radio).sorted()
        val updates = rows.filter { it.address in changed || it.address in announced }
        val count = updates.size
        val text: UiText = if (wasPing) message else { res ->
            val parts = listOfNotNull(message(res), summary?.invoke(res)).joinToString(" ")
            res.getString(R.string.msg_updated, parts, count)
        }
        ui.update { it.copy(seconds = 0, pingTotal = 0, rows = rows, message = text, problem = problem) }
        if (updates.isNotEmpty()) worker.execute {
            if (runCatching { db.save(radio, updates) }.isFailure) ui.update { it.copy(storageError = true) }
        }
    }

    private fun inventories(): Set<String> =
        app.getSharedPreferences("inventories", Context.MODE_PRIVATE).getStringSet("names", null).orEmpty() + "Default"

    private fun <T> withInventory(name: String, use: (LocalStore) -> T): T =
        LocalStore(app, inventoryFile(name)).use(use)

    /** Runs a backup task on the database worker and reports how many entries it handled. */
    private fun backup(success: Int, task: () -> Int) {
        if (ui.value.busy || ui.value.seconds > 0) return
        ui.update { it.copy(busy = true) }
        worker.execute {
            val result = runCatching(task)
            val reload = runCatching { Radio.entries.associateWith(db::load) }
            main.post {
                reload.getOrNull()?.let { saved.putAll(it) }
                ui.update { it.copy(busy = false) }
                select(current, false)
                val count = result.getOrNull()
                ui.update { it.copy(message = if (count == null) ui(R.string.backup_failed) else ui(success, count)) }
            }
        }
    }

    fun exportBackup(target: Uri) = backup(R.string.backup_exported) {
        val all = inventories().associateWith { name ->
            withInventory(name) { store -> Radio.entries.associateWith { store.load(it).sorted() } }
        }
        app.contentResolver.openOutputStream(target, "wt")!!.use { it.write(encodeBackup(all).toByteArray()) }
        all.values.sumOf { radios -> radios.values.sumOf { it.size } }
    }

    fun importBackup(source: Uri) = backup(R.string.backup_imported) {
        val bytes = app.contentResolver.openInputStream(source)!!.use { input ->
            val buffer = ByteArrayOutputStream()
            val chunk = ByteArray(65536)
            while (true) {
                val n = input.read(chunk)
                if (n < 0) break
                check(buffer.size() + n <= 32 * 1024 * 1024)
                buffer.write(chunk, 0, n)
            }
            buffer.toByteArray()
        }
        val restored = decodeBackup(bytes.decodeToString())
        for ((name, radios) in restored) withInventory(name) { store ->
            for ((radio, rows) in radios) {
                val current = store.load(radio).sorted().associateBy { it.address }
                store.save(radio, rows.map { merge(current[it.address], it) })
            }
        }
        app.getSharedPreferences("inventories", Context.MODE_PRIVATE).edit()
            .putStringSet("names", inventories() + restored.keys).apply()
        restored.values.sumOf { radios -> radios.values.sumOf { it.size } }
    }

    override fun onCleared() {
        stop()
        worker.execute { db.close() }
        worker.shutdown()
    }
}
