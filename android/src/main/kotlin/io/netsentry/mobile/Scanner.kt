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
import android.location.LocationManager
import android.net.wifi.WifiManager
import android.os.*
import androidx.lifecycle.AndroidViewModel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import java.util.concurrent.Executors

data class Screen(
    val radio: Radio = Radio.LAN, val demo: Boolean = false, val busy: Boolean = true,
    val pingTotal: Int = 0, val pingDone: Int = 0, val replies: Set<String>? = null,
    val seconds: Int = 0, val rows: List<Reading> = emptyList(),
    val message: String = "Loading saved readings…", val storageError: Boolean = false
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
    private val wifi = app.getSystemService(WifiManager::class.java)
    private var ble: BluetoothLeScanner? = null
    private var callback: ScanCallback? = null
    private var receiver: BroadcastReceiver? = null
    private var ping: Ping? = null
    private var lan: Lan? = null
    private var classic: BluetoothAdapter? = null
    private var started = 0L
    private val current get() = ui.value.radio

    init {
        worker.execute {
            Directory.load(app.assets.open("identity.tsv"))
            val result = runCatching { Radio.entries.associateWith(db::load) }
            main.post {
                result.getOrNull()?.let { saved.putAll(it) }
                ui.update { it.copy(busy = false, storageError = result.isFailure) }
                select(Radio.LAN, false)
            }
        }
    }

    fun select(radio: Radio, simulated: Boolean) {
        stop()
        val rows = if (simulated) demo(radio, System.currentTimeMillis()).sorted() else saved.getValue(radio).sorted()
        val hint = when {
            simulated -> "Generated readings only. Your saved results are separate."
            radio == Radio.WIFI -> "Scan access points with precise location enabled."
            radio == Radio.LAN -> "Find the configured gateway and Bonjour services on your LAN."
            radio == Radio.CLASSIC -> "Find discoverable Bluetooth devices. Audio may briefly stutter."
            else -> "Listen for nearby BLE advertisements for 15 seconds."
        }
        ui.update { it.copy(replies = null, radio = radio, demo = simulated, rows = rows, message = hint) }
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
                    message = if (success) "Saved readings cleared." else "Couldn't clear the database.") }
            }
        }
    }

    fun permissions(): Array<String> =
        if (current == Radio.LAN) emptyArray()
        else if (current != Radio.WIFI && Build.VERSION.SDK_INT >= 31) arrayOf(BLUETOOTH_SCAN, BLUETOOTH_CONNECT)
        else arrayOf(ACCESS_COARSE_LOCATION, ACCESS_FINE_LOCATION)

    fun allowed() = permissions().all { app.checkSelfPermission(it) == PackageManager.PERMISSION_GRANTED }

    fun start() {
        if (ui.value.busy || ui.value.seconds > 0) return
        if (ui.value.demo) return select(current, true)
        if (!allowed()) {
            ui.update { it.copy(message = "Permission denied. Check app permissions in Settings.") }
            return
        }
        if (ACCESS_FINE_LOCATION in permissions() &&
            app.getSystemService(LocationManager::class.java)?.isLocationEnabled != true) {
            ui.update { it.copy(message = "Turn on Location in Android settings and retry.") }
            return
        }
        started = SystemClock.elapsedRealtime()
        changed.clear()
        ui.update { it.copy(seconds = 15, replies = null, message = "Scanning ${current.title}…") }
        try {
            when (current) {
                Radio.WIFI -> startWifi()
                Radio.BLE -> startBle()
                Radio.CLASSIC -> startClassic()
                Radio.LAN -> startLan()
            }
            if (ui.value.seconds > 0) main.postDelayed(tick, 1000)
        } catch (_: SecurityException) {
            stop("Android denied access. Check app permissions.")
        } catch (_: IllegalStateException) {
            stop("Radio unavailable. Check your wireless settings.")
        }
    }

    private val tick = object : Runnable {
        override fun run() {
            if (ui.value.seconds == 0) return
            val left = 15 - ((SystemClock.elapsedRealtime() - started) / 1000).toInt()
            if (left <= 0) return stop(when {
                current == Radio.WIFI -> "No Wi-Fi update received."
                current == Radio.LAN -> "LAN scan finished."
                changed.isNotEmpty() -> "Scan complete."
                current == Radio.BLE -> "No BLE advertisements heard."
                else -> "No discoverable Bluetooth devices found."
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
        val manager = wifi ?: return stop("No Wi-Fi adapter available.")
        if (!manager.isWifiEnabled) return stop("Turn on Wi-Fi to scan.")
        val listener = object : BroadcastReceiver() {
            override fun onReceive(context: Context, intent: Intent) {
                if (receiver !== this || intent.action != WifiManager.SCAN_RESULTS_AVAILABLE_ACTION) return
                if (!intent.getBooleanExtra(WifiManager.EXTRA_RESULTS_UPDATED, false))
                    return stop("No fresh Wi-Fi results. Try again later.")
                try {
                    for (r in manager.scanResults) {
                        val time = r.timestamp / 1000
                        if (time >= started) record(r.BSSID, r.SSID, wifiDetail(r.frequency, r.capabilities.orEmpty()) + wifiWidth(r.channelWidth), r.level, time)
                    }
                    stop("Wi-Fi scan complete.")
                } catch (_: SecurityException) { stop("Wi-Fi access denied.") }
            }
        }
        val filter = IntentFilter(WifiManager.SCAN_RESULTS_AVAILABLE_ACTION)
        if (Build.VERSION.SDK_INT >= 33) app.registerReceiver(listener, filter, Context.RECEIVER_NOT_EXPORTED)
        else app.registerReceiver(listener, filter)
        receiver = listener
        if (!manager.startScan()) stop("Android limited scanning. Try again later.")
    }

    fun pingLan() {
        if (current != Radio.LAN || ui.value.run { busy || demo || seconds > 0 }) return
        val cm = app.getSystemService(ConnectivityManager::class.java)
        val network = cm.activeNetwork
        val status = cm.status(network)
        val local = status.local
        val source = local?.address as? java.net.Inet4Address
        if (network == null || source == null || status.blockers.isNotEmpty()) {
            ui.update { it.copy(message = status.report(), replies = null) }
            return
        }
        val targets = neighbors(source, local.prefix)
        if (targets.isEmpty()) {
            ui.update { it.copy(message = "No other usable addresses on this subnet.") }
            return
        }
        changed.clear()
        val scope = if (local.prefix < 24) "Local /24 only" else "Local /${local.prefix}"
        ui.update { it.copy(seconds = 1, pingTotal = targets.size, pingDone = 0, replies = emptySet(),
            message = "$scope · Pinging ${targets.size} addresses…") }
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
        session.start(targets) { ip, micros, error, hostname ->
            if (error) errors++
            val done = ui.value.pingDone + 1
            if (micros != null && list.pingReply(ip, micros, System.currentTimeMillis())) {
                changed.add(ip)
                if (hostname != null) list.enrich(ip, hostname = hostname)
                if (ip in gateways) list.addLan(ip, null, "Configured gateway", System.currentTimeMillis(), true)
                hints.remove(ip)?.forEach { (hint, service) -> enrich(ip, hint, service) }
            }
            val summary = "$scope · $done/${targets.size} checked · ${changed.size} replies" +
                if (errors == 0) "" else " · $errors errors"
            ui.update { it.copy(pingDone = done, message = summary,
                replies = if (micros == null) it.replies else changed.toSet(),
                rows = if (micros == null) it.rows else saved.getValue(Radio.LAN).sorted()) }
            when {
                errors == done && done >= minOf(10, targets.size) -> stop("Ping unavailable on this network or Android build.")
                done == targets.size -> stop(if (changed.isEmpty()) "$summary. Devices can block ping." else summary)
                done % 10 == 0 && cm.activeNetwork != network -> stop("Network changed. Ping stopped.")
            }
        }
    }

    private fun startLan() {
        val cm = app.getSystemService(ConnectivityManager::class.java)
        val network = cm.activeNetwork ?: return stop("Connect to your local network first.")
        val caps = cm.getNetworkCapabilities(network)
        if (caps == null || !(caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ||
                caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)))
            return stop("Use a Wi-Fi or Ethernet connection for LAN discovery.")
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
        val manager = app.getSystemService(NsdManager::class.java)
            ?: return stop("Bonjour discovery unavailable.")
        lan = Lan(manager, network, ::found)
        lan?.start()
    }

    @Suppress("DEPRECATION")
    private fun startClassic() {
        val adapter = app.getSystemService(BluetoothManager::class.java)?.adapter
            ?: return stop("No Bluetooth adapter.")
        if (!adapter.isEnabled) return stop("Turn on Bluetooth first.")
        if (adapter.isDiscovering) return stop("Another discovery is running. Retry shortly.")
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
        if (Build.VERSION.SDK_INT >= 33) app.registerReceiver(listener, filter, Context.RECEIVER_EXPORTED)
        else app.registerReceiver(listener, filter)
        receiver = listener
        if (!adapter.startDiscovery()) return stop("Bluetooth discovery could not start.")
        classic = adapter
    }

    private fun startBle() {
        val scanner = app.getSystemService(BluetoothManager::class.java)?.adapter?.bluetoothLeScanner
            ?: return stop("Bluetooth LE unavailable. Check that Bluetooth is on.")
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
                } catch (_: SecurityException) { stop("Bluetooth access denied.") }
            }
            override fun onScanFailed(errorCode: Int) {
                if (callback === this) stop("Bluetooth error $errorCode. Wait a moment and retry.")
            }
        }
        ble = scanner
        callback = listener
        scanner.startScan(null, ScanSettings.Builder().setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY).build(), listener)
    }

    fun stop(message: String = "Scan stopped.") {
        if (ui.value.seconds == 0) return
        val wasPing = ping != null
        ping?.close()
        ping = null
        main.removeCallbacks(tick)
        receiver?.let { app.unregisterReceiver(it) }
        receiver = null
        classic?.let { runCatching { it.cancelDiscovery() } }
        classic = null
        val summary = lan?.close().orEmpty()
        lan = null
        val previous = callback
        callback = null
        if (previous != null) runCatching { ble?.stopScan(previous) }
        ble = null
        val radio = current
        val rows = saved.getValue(radio).sorted()
        val updates = rows.filter { it.address in changed }
        ui.update { it.copy(seconds = 0, pingTotal = 0, rows = rows, message = if (wasPing) message else "$message $summary ${updates.size} updated.") }
        if (updates.isNotEmpty()) worker.execute {
            if (runCatching { db.save(radio, updates) }.isFailure) ui.update { it.copy(storageError = true) }
        }
    }

    override fun onCleared() {
        stop()
        worker.execute { db.close() }
        worker.shutdown()
    }
}
