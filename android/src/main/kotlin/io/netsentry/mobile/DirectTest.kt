package io.netsentry.mobile

import android.Manifest
import android.annotation.SuppressLint
import android.content.pm.PackageManager
import android.net.wifi.p2p.WifiP2pManager
import android.os.Looper
import androidx.activity.compose.LocalActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import kotlinx.coroutines.delay

@SuppressLint("MissingPermission")
@Composable
fun DirectTest() {
    val activity = LocalActivity.current as MainActivity
    val manager = remember { activity.getSystemService(WifiP2pManager::class.java) }
    var mode by remember { mutableStateOf("") }
    var pending by remember { mutableStateOf("") }
    var message by remember { mutableStateOf("") }
    var peers by remember { mutableStateOf(emptyList<String>()) }
    var left by remember { mutableIntStateOf(0) }
    val permission = Manifest.permission.NEARBY_WIFI_DEVICES
    val request = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        if (granted) mode = pending else message = "Allow Nearby devices to use Wi-Fi Direct."
    }
    fun begin(value: String) {
        peers = emptyList()
        message = ""
        pending = value
        if (activity.checkSelfPermission(permission) == PackageManager.PERMISSION_GRANTED) mode = value
        else request.launch(permission)
    }
    Text("Wi-Fi Direct · 90 seconds")
    if (manager == null || !activity.packageManager.hasSystemFeature(PackageManager.FEATURE_WIFI_DIRECT)) {
        Text("Wi-Fi Direct unavailable on this device.")
        return
    }
    if (mode.isEmpty()) {
        Text("Scan for peers or let other nearby devices discover this phone. No connection or pairing.")
        TextButton(onClick = { begin("scan") }) { Text("Find Wi-Fi Direct peers") }
        TextButton(onClick = { begin("listen") }) { Text("Make discoverable for PC test") }
    } else {
        TextButton(onClick = { mode = ""; message = "Stopped." }) { Text("Stop · ${left}s") }
    }
    Text(message)
    peers.forEach { Text(it) }
    if (mode.isEmpty()) return
    val listening = mode == "listen"
    DisposableEffect(mode) {
        var active = true
        fun fail(reason: String) { if (active) { mode = ""; message = reason } }
        val channel = runCatching { manager.initialize(activity, Looper.getMainLooper()) {
            fail("Wi-Fi Direct channel closed.")
        } }.getOrNull()
        val lifecycle = activity.lifecycle
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_STOP) fail("Stopped when the app left the foreground.")
        }
        lifecycle.addObserver(observer)
        val listener = object : WifiP2pManager.ActionListener {
            override fun onSuccess() {
                if (!active) return
                message = if (listening) "Listening. Click Test discovery now on the PC’s Nearby page."
                    else "Scanning for peers…"
            }
            override fun onFailure(reason: Int) = fail(when (reason) {
                WifiP2pManager.BUSY -> "Wi-Fi Direct busy. Retry shortly."
                WifiP2pManager.P2P_UNSUPPORTED -> "Wi-Fi Direct unsupported."
                else -> "Android declined Wi-Fi Direct ($reason). Check Wi-Fi and Location."
            })
        }
        if (channel == null) fail("Cannot open Wi-Fi Direct.")
        else runCatching {
            if (listening) manager.startListening(channel, listener)
            else manager.discoverPeers(channel, listener)
        }.onFailure { fail(it.message ?: "Wi-Fi Direct unavailable.") }
        val handler = android.os.Handler(Looper.getMainLooper())
        val poll = object : Runnable {
            override fun run() {
                if (!active || channel == null) return
                runCatching { manager.requestPeers(channel) { list ->
                    if (active) peers = list.deviceList.map { it.deviceName.ifBlank { it.deviceAddress } }
                } }.onFailure { fail("Peer list unavailable.") }
                if (active) handler.postDelayed(this, 3000)
            }
        }
        if (!listening) handler.postDelayed(poll, 2000)
        onDispose {
            active = false
            lifecycle.removeObserver(observer)
            handler.removeCallbacks(poll)
            if (channel != null) {
                runCatching {
                    if (listening) manager.stopListening(channel, null)
                    else manager.stopPeerDiscovery(channel, null)
                }
                channel.close()
            }
        }
    }
    LaunchedEffect(mode) {
        for (i in 90 downTo 1) { left = i; delay(1000) }
        message = if (listening) "Listen test complete." else "Android listed ${peers.size} peers."
        mode = ""
    }
}
