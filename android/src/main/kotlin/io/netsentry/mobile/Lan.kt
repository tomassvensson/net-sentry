package io.netsentry.mobile

import android.net.Network
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.os.Build
import android.os.Handler
import android.os.Looper

/** One foreground session. Older Android releases only resolve one service at a time. */
@Suppress("DEPRECATION")
class Lan(private val manager: NsdManager, private val network: Network,
          private val found: (String, ServiceHints, String) -> Unit) {
    private val main = Handler(Looper.getMainLooper())
    private val listeners = mutableListOf<NsdManager.DiscoveryListener>()
    private val queue = ArrayDeque<Pair<NsdServiceInfo, String>>()
    private val seen = mutableSetOf<Pair<String, String>>()
    private var resolving = false
    private var closed = false
    private var failures = 0
    private var resolved = 0

    fun start() {
        for ((type, label) in mapOf("ipp" to "Printing", "ipps" to "Secure printing",
            "airplay" to "AirPlay", "googlecast" to "Cast", "smb" to "File sharing",
            "http" to "Web", "https" to "Secure web", "raop" to "Audio",
            "hap" to "HomeKit", "workstation" to "Computer")) {
            val listener = object : NsdManager.DiscoveryListener {
                override fun onDiscoveryStarted(type: String) {}
                override fun onDiscoveryStopped(type: String) {}
                override fun onStopDiscoveryFailed(type: String, code: Int) {}
                override fun onStartDiscoveryFailed(type: String, code: Int) {
                    main.post { failures++ }
                }
                override fun onServiceLost(info: NsdServiceInfo) {}
                override fun onServiceFound(info: NsdServiceInfo) {
                    main.post {
                        if (!closed && seen.size < 512 && seen.add(type to info.serviceName)) {
                            queue.addLast(info to label)
                            next()
                        }
                    }
                }
            }
            try {
                val service = "_$type._tcp."
                if (Build.VERSION.SDK_INT >= 33)
                    manager.discoverServices(service, NsdManager.PROTOCOL_DNS_SD, network,
                        { task -> main.post(task) }, listener)
                else manager.discoverServices(service, NsdManager.PROTOCOL_DNS_SD, listener)
                listeners.add(listener)
            } catch (_: RuntimeException) { failures++ }
        }
    }

    private fun next() {
        if (closed || resolving || queue.isEmpty()) return
        val (info, label) = queue.removeFirst()
        resolving = true
        val callback = object : NsdManager.ResolveListener {
            override fun onResolveFailed(service: NsdServiceInfo, code: Int) = finish(null)
            override fun onServiceResolved(service: NsdServiceInfo) = finish(service)
            fun finish(service: NsdServiceInfo?) {
                main.post {
                    if (closed) return@post
                    resolving = false
                    val address = service?.host?.hostAddress
                    if (service != null && address != null) {
                        resolved++
                        val hints = serviceHints(service.serviceName, service.attributes)
                        val evidence = listOfNotNull("$label · ${service.port}", hints.model?.let { "Model $it" },
                            hints.os?.let { "OS $it" })
                        found(address, hints, evidence.joinToString(" · "))
                    } else failures++
                    next()
                }
            }
        }
        try { manager.resolveService(info, callback) }
        catch (_: RuntimeException) { callback.finish(null) }
    }

    fun close(): UiText {
        closed = true
        listeners.forEach { runCatching { manager.stopServiceDiscovery(it) } }
        queue.clear()
        val pending = seen.size - resolved
        val found = resolved
        val failed = failures
        return { text ->
            listOfNotNull(
                if (found == 0) text.getString(R.string.lan_none) else text.getString(R.string.lan_resolved, found),
                if (pending > 0) text.getString(R.string.lan_pending, pending) else null,
                if (failed > 0) text.getString(R.string.lan_errors, failed) else null
            ).joinToString(" ")
        }
    }
}
