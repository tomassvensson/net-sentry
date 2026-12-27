package io.netsentry.mobile

import androidx.core.content.edit
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import androidx.work.*
import java.net.Inet4Address
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/**
 * Tells one local network from another without the location permission that the Wi-Fi name needs.
 * Many networks share a gateway address, so DNS servers, domain and IPv6 router are included.
 */
fun fingerprint(subnet: String, gateways: List<String>, dns: List<String>, domain: String?) =
    listOf(subnet, gateways.sorted().joinToString(), dns.sorted().joinToString(), domain.orEmpty()).joinToString("|")

private fun ConnectivityManager.fingerprintOf(network: Network): String? {
    val caps = getNetworkCapabilities(network) ?: return null
    if (!caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) &&
        !caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) return null
    val links: LinkProperties = getLinkProperties(network) ?: return null
    val local = status(network).local ?: return null
    val bytes = java.nio.ByteBuffer.wrap(local.address.address).int and (-1 shl (32 - local.prefix))
    return fingerprint("$bytes/${local.prefix}",
        links.routes.filter { it.isDefaultRoute }.mapNotNull { it.gateway?.hostAddress?.substringBefore('%') },
        links.dnsServers.mapNotNull { it.hostAddress }, links.domains)
}

data class Sweep(val replies: Map<String, Pair<Long, String?>>)

data class Outcome(val changed: List<Reading>, val added: List<Reading>)

/**
 * Applies a background sweep to the saved list. An address is new when neither it nor its host name was seen
 * before, or when a different named host has taken it over. The first sweep only records what is there.
 */
fun watchOutcome(saved: List<Reading>, sweep: Sweep, baseline: Boolean, now: Long): Outcome {
    val list = Readings(saved)
    val before = saved.associateBy { it.address }
    val hosts = saved.mapNotNull { it.hostname }.toSet()
    val changed = mutableListOf<Reading>()
    val added = mutableListOf<Reading>()
    for ((ip, reply) in sweep.replies) {
        val (micros, hostname) = reply
        val old = before[ip]
        val replaced = old?.hostname != null && hostname != null && old.hostname != hostname
        if (!list.pingReply(ip, micros, now)) continue
        var row = list.enrich(ip, hostname = hostname) ?: continue
        val moved = hostname != null && hostname in hosts
        val fresh = (old == null || replaced) && !moved
        // A replaced device does not inherit the previous one's names and marks.
        if (replaced) row = row.copy(name = null, alias = null, favorite = false, known = false, mac = null,
            vendorHint = null, first = now)
        if (baseline || moved && old == null) row = row.copy(known = true)
        changed += row
        if (fresh && !baseline) added += row
    }
    return Outcome(changed, added)
}

object Watch {
    private const val WORK = "watch"
    private fun prefs(context: Context) = context.getSharedPreferences("watch", Context.MODE_PRIVATE)

    fun enabled(context: Context) = prefs(context).contains("network")

    /** False when the phone is not on a local network. */
    fun enable(context: Context, inventory: String): Boolean {
        val cm = context.getSystemService(ConnectivityManager::class.java)
        val network = cm.activeNetwork?.let(cm::fingerprintOf) ?: return false
        prefs(context).edit {
            putString("network", network)
            putString("inventory", inventory)
            putBoolean("baseline", true)
        }
        val request = PeriodicWorkRequestBuilder<WatchWorker>(15, TimeUnit.MINUTES)
            .setConstraints(Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build()).build()
        WorkManager.getInstance(context)
            .enqueueUniquePeriodicWork(WORK, ExistingPeriodicWorkPolicy.CANCEL_AND_REENQUEUE, request)
        return true
    }

    fun disable(context: Context) {
        prefs(context).edit { clear() }
        WorkManager.getInstance(context).cancelUniqueWork(WORK)
    }

    fun run(context: Context) {
        val prefs = prefs(context)
        val expected = prefs.getString("network", null) ?: return
        val cm = context.getSystemService(ConnectivityManager::class.java)
        val network = cm.activeNetwork ?: return
        // Never probe a network other than the one the user chose.
        if (cm.fingerprintOf(network) != expected || cm.status(network).blockers.isNotEmpty()) return
        val local = cm.status(network).local ?: return
        val source = local.address as? Inet4Address ?: return
        val sweep = sweep(network, source, local.prefix)
        if (sweep.replies.isEmpty()) return
        val inventory = prefs.getString("inventory", "Default") ?: "Default"
        val added = LocalStore(context, inventoryFile(inventory)).use { store ->
            val outcome = watchOutcome(store.load(Radio.LAN).sorted(), sweep, prefs.getBoolean("baseline", false),
                System.currentTimeMillis())
            store.save(Radio.LAN, outcome.changed)
            outcome.added
        }
        prefs.edit { putBoolean("baseline", false) }
        if (added.isNotEmpty()) notify(context, added)
    }

    private fun sweep(network: Network, source: Inet4Address, prefix: Int): Sweep {
        val ping = Ping(network, source)
        val pool = Executors.newFixedThreadPool(10)
        try {
            val tasks = neighbors(source, prefix).map { target ->
                Callable {
                    val micros = runCatching { ping.echo(target) }.getOrNull() ?: return@Callable null
                    val name = runCatching { target.canonicalHostName.trimEnd('.') }.getOrNull()
                        ?.takeIf { it.isNotBlank() && it != target.hostAddress }
                    target.hostAddress!! to (micros to name)
                }
            }
            return Sweep(pool.invokeAll(tasks, 2, TimeUnit.MINUTES)
                .mapNotNull { runCatching { it.get() }.getOrNull() }.toMap())
        } finally {
            pool.shutdownNow()
            ping.close()
        }
    }

    private fun notify(context: Context, added: List<Reading>) {
        val manager = context.getSystemService(NotificationManager::class.java)
        manager.createNotificationChannel(NotificationChannel(WORK, context.getString(R.string.alerts_channel),
            NotificationManager.IMPORTANCE_DEFAULT))
        val names = added.joinToString { it.name ?: it.hostname ?: it.address }
        val open = PendingIntent.getActivity(context, 0, Intent(context, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE)
        manager.notify(1, android.app.Notification.Builder(context, WORK).setSmallIcon(R.drawable.radar)
            .setContentTitle(context.getString(R.string.alerts_title, added.size)).setContentText(names)
            .setContentIntent(open).setAutoCancel(true)
            .setVisibility(android.app.Notification.VISIBILITY_PRIVATE).build())
    }
}

class WatchWorker(context: Context, parameters: WorkerParameters) : Worker(context, parameters) {
    override fun doWork(): Result {
        Directory.load(applicationContext.assets.open("identity.tsv"))
        Watch.run(applicationContext)
        return Result.success()
    }
}
