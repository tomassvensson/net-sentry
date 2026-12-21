package io.netsentry.mobile

enum class Radio(val title: Int) {
    LAN(R.string.tab_lan), WIFI(R.string.tab_wifi), BLE(R.string.tab_ble), CLASSIC(R.string.tab_classic)
}

data class Reading(
    val address: String, val name: String?, val detail: String,
    val first: Long, val last: Long, val count: Long, val history: List<Int>,
    val alias: String? = null, val favorite: Boolean = false,
    val mac: String? = null, val vendorHint: String? = null, val hostname: String? = null,
    val known: Boolean = false
) {
    val signal get() = history.lastOrNull()
}

class Readings(initial: Collection<Reading> = emptyList()) {
    private val byAddress = initial.associateByTo(mutableMapOf()) { it.address }

    fun add(address: String, name: String?, detail: String, dbm: Int?, at: Long): Boolean {
        if (address.isBlank() || (dbm != null && dbm !in -127..-1) || at <= 0) return false
        val old = byAddress[address]
        if (old != null && at <= old.last) return false
        byAddress[address] = Reading(address, name?.trim()?.takeIf { it.isNotEmpty() } ?: old?.name,
            detail, old?.first ?: at, at, (old?.count ?: 0L) + 1,
            (old?.history.orEmpty() + listOfNotNull(dbm)).takeLast(32), old?.alias, old?.favorite ?: false,
            old?.mac, old?.vendorHint, old?.hostname, old?.known ?: false)
        return true
    }

    fun pingReply(address: String, micros: Long, at: Long): Boolean {
        val old = byAddress[address]
        val ping = "Ping " + java.lang.String.format(java.util.Locale.US, "%.1f ms", micros / 1000.0)
        val details = old?.detail.orEmpty().split("  •  ").filter { it.isNotBlank() && !it.startsWith("Ping ") }
        return add(address, null, (listOf(ping) + details).joinToString("  •  "), null, at)
    }

    fun addLan(address: String, name: String?, service: String, at: Long, sameScan: Boolean): Boolean {
        val old = byAddress[address]
        if (!sameScan || old == null) return add(address, name, service, null, at)
        val details = (old.detail.split("  •  ") + service).distinct().sorted()
        byAddress[address] = old.copy(detail = details.joinToString("  •  "),
            name = old.name ?: name, last = maxOf(old.last, at))
        return true
    }

    fun enrich(address: String, hints: ServiceHints? = null, hostname: String? = null): Reading? {
        val old = byAddress[address] ?: return null
        val changedMac = hints?.mac != null && old.mac != null && hints.mac != old.mac
        val updated = old.copy(
            name = if (changedMac) hints?.name else hints?.name?.takeIf { old.name == null } ?: old.name,
            mac = hints?.mac ?: old.mac,
            vendorHint = hints?.vendor ?: old.vendorHint.takeUnless { changedMac },
            hostname = hostname ?: old.hostname.takeUnless { changedMac }
        )
        byAddress[address] = updated
        return updated
    }

    fun annotate(ip: String, kind: String, value: String): Reading? {
        val old = byAddress[ip] ?: return null
        val parts = old.detail.split("  •  ").filterNot { it.startsWith("$kind · ") }
        val text = value.lines().joinToString(" · ").take(350)
        val mac = if (kind == "NetBIOS") normalizeMac(value.lines().last()) else null
        val name = if (kind == "NetBIOS" || kind == "SNMP") value.lines().first().trim().takeIf {
            it.isNotBlank() && normalizeMac(it) == null
        } else null
        val updated = old.copy(detail = (parts + "$kind · $text").joinToString("  •  "),
            name = old.name ?: name, mac = old.mac ?: mac)
        byAddress[ip] = updated
        return updated
    }

    fun personalize(address: String, alias: String?, favorite: Boolean): Reading? {
        val old = byAddress[address] ?: return null
        val updated = old.copy(alias = alias?.trim()?.takeIf { it.isNotEmpty() }, favorite = favorite)
        byAddress[address] = updated
        return updated
    }

    fun setKnown(address: String, known: Boolean): Reading? {
        val updated = byAddress[address]?.copy(known = known) ?: return null
        byAddress[address] = updated
        return updated
    }

    fun sorted() = byAddress.values.sortedByDescending { it.signal }
}

fun strength(dbm: Int) = ((dbm + 100) / 70f).coerceIn(0f, 1f)

fun demo(radio: Radio, now: Long): Readings {
    if (radio == Radio.LAN) return Readings().apply {
        listOf("Router" to "Gateway", "Printer" to "Printing · 631", "TV" to "Cast · 8009",
            "Storage" to "File sharing · 445").forEachIndexed { index, (name, service) ->
            add("192.0.2.${index + 1}", "Demo $name", service, null, now - index * 1000)
        }
    }
    val names = if (radio == Radio.WIFI) listOf("Studio", "Garden", "Loft", "Guest")
        else listOf("Watch", "Sensor", "Speaker", "Tag")
    return Readings().apply {
        names.forEachIndexed { i, name ->
            repeat(28) { j ->
                val dbm = -42 - i * 13 + (5 * kotlin.math.sin(j * .55 + i)).toInt() + kotlin.random.Random.nextInt(-3, 4)
                val detail = if (radio == Radio.CLASSIC) "Classic Bluetooth" else if (radio == Radio.BLE) "BLE" else if (i % 2 == 0) wifiDetail(5180, "[RSN-SAE]") else wifiDetail(2412, "[WPA2-PSK]")
                add("02:00:00:00:00:0$i", "Demo $name", detail, dbm, now - (27 - j) * 1000 - if (i == 3 && now > 900000L) 900000L else 0L)
            }
        }
    }
}
