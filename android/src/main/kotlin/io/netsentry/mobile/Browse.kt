package io.netsentry.mobile

enum class SortOrder(val title: Int) {
    SIGNAL(R.string.sort_signal), RECENT(R.string.sort_recent), NAME(R.string.sort_name), COUNT(R.string.sort_count)
}

fun Reading.recent(now: Long) = now - last in 0L..300_000L

fun browse(rows: List<Reading>, query: String, favorites: Boolean, recent: Boolean,
           order: SortOrder, now: Long, radio: Radio = Radio.LAN,
           shown: (String) -> String = { it }): List<Reading> {
    val term = query.trim()
    val addressTerm = term.replace(":", "").replace("-", "")
    val matches = rows.filter { row ->
        (!favorites || row.favorite) && (!recent || row.recent(now)) &&
            (term.isEmpty() || listOfNotNull(row.alias, row.name, row.detail, row.address, row.hostname, row.mac, row.vendorHint)
                .any { it.contains(term, ignoreCase = true) } ||
                (addressTerm.isNotEmpty() && listOfNotNull(row.address, row.mac).any {
                    it.replace(":", "").contains(addressTerm, true)
                }) || Directory.identify(row, radio).let {
                    listOfNotNull(it.vendor, it.category, shown(it.category), it.type).any { value -> value.contains(term, true) }
                })
    }
    return when (order) {
        SortOrder.SIGNAL -> matches.sortedByDescending { it.signal }
        SortOrder.RECENT -> matches.sortedByDescending { it.last }
        SortOrder.NAME -> matches.sortedBy { Directory.identify(it, radio).title.lowercase() }
        SortOrder.COUNT -> matches.sortedByDescending { it.count }
    }
}

fun wifiDetail(mhz: Int, capabilities: String): String {
    val channel = when (mhz) {
        2484 -> "2.4 GHz · Ch 14"
        in 2412..2472 -> "2.4 GHz · Ch ${(mhz - 2407) / 5}"
        in 5005..5895 -> "5 GHz · Ch ${(mhz - 5000) / 5}"
        5935 -> "6 GHz · Ch 2"
        in 5955..7115 -> "6 GHz · Ch ${(mhz - 5950) / 5}"
        else -> null
    }
    val security = when {
        "SAE" in capabilities && "PSK" in capabilities -> "WPA2/3"
        "SAE" in capabilities -> "WPA3"
        "OWE" in capabilities -> "Enhanced Open"
        "EAP" in capabilities -> "Enterprise"
        "WPA2" in capabilities || "RSN" in capabilities -> "WPA2"
        "WPA" in capabilities -> "WPA"
        "WEP" in capabilities -> "WEP"
        capabilities == "[ESS]" -> "Open"
        else -> null
    }
    return listOfNotNull(channel, security, "$mhz MHz").joinToString(" · ")
}
