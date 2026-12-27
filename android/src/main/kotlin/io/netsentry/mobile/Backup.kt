package io.netsentry.mobile

import org.json.JSONArray
import org.json.JSONObject

typealias Inventories = Map<String, Map<Radio, List<Reading>>>

val inventoryName = Regex("[A-Za-z0-9][A-Za-z0-9 _-]{0,23}")

fun encodeBackup(inventories: Inventories): String = JSONObject().put("format", 1)
    .put("inventories", JSONObject().also { all ->
        for ((name, radios) in inventories) all.put(name, JSONArray().also { list ->
            for ((radio, rows) in radios) for (row in rows) list.put(JSONObject()
                .put("radio", radio.name).put("address", row.address).putOpt("name", row.name)
                .put("detail", row.detail).put("first", row.first).put("last", row.last).put("count", row.count)
                .put("history", JSONArray(row.history)).putOpt("alias", row.alias).put("favorite", row.favorite)
                .putOpt("mac", row.mac).putOpt("vendor", row.vendorHint).putOpt("hostname", row.hostname)
                .put("known", row.known))
        })
    }).toString()

/** Throws on anything that is not a complete, plausible backup, so that nothing is restored from a damaged file. */
fun decodeBackup(text: String): Inventories {
    val root = JSONObject(text)
    require(root.getInt("format") == 1) { "Unknown backup format" }
    val all = root.getJSONObject("inventories")
    return all.keys().asSequence().associateWith { name ->
        require(name.matches(inventoryName)) { "Bad inventory name" }
        val list = all.getJSONArray(name)
        val seen = mutableSetOf<Pair<Radio, String>>()
        List(list.length()) { index ->
            val row = list.getJSONObject(index)
            fun optional(key: String) = if (row.isNull(key)) null else row.getString(key).take(500)
            val history = row.getJSONArray("history")
            val reading = Reading(row.getString("address"), optional("name"), row.getString("detail").take(4000),
                row.getLong("first"), row.getLong("last"), row.getLong("count"),
                List(history.length()) { history.getInt(it) }.filter { it in -127..-1 }.takeLast(32),
                optional("alias")?.take(64), row.getBoolean("favorite"), optional("mac"), optional("vendor"),
                optional("hostname"), row.optBoolean("known"))
            require(reading.address.isNotBlank() && reading.address.length <= 100 && reading.first > 0 &&
                reading.last >= reading.first && reading.count > 0) { "Bad entry" }
            val radio = Radio.valueOf(row.getString("radio"))
            require(seen.add(radio to reading.address)) { "Duplicate reading in inventory" }
            radio to reading
        }.groupBy({ it.first }, { it.second })
    }
}

/** Restoring never discards what is on the phone: the newer reading wins and personal marks are kept. */
fun merge(current: Reading?, restored: Reading): Reading {
    if (current == null) return restored
    val newer = if (restored.last > current.last) restored else current
    val older = if (newer === current) restored else current
    return newer.copy(
        name = newer.name ?: older.name, first = minOf(current.first, restored.first),
        count = maxOf(current.count, restored.count), alias = current.alias ?: restored.alias,
        known = current.known || restored.known, favorite = current.favorite || restored.favorite, mac = newer.mac ?: older.mac,
        vendorHint = newer.vendorHint ?: older.vendorHint, hostname = newer.hostname ?: older.hostname)
}
