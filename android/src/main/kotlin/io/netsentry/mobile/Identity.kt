package io.netsentry.mobile

import java.io.InputStream

data class Identity(val type: String, val category: String, val vendor: String?, val mac: String?,
                    val title: String, val vendorSource: String?)

fun deviceIcon(category: String, radio: Radio): String = when (category) {
    "Router/Gateway" -> "🌐"
    "Access Point" -> "📡"
    "NAS" -> "🗄️"
    "Printer" -> "🖨️"
    "Computer" -> "💻"
    "Mobile Phone", "Tablet" -> "📱"
    "IoT Device", "Appliance" -> "🔌"
    "TV/Media", "Audio / video" -> "📺"
    "Gaming" -> "🎮"
    "Wearable" -> "⌚"
    "Camera" -> "📷"
    "Speaker" -> "🔊"
    "Virtual Machine" -> "🧩"
    "Peripheral" -> "⌨️"
    else -> when (radio) {
        Radio.LAN -> "🔗"
        Radio.WIFI -> "📡"
        Radio.BLE -> "📶"
        Radio.CLASSIC -> "🎧"
    }
}

private val macPattern = Regex("[0-9A-F]{12}")

fun normalizeMac(value: String?): String? {
    val digits = value?.trim()?.uppercase()?.replace(":", "")?.replace("-", "") ?: return null
    if (!macPattern.matches(digits) || digits in setOf("000000000000", "020000000000") ||
        digits.take(2).toInt(16) and 1 != 0) return null
    return digits.chunked(2).joinToString(":")
}

data class ServiceHints(val name: String?, val mac: String?, val vendor: String?, val model: String? = null, val os: String? = null)

fun serviceHints(instance: String?, attributes: Map<String, ByteArray?>): ServiceHints {
    val data = attributes.mapKeys { it.key.lowercase() }
    fun text(vararg keys: String) = keys.firstNotNullOfOrNull { key ->
        data[key]?.toString(Charsets.UTF_8)?.trim()?.take(100)?.takeIf { s ->
            s.isNotEmpty() && s.none { it.isISOControl() }
        }
    }
    val prefix = instance?.takeIf { '@' in it }?.substringBefore('@')
    val mac = normalizeMac(text("mac", "macaddress", "deviceid")) ?: normalizeMac(prefix)
    val name = text("fn", "friendlyname", "name") ?: instance?.let {
        (if (normalizeMac(prefix) != null) it.substringAfter('@') else it).trim().takeIf(String::isNotEmpty)
    }
    return ServiceHints(name, mac, text("manufacturer", "mfg", "vendor"),
        text("model", "md", "ty", "product", "am"), text("os", "osvers", "platform"))
}

/** Loaded on the database worker before the first list is published. */
object Directory {
    private val vendors = HashMap<String, String>()
    private val categories = HashMap<String, String>()
    private val byName = mutableListOf<Pair<Regex, String>>()
    private val byVendor = mutableListOf<Pair<Regex, String>>()

    @Synchronized fun load(input: InputStream) {
        input.bufferedReader().useLines { lines ->
            if (vendors.isNotEmpty()) return
            for (line in lines) {
                val (kind, key, value) = line.split('\t', limit = 3)
                when (kind) {
                    "oui" -> vendors[key] = value
                    "class" -> categories[key] = value
                    "name" -> byName.add(Regex(key, RegexOption.IGNORE_CASE) to value)
                    "vendor" -> byVendor.add(Regex(key, RegexOption.IGNORE_CASE) to value)
                }
            }
        }
    }

    private fun match(value: String?, rules: List<Pair<Regex, String>>) =
        value?.let { text -> rules.firstOrNull { it.first.containsMatchIn(text.take(128)) }?.second }

    fun identify(row: Reading, radio: Radio): Identity {
        val mac = normalizeMac(if (radio == Radio.LAN) row.mac else row.address)
        val global = mac?.takeIf { it.take(2).toInt(16) and 2 == 0 }
        val oui = global?.let { vendors[it.take(8).replace(":", "")] }
        val company = if (radio == Radio.BLE) row.detail.substringBefore(" data · ", "")
            .takeIf { it in setOf("Apple", "Google", "Samsung", "Microsoft") } else null
        val vendor = row.vendorHint ?: company ?: oui
        val source = when {
            row.vendorHint != null -> "Bonjour"
            company != null -> "advertisement format"
            oui != null && radio == Radio.BLE -> "possible address prefix"
            oui != null -> "IEEE address prefix"
            else -> null
        }
        val type = when (radio) {
            Radio.LAN -> "Network"
            Radio.WIFI -> "Wi-Fi access point"
            Radio.BLE -> "Bluetooth LE"
            Radio.CLASSIC -> "Bluetooth Classic"
        }
        val service = when (radio) {
            Radio.LAN -> when {
                "gateway" in row.detail.lowercase() -> "Router/Gateway"
                "Printing" in row.detail || "printing" in row.detail -> "Printer"
                "Cast ·" in row.detail -> "TV/Media"
                "Computer ·" in row.detail -> "Computer"
                "HomeKit ·" in row.detail -> "IoT Device"
                else -> null
            }
            Radio.CLASSIC -> when (row.detail) {
                "Audio / video" -> "Audio / video"
                "Computer", "Peripheral" -> row.detail
                "Phone" -> "Mobile Phone"
                else -> null
            }
            Radio.BLE -> when {
                "Heart rate" in row.detail -> "Wearable"
                "Environmental sensing" in row.detail -> "IoT Device"
                "Input device" in row.detail -> "Peripheral"
                else -> null
            }
            Radio.WIFI -> "Access Point"
        }
        val category = categories[global?.take(8)] ?: service ?: match(row.hostname, byName) ?:
            match(row.name, byName) ?: match(row.alias, byName) ?: match(row.vendorHint ?: oui, byVendor) ?:
            if (radio == Radio.LAN) "Network Device" else "Unknown"
        val fallback = vendor ?: category.takeUnless { it == "Unknown" || it == "Network Device" }
        val title = row.alias ?: row.name ?: row.hostname ?: if (fallback == null) row.address else "$fallback · ${row.address}"
        return Identity(type, category, vendor, mac, title, source)
    }
}
