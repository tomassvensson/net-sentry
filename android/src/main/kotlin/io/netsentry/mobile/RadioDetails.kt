package io.netsentry.mobile

fun wifiWidth(code: Int) = when (code) {
    0 -> " · 20 MHz wide"
    1 -> " · 40 MHz wide"
    2 -> " · 80 MHz wide"
    3 -> " · 160 MHz wide"
    4 -> " · 80+80 MHz wide"
    5 -> " · 320 MHz wide"
    else -> ""
}

fun bleDetail(company: Int?, services: List<String>, connectable: Boolean, power: Int?): String {
    val label = when (company) {
        0x004c -> "Apple"
        0x0006 -> "Microsoft"
        0x0075 -> "Samsung"
        0x00e0 -> "Google"
        null -> null
        else -> "0x%04X".format(company)
    }
    return buildList {
        label?.let { add("$it data") }
        add(if (connectable) "Connectable" else "Broadcast only")
        if (power != null && power in -127..126) add("Tx $power dBm")
        for (uuid in services.distinct().take(6)) {
            add(when (uuid.lowercase()) {
                "0000180d-0000-1000-8000-00805f9b34fb" -> "Heart rate"
                "0000180f-0000-1000-8000-00805f9b34fb" -> "Battery"
                "00001812-0000-1000-8000-00805f9b34fb" -> "Input device"
                "0000181a-0000-1000-8000-00805f9b34fb" -> "Environmental sensing"
                else -> uuid
            })
        }
    }.joinToString(" · ")
}
