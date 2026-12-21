package io.netsentry.mobile

import android.content.ClipData
import android.content.Context
import android.content.Intent
import androidx.core.content.FileProvider
import java.io.File
import java.time.Instant

private fun cell(value: String?): String {
    var text = value.orEmpty()
    // Names come from other devices: keep spreadsheets from running them as formulas.
    if (text.isNotEmpty() && text[0] in "=+-@\t\r") text = "'$text"
    return "\"" + text.replace("\"", "\"\"") + "\""
}

fun csv(rows: List<Reading>, radio: Radio): String {
    val header = "name,address,mac,vendor,category,details,first_seen,last_seen,sightings,favorite,known"
    return (listOf(header) + rows.map { row ->
        val identity = Directory.identify(row, radio)
        listOf(row.alias ?: row.name ?: row.hostname, row.address, identity.mac, identity.vendor, identity.category,
            row.detail, Instant.ofEpochMilli(row.first).toString(), Instant.ofEpochMilli(row.last).toString(),
            row.count.toString(), row.favorite.toString(), row.known.toString()).joinToString(",", transform = ::cell)
    }).joinToString("\r\n", postfix = "\r\n")
}

fun shareCsv(context: Context, rows: List<Reading>, radio: Radio) {
    val file = File(context.cacheDir, "share/net-sentry-${radio.name.lowercase()}.csv")
    file.parentFile!!.mkdirs()
    file.writeText(csv(rows, radio))
    val uri = FileProvider.getUriForFile(context, "${context.packageName}.updates", file)
    val send = Intent(Intent.ACTION_SEND).setType("text/csv").putExtra(Intent.EXTRA_STREAM, uri)
        .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
    send.clipData = ClipData.newRawUri(null, uri)
    context.startActivity(Intent.createChooser(send, null))
}
