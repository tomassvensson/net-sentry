package io.netsentry.mobile

import android.content.res.Resources
import android.net.ConnectivityManager
import org.snmp4j.*
import org.snmp4j.mp.SnmpConstants
import org.snmp4j.smi.*
import org.snmp4j.transport.DefaultUdpTransportMapping
import java.net.*
import java.util.concurrent.TimeUnit

fun wakePacket(mac: String): ByteArray {
    val bytes = (normalizeMac(mac) ?: throw UserError(ui(R.string.err_mac)))
        .split(":").map { it.toInt(16).toByte() }
    return ByteArray(102) { if (it < 6) (-1).toByte() else bytes[it % 6] }
}

fun channelCounts(rows: List<Reading>) = rows.mapNotNull {
    Regex("""(\d(?:\.\d)? GHz) · Ch (\d+)""").find(it.detail)?.value
}.groupingBy { it }.eachCount().toList().sortedByDescending { it.second }

fun cameraEvidence(row: Reading): Boolean =
    Regex("""camera|doorbell|webcam|hikvision|reolink|dahua|onvif|\brtsp\b""", RegexOption.IGNORE_CASE)
        .containsMatchIn(listOf(row.name, row.hostname, row.alias, row.vendorHint, row.detail).joinToString(" ")) ||
        Directory.identify(row, Radio.LAN).category == "Camera"

fun portFindings(open: List<Int>, gateway: Boolean): List<Int> = buildList {
    if (554 in open) add(R.string.ports_rtsp)
    if (gateway) {
        if (23 in open) add(R.string.ports_telnet)
        if (80 in open && 443 !in open) add(R.string.ports_http)
        add(R.string.ports_firmware)
    }
}

fun portReport(open: List<Int>, gateway: Boolean, text: Resources): String {
    val replies = text.getString(R.string.ports_replies, open.joinToString().ifEmpty { text.getString(R.string.ports_none) })
    return (listOf(replies) + portFindings(open, gateway).map(text::getString)).joinToString("\n")
}

class LocalTools(private val cm: ConnectivityManager, ip: String, private val text: Resources) {
    val target = privateHost(ip) ?: throw UserError(ui(R.string.err_private_device))
    private val network = cm.activeNetwork ?: throw UserError(ui(R.string.err_no_network))
    private val state = cm.status(network)
    private val source = state.addresses?.firstOrNull { it.sameSubnet(target) }
        ?: throw UserError(ui(R.string.err_outside_subnet))
    init {
        if (state.blockers.isNotEmpty()) throw UserError { res -> state.report(res::getString) }
    }

    fun ping() = Ping(network, source.address as Inet4Address)

    fun ports(): List<Int> = listOf(22, 23, 53, 80, 443, 445, 554, 631, 5000, 5001, 8080, 8443, 9100).filter {
        network.socketFactory.createSocket().use { socket ->
            try {
                socket.connect(InetSocketAddress(target, it), 450)
                true
            } catch (_: java.io.IOException) { false }
        }
    }

    private fun query(port: Int, bytes: ByteArray): ByteArray = DatagramSocket().use { socket ->
        network.bindSocket(socket)
        socket.soTimeout = 2400
        socket.send(DatagramPacket(bytes, bytes.size, target, port))
        val response = DatagramPacket(ByteArray(4096), 4096)
        socket.receive(response)
        ensure(response.address == target, R.string.err_responder)
        response.data.copyOf(response.length)
    }

    fun ssdp(): String {
        val message = "M-SEARCH * HTTP/1.1\r\nHOST: ${target.hostAddress}:1900\r\n" +
            "MAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n"
        return query(1900, message.toByteArray()).decodeToString().lines()
            .filter { it.substringBefore(':').lowercase() in listOf("server", "st", "usn") }
            .joinToString("\n").take(512).ifBlank { text.getString(R.string.no_upnp) }
    }

    fun netbios(): String {
        val id = kotlin.random.Random.nextBytes(2)
        val packet = id + byteArrayOf(0,0,0,1,0,0,0,0,0,0,32) +
            ("CK" + "A".repeat(30)).toByteArray() + byteArrayOf(0,0,33,0,1)
        return nodeStatus(query(137, packet), id)
    }

    fun wake(mac: String): String {
        val mask = -1 shl (32 - source.prefix)
        val broadcast = java.nio.ByteBuffer.wrap(source.address.address).int or mask.inv()
        val destination = InetAddress.getByAddress(java.nio.ByteBuffer.allocate(4).putInt(broadcast).array())
        DatagramSocket().use {
            network.bindSocket(it)
            it.broadcast = true
            val data = wakePacket(mac)
            it.send(DatagramPacket(data, data.size, destination, 9))
        }
        return text.getString(R.string.wake_sent, destination.hostAddress)
    }

    fun snmp(community: String): String {
        ensure(community.isNotEmpty(), R.string.err_community)
        val peer = CommunityTarget(UdpAddress(target, 161), OctetString(community))
        peer.version = SnmpConstants.version2c
        peer.timeout = 2000
        peer.retries = 0
        val client = Snmp(DefaultUdpTransportMapping(UdpAddress(source.address, 0)))
        try {
            client.listen()
            val request = PDU()
            request.type = PDU.GET
            for (field in listOf(5, 1, 2)) request.add(VariableBinding(OID("1.3.6.1.2.1.1.$field.0")))
            val answer = client.get(request, peer).response ?: throw UserError(ui(R.string.err_snmp))
            check(answer.errorStatus == 0) { answer.errorStatusText }
            return answer.variableBindings.joinToString("\n") { it.variable.toString().take(250) }
        } finally { client.close() }
    }
}

fun nodeStatus(data: ByteArray, id: ByteArray): String {
    require(data.size >= 25 && data.take(2) == id.toList() && data[2].toInt() and 128 != 0)
    var pos = 12
    while (pos < data.size && data[pos].toInt() in 1..63) pos += data[pos].toInt() + 1
    require(pos < data.size)
    pos += if (data[pos].toInt() == 0) 1 else 2
    require(pos + 11 <= data.size && data[pos+1].toInt() == 33)
    val count = data[pos+10].toInt() and 255
    pos += 11
    require(pos + count * 18 <= data.size)
    val names = List(count) {
        val text = data.decodeToString(pos, pos+15).trim()
        pos += 18
        text
    }
    val mac = if (pos+6 <= data.size) normalizeMac(data.copyOfRange(pos,pos+6).joinToString("") { "%02X".format(it) }) else null
    return (names.distinct() + listOfNotNull(mac)).joinToString("\n")
}

fun routeHop(ip: String, ttl: Int): Pair<String, Boolean> {
    val process = ProcessBuilder("/system/bin/ping", "-n", "-c", "1", "-W", "1", "-t", ttl.toString(), ip)
        .redirectErrorStream(true).start()
    try {
        if (!process.waitFor(2, TimeUnit.SECONDS)) return "*" to false
        val output = process.inputStream.bufferedReader().readText()
        val line = output.lines().firstOrNull { it.contains("from ", true) }
        return (line ?: if (process.exitValue() > 1) throw UserError(ui(R.string.err_ping_tool)) else "*") to (process.exitValue() == 0)
    } finally { process.destroy() }
}
