package io.netsentry.mobile

import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import java.net.Inet4Address
import java.net.InetAddress

data class Endpoint(val address: InetAddress, val prefix: Int) {
    fun sameSubnet(other: Inet4Address): Boolean {
        if (!usable) return false
        val mine = java.nio.ByteBuffer.wrap(address.address).int
        val theirs = java.nio.ByteBuffer.wrap(other.address).int
        return ((mine xor theirs) ushr (32 - prefix)) == 0
    }

    val privateV4 get() = address is Inet4Address && address.isSiteLocalAddress
    val usable get() = privateV4 && prefix in 1..30
}

data class NetworkStatus(
    val connected: Boolean, val transport: String?, val vpn: Boolean,
    val addresses: List<Endpoint>?
) {
    val local get() = addresses?.firstOrNull { it.usable }
    val blockers get() = buildList {
        if (!connected) {
            add("No active network.")
            return@buildList
        }
        if (transport == null) add("Android could not report the connection type.")
        else if (transport != "Wi-Fi" && transport != "Ethernet" && transport != "VPN")
            add("$transport is active. Connect to Wi-Fi or Ethernet.")
        if (vpn) add("A VPN is active on the default network. Ping is disabled while it is active.")
        when {
            addresses == null -> add("Android could not report IP addresses.")
            addresses.none { it.address is Inet4Address } -> add("No usable IPv4 address. This scan uses IPv4.")
            addresses.none { it.privateV4 } -> add("No private IPv4 address on this network.")
            local == null -> add("No usable IPv4 subnet for a sweep. A /1 to /30 prefix is required.")
        }
    }

    fun report() = (blockers + addresses.orEmpty().map {
        val family = if (it.address is Inet4Address) "IPv4" else "IPv6"
        "$family  ${it.address.hostAddress}/${it.prefix}"
    }).joinToString("\n")
}

fun ConnectivityManager.status(network: android.net.Network?): NetworkStatus {
    val caps = getNetworkCapabilities(network)
    val vpn = caps != null && (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) ||
        !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN))
    val type = when {
        caps == null -> null
        caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "Wi-Fi"
        caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "Ethernet"
        caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "Mobile data"
        vpn -> "VPN"
        else -> "A non-LAN connection"
    }
    return NetworkStatus(network != null, type, vpn,
        getLinkProperties(network)?.linkAddresses?.map { Endpoint(it.address, it.prefixLength) })
}

fun privateHost(text: String): Inet4Address? {
    val parts = text.split('.')
    if (parts.size != 4 || parts.any { it.toIntOrNull() !in 0..255 || it.toIntOrNull().toString() != it }) return null
    val address = InetAddress.getByAddress(parts.map { it.toInt().toByte() }.toByteArray()) as Inet4Address
    return address.takeIf { it.isSiteLocalAddress }
}
