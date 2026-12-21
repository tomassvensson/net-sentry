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
            add(R.string.net_none)
            return@buildList
        }
        if (transport == null) add(R.string.net_unknown_type)
        else if (transport != "Wi-Fi" && transport != "Ethernet" && transport != "VPN")
            add(R.string.net_not_lan)
        if (vpn) add(R.string.net_vpn)
        when {
            addresses == null -> add(R.string.net_no_addresses)
            addresses.none { it.address is Inet4Address } -> add(R.string.net_no_ipv4)
            addresses.none { it.privateV4 } -> add(R.string.net_no_private)
            local == null -> add(R.string.net_no_subnet)
        }
    }

    fun report(text: (Int) -> String) = (blockers.map(text) + addresses.orEmpty().map {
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
