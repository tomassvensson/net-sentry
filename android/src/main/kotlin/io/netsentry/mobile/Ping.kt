package io.netsentry.mobile

import android.net.Network
import android.os.Handler
import android.os.Looper
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants.*
import android.system.StructPollfd
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.util.concurrent.Executors

/** Limit a foreground sweep to directly attached private addresses in the phone's /24. */
fun neighbors(local: Inet4Address, prefix: Int): List<InetAddress> {
    if (!local.isSiteLocalAddress || prefix !in 1..30) return emptyList()
    val bytes = local.address
    val own = bytes.last().toInt() and 255
    val size = 1 shl (32 - maxOf(24, prefix))
    val start = own / size * size
    return (start + 1 until start + size - 1).filter { it != own }.map {
        InetAddress.getByAddress(bytes.copyOf().apply { this[3] = it.toByte() })
    }
}

class Ping(private val network: Network, private val source: Inet4Address) {
    private val pool = Executors.newFixedThreadPool(10)
    private val main = Handler(Looper.getMainLooper())
    @Volatile private var closed = false

    fun start(targets: List<InetAddress>, result: (String, Long?, Boolean, String?) -> Unit) {
        for (target in targets) pool.execute {
            if (!closed) {
                val attempt = runCatching { echo(target) }
                val name = if (!closed && attempt.getOrNull() != null) runCatching {
                    target.canonicalHostName.trimEnd('.').takeIf { it.isNotBlank() && it != target.hostAddress }
                }.getOrNull() else null
                main.post {
                    if (!closed) result(target.hostAddress!!, attempt.getOrNull(), attempt.isFailure, name)
                }
            }
        }
        pool.shutdown()
    }

    fun close() {
        closed = true
        pool.shutdownNow()
    }

    // Android's datagram ping socket supplies the identifier and checksum.
    fun echo(target: InetAddress): Long? {
        val fd = Os.socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP)
        try {
            network.bindSocket(fd)
            Os.bind(fd, source, 0)
            Os.setsockoptInt(fd, IPPROTO_IP, IP_TTL, 1)
            val packet = byteArrayOf(8, 0, 0, 0, 0, 0, 0, 1, 78, 83)
            val sender = InetSocketAddress(0)
            val data = ByteArray(64)
            val start = System.nanoTime()
            Os.sendto(fd, packet, 0, packet.size, 0, target, 0)
            // poll() rather than SO_RCVTIMEO, whose setter needs Android 10.
            val reply = StructPollfd().also { it.fd = fd; it.events = POLLIN.toShort() }
            if (Os.poll(arrayOf(reply), 850) == 0) return null
            val length = Os.recvfrom(fd, data, 0, data.size, 0, sender)
            val elapsed = System.nanoTime() - start
            if (sender.address != target || length != packet.size || data[0].toInt() != 0 ||
                data[1].toInt() != 0 || !data.copyOfRange(6, length).contentEquals(packet.copyOfRange(6, length)))
                return null
            return elapsed / 1_000
        } catch (e: ErrnoException) {
            if (e.errno == EAGAIN || e.errno == EHOSTUNREACH) return null
            throw e
        } finally {
            Os.close(fd)
        }
    }
}
