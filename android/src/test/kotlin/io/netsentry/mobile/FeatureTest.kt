package io.netsentry.mobile

import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Test
import java.net.InetAddress
import java.net.ServerSocket
import kotlin.concurrent.thread

class FeatureTest {
    private val printer = Reading("192.0.2.5", null, "Ping 1.0 ms", 1, 1, 1, emptyList(), alias = "Printer",
        hostname = "printer.lan", known = true)
    private fun sweep(vararg hosts: Pair<String, String?>) = Sweep(hosts.associate { it.first to (900L to it.second) })

    @Test fun firstCheckOnlyRecords() {
        val outcome = watchOutcome(emptyList(), sweep("192.0.2.5" to "printer.lan"), true, 10)
        assertTrue(outcome.added.isEmpty())
        assertTrue(outcome.changed.single().known)
    }

    @Test fun reportsOnlyDevicesNotSeenBefore() {
        val outcome = watchOutcome(listOf(printer), sweep("192.0.2.5" to "printer.lan", "192.0.2.9" to null), false, 10)
        assertEquals("192.0.2.9", outcome.added.single().address)
        assertFalse(outcome.added.single().known)
        val again = watchOutcome(outcome.changed, sweep("192.0.2.9" to null), false, 20)
        assertTrue(again.added.isEmpty())
    }

    @Test fun aNewAddressForAKnownHostIsNotNew() {
        val outcome = watchOutcome(listOf(printer), sweep("192.0.2.7" to "printer.lan"), false, 10)
        assertTrue(outcome.added.isEmpty())
        assertTrue(outcome.changed.single().known)
    }

    @Test fun anotherHostTakingAKnownAddressIsNew() {
        val row = watchOutcome(listOf(printer), sweep("192.0.2.5" to "stranger.lan"), false, 10).added.single()
        assertFalse(row.known)
        assertNull(row.alias)
    }

    @Test fun networksWithTheSameGatewayDiffer() {
        val home = fingerprint("192.168.1.0/24", listOf("192.168.1.1", "fe80::1"), listOf("192.168.1.1"), "home")
        assertNotEquals(home, fingerprint("192.168.1.0/24", listOf("192.168.1.1", "fe80::2"), listOf("192.168.1.1"), "home"))
    }

    @Test fun reportsCarryNoAddresses() {
        val text = scrub("at Ping.kt:58 failed for 192.168.1.20, AA:BB:CC:DD:EE:FF and fe80::1c2a:3bff:fe4d:5e6f")
        assertEquals("at Ping.kt:58 failed for [address], [address] and [address]", text)
        assertEquals("[address] [address] [address]", scrub("::1 2001:db8:: 2001:db8:0:0:0:0:2:1"))
        assertEquals("Foo::bar at Ping.kt:58)", scrub("Foo::bar at Ping.kt:58)"))
        val report = problemReport("0.12", "16", "Maker Model", "Scanning 10.0.0.1", null)
        assertFalse("10.0.0.1" in report)
        assertTrue("Where: LAN: no matches" in problemReport("0.12", "16", "Maker Model", "", null, "LAN: no matches"))
    }

    @Test fun csvQuotesAndDefusesFormulas() {
        val text = csv(listOf(printer.copy(alias = "=HYPERLINK(\"x\")")), Radio.LAN)
        assertTrue(text.contains("\"'=HYPERLINK(\"\"x\"\")\""))
        assertEquals(2, text.trim().lines().size)
    }

    @Test fun measuresAgainstAServer() = runBlocking {
        var uploaded = 0
        val server = ServerSocket(0, 10, InetAddress.getByName("127.0.0.1"))
        // Just enough HTTP for the two endpoints, one request per connection.
        fun serve() = server.accept().use { socket ->
            val input = socket.getInputStream()
            val head = StringBuilder()
            while (!head.endsWith("\r\n\r\n")) head.append(input.read().takeIf { it >= 0 }?.toChar() ?: return@use)
            val length = Regex("(?i)content-length: (\\d+)").find(head)?.groupValues?.get(1)?.toInt() ?: 0
            var left = length
            val buffer = ByteArray(8192)
            while (left > 0) left -= input.read(buffer, 0, minOf(left, buffer.size)).also { check(it > 0) }
            uploaded += length
            val bytes = Regex("bytes=(\\d+)").find(head)?.groupValues?.get(1)?.toInt() ?: 0
            socket.getOutputStream().apply {
                write("HTTP/1.1 200 OK\r\nContent-Length: $bytes\r\nConnection: close\r\n\r\n".toByteArray())
                write(ByteArray(bytes))
                flush()
            }
        }
        val serving = thread(isDaemon = true) { runCatching { while (true) serve() } }
        try {
            val speed = measureSpeed("http://127.0.0.1:${server.localPort}", 200_000, 100_000)
            assertTrue(speed.down > 0 && speed.up > 0)
            assertEquals(100_000, uploaded)
        } finally {
            server.close()
            serving.join(1000)
        }
        assertEquals(8.0, megabits(1_000_000, 1_000_000_000), 0.001)
    }
}
