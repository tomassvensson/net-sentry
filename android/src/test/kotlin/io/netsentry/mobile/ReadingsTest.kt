package io.netsentry.mobile

import org.junit.Assert.*
import org.junit.Test

class ReadingsTest {
    @Test fun ignoresStaleAndInvalidSamples() {
        val list = Readings()
        assertTrue(list.add("one", "Watch", "BLE", -70, 5))
        assertFalse(list.add("one", null, "BLE", -12, 5))
        assertFalse(list.add("one", null, "BLE", -27, 4))
        assertFalse(list.add("unknown", null, "BLE", 127, 6))
        assertEquals(-70, list.sorted().single().signal)
    }

    @Test fun restoresAndBoundsHistory() {
        val list = Readings()
        list.add("one", "Watch", "BLE", -70, 5)
        list.add("two", null, "BLE", -55, 6)
        assertEquals("two", list.sorted().first().address)
        val restored = Readings(list.sorted())
        for (i in 6L..50L) restored.add("one", null, "BLE", -40, i)
        val row = restored.sorted().first()
        assertEquals("Watch", row.name)
        assertEquals(32, row.history.size)
        assertEquals(5L, row.first)
        assertEquals(50L, row.last)
        assertEquals(46L, row.count)
    }

    @Test fun servicesMergePerAddressAndScan() {
        val list = Readings()
        list.addLan("192.0.2.1", null, "Gateway", 1, false)
        repeat(2) { list.addLan("192.0.2.1", "Office", "Printing", 2, true) }
        val row = list.sorted().single()
        assertEquals("Gateway  •  Printing", row.detail)
        assertEquals("Office", row.name)
        assertNull(row.signal)
        assertEquals(1L, row.count)
        list.addLan(row.address, "Office", "Gateway", 3, false)
        assertEquals(2L, list.sorted().single().count)
        assertEquals("Gateway", list.sorted().single().detail)
    }

    @Test fun advertisementDetails() {
        assertEquals("Apple data · Connectable · Tx -5 dBm · Battery",
            bleDetail(76, listOf("0000180f-0000-1000-8000-00805f9b34fb"), true, -5))
        assertEquals("Broadcast only", bleDetail(null, emptyList(), false, Int.MIN_VALUE))
        assertTrue(wifiWidth(2).contains("80 MHz"))
        assertEquals("", wifiWidth(123))
    }

    @Test fun privateLocalAddressesOnly() {
        fun ips(ip: String, prefix: Int) = neighbors(java.net.InetAddress.getByName(ip) as java.net.Inet4Address,
            prefix).map { it.hostAddress }
        val all = ips("192.168.22.200", 24)
        assertEquals(253, all.size)
        assertEquals("192.168.22.1", all.first())
        assertEquals("192.168.22.254", all.last())
        assertFalse("192.168.22.200" in all)
        assertEquals(all, ips("192.168.22.200", 16))
        assertEquals(listOf("10.0.0.253"), ips("10.0.0.254", 30))
        assertTrue(ips("192.0.2.1", 24).isEmpty())
        assertTrue(ips("172.16.0.1", 32).isEmpty())
    }

    @Test fun pingPreservesServiceAndAlias() {
        val list = Readings()
        list.addLan("192.0.2.1", "Printer", "Printing", 1, false)
        list.personalize("192.0.2.1", "Desk", true)
        list.pingReply("192.0.2.1", 1300, 2)
        list.pingReply("192.0.2.1", 2400, 3)
        val row = list.sorted().single()
        assertEquals("Ping 2.4 ms  •  Printing", row.detail)
        assertTrue(row.favorite)
        assertEquals("Desk", row.alias)
        assertEquals(3L, row.count)
    }

    @Test fun diagnoseNetwork() {
        val v6 = Endpoint(java.net.InetAddress.getByName("2001:db8::23"), 64)
        val v4 = Endpoint(requireNotNull(privateHost("192.168.10.9")), 24)
        assertTrue(v4.sameSubnet(requireNotNull(privateHost("192.168.10.250"))))
        assertFalse(v4.sameSubnet(requireNotNull(privateHost("192.168.11.9"))))
        val status = NetworkStatus(true, "Wi-Fi", false, listOf(v6))
        assertEquals(1, status.blockers.size)
        assertEquals(listOf(R.string.net_no_ipv4), status.blockers)
        assertTrue(status.report { "blocked" }.contains(v6.address.hostAddress!!))
        assertEquals(3, status.copy(transport = "Mobile data", vpn = true).blockers.size)
        assertEquals(0, status.copy(addresses = listOf(v4, v6)).blockers.size)
        assertEquals(1, status.copy(addresses = listOf(v4), vpn = true).blockers.size)
        assertEquals(Radio.LAN, Radio.entries.first())
        assertEquals(R.string.tab_classic, Radio.CLASSIC.title)
    }

    @Test fun localUpdateDefaultsRespectUserChoice() {
        assertEquals("10.0.0.2", preferredHost(null, "10.0.0.2"))
        assertEquals("10.0.0.3", preferredHost("10.0.0.3", "10.0.0.2"))
        assertEquals("", preferredHost("", "10.0.0.2"))
        assertEquals("", preferredHost(null, ""))
        assertEquals("", preferredHost(null, "8.8.8.8"))
    }

    @Test fun restrictUpdateHost() {
        listOf("127.0.0.1", "example.org", "10.1.1.1@host", "192.168.1.5:80", "8.8.8.8",
            "172.32.0.1", "10.0.0.256").forEach { assertNull(privateHost(it)) }
        assertNotNull(privateHost("172.16.0.2"))
    }

    @Test fun identificationUsesDesktopRulesAndIeee() {
        Directory.load(java.io.File(requireNotNull(System.getProperty("identityFile"))).inputStream())
        val row = Reading("00:11:32:00:00:01", null, "", 1, 1, 1, emptyList())
        val device = Directory.identify(row, Radio.CLASSIC)
        assertTrue(device.vendor.orEmpty().contains("Synology", true))
        assertEquals("NAS", device.category)
        val local = row.copy(address = "02:11:32:00:00:01")
        assertNull(Directory.identify(local, Radio.BLE).vendor)
        assertEquals("Access Point", Directory.identify(local, Radio.WIFI).category)
        assertEquals("Computer", Directory.identify(local.copy(name = "Studio MacBook"), Radio.BLE).category)
        assertEquals("Printer", Directory.identify(local.copy(detail = "Printing · 631"), Radio.LAN).category)
        assertNull(normalizeMac("192.0.2.1"))
        assertNull(normalizeMac("FF:FF:FF:FF:FF:FF"))
    }

    @Test fun enrichmentKeepsSingleSightingAndPersonalization() {
        Directory.load(java.io.File(requireNotNull(System.getProperty("identityFile"))).inputStream())
        val ip = "192.0.2.1"
        val list = Readings()
        list.pingReply(ip, 500, 10)
        assertEquals(ip, Directory.identify(list.sorted().single(), Radio.LAN).title)
        val hint = serviceHints("ignored", mapOf("FN" to "Studio".toByteArray(), "deviceid" to
            "00-11-32-00-00-01".toByteArray(), "mfg" to "Synology".toByteArray()))
        list.addLan(ip, hint.name, "File sharing · 445", 11, true)
        list.enrich(ip, hint, "diskstation.local")
        list.personalize(ip, "Files", true)
        val row = list.sorted().single()
        assertEquals(1L, row.count)
        assertEquals("Studio", row.name)
        assertEquals("00:11:32:00:00:01", row.mac)
        assertEquals("Files", Directory.identify(row, Radio.LAN).title)
        for (term in listOf("NAS", "synology", "001132", "diskstation")) {
            assertEquals(row, browse(listOf(row), term, false, false, SortOrder.NAME, 11).single())
        }
        list.pingReply(ip, 750, 15)
        assertEquals(row.mac, list.sorted().single().mac)
    }

    @Test fun categoryIconsAndRadioFallbacks() {
        assertEquals("🖨️", deviceIcon("Printer", Radio.LAN))
        assertEquals("📱", deviceIcon("Mobile Phone", Radio.CLASSIC))
        assertEquals(4, Radio.entries.map { deviceIcon("Unknown", it) }.distinct().size)
    }

    @Test fun diagnosticEvidence() {
        val bytes = wakePacket("02:11:22:33:44:55")
        assertEquals(102, bytes.size)
        assertTrue(bytes.take(6).all { it.toInt() == -1 })
        assertTrue(bytes.slice(6..11) == bytes.takeLast(6))
        val row = Reading("192.0.2.1", "Doorbell", "5 GHz · Ch 36", 1, 1, 1, emptyList())
        assertTrue(cameraEvidence(row))
        assertEquals(2, channelCounts(listOf(row, row)).single().second)
        assertTrue(R.string.ports_telnet in portFindings(listOf(23, 80), true))
        assertEquals(listOf(R.string.ports_rtsp), portFindings(listOf(554), false))
        assertEquals("Widget", serviceHints(null, mapOf("md" to "Widget".toByteArray())).model)
    }

    @Test fun nodeReply() {
        val data = ByteArray(48)
        data[2] = 0x80.toByte()
        data[14] = 33
        data[23] = 1
        "OFFICE".padEnd(15).toByteArray().copyInto(data, 24)
        byteArrayOf(2,1,2,3,4,5).copyInto(data,42)
        val text = nodeStatus(data, byteArrayOf(0,0))
        val list = Readings()
        list.pingReply("192.0.2.1", 10, 1)
        val row = list.annotate("192.0.2.1","NetBIOS",text)!!
        assertEquals("OFFICE", row.name)
        assertEquals("02:01:02:03:04:05", row.mac)
        assertEquals(1L, row.count)
    }

    @Test fun graphScaleClamps() {
        assertEquals(0f, strength(-120))
        assertEquals(.5f, strength(-65))
        assertEquals(1f, strength(-20))
    }

    @Test fun demoDoesNotChangeLiveList() {
        val live = Readings()
        for (radio in Radio.entries) {
            val rows = demo(radio, 100000L).sorted()
            assertEquals(4, rows.size)
            if (radio == Radio.LAN) {
                assertTrue(rows.all { it.signal == null && it.address.startsWith("192.0.2.") })
                continue
            }
            assertTrue(rows.all { it.history.size == 28 && it.address.startsWith("02:") })
        }
        assertTrue(live.sorted().isEmpty())
    }

    @Test fun customNamesAndStarsSurviveRefresh() {
        val list = Readings()
        list.add("02:00:00:00:00:01", "Advertised", "BLE", -76, 100)
        list.personalize("02:00:00:00:00:01", "  Desk ", true)
        val restored = Readings(list.sorted())
        restored.add("02:00:00:00:00:01", "New", "BLE", -58, 200)
        val row = restored.sorted().single()
        assertTrue(row.favorite)
        assertEquals("Desk", row.alias)
        assertEquals("New", row.name)
        assertNull(restored.personalize(row.address, "  ", false)?.alias)
    }

    @Test fun filtersAndSorting() {
        val list = Readings()
        list.add("AA:BB:CC", "Zebra", "BLE", -30, 100)
        list.add("DD:EE:FF", "Watch", "BLE", -80, 310000)
        list.personalize("DD:EE:FF", "Atlas", true)
        val rows = list.sorted()
        assertEquals("Atlas", browse(rows, "wat", true, true, SortOrder.NAME, 320000).single().alias)
        assertEquals("Zebra", browse(rows, "aa-bb", false, false, SortOrder.NAME, 320000).single().name)
        assertEquals("Atlas", browse(rows, "", false, false, SortOrder.RECENT, 320000).first().alias)
        assertEquals("Atlas", browse(rows, "", false, false, SortOrder.NAME, 320000).first().alias)
        assertEquals(1, browse(rows, "", false, true, SortOrder.SIGNAL, 320000).size)
    }

    @Test fun bandsAndSecurity() {
        assertTrue(wifiDetail(2484, "[ESS]").contains("Ch 14"))
        assertTrue(wifiDetail(5180, "[RSN-PSK+SAE]").contains("Ch 36 · WPA2/3"))
        assertTrue(wifiDetail(5955, "[RSN-SAE]").contains("6 GHz · Ch 1 · WPA3"))
        assertEquals("900 MHz", wifiDetail(900, ""))
    }
}
