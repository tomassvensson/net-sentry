package io.netsentry.mobile

import org.junit.Assert.*
import org.junit.Test

class BackupTest {
    private val row = Reading("192.0.2.1", "Printer", "Printing · 631", 10, 20, 3, listOf(-50, -60), "Desk", true,
        "00:11:32:00:00:01", "Synology", "desk.local")

    @Test fun restoresEveryField() {
        val inventories = mapOf("Default" to mapOf(Radio.LAN to listOf(row)),
            "Office" to mapOf(Radio.BLE to listOf(row.copy(name = null, alias = null, mac = null))))
        assertEquals(inventories, decodeBackup(encodeBackup(inventories)))
    }

    @Test fun rejectsDuplicateAddressesOnlyWithinOneRadioAndInventory() {
        val invalid = encodeBackup(mapOf("Default" to mapOf(Radio.LAN to listOf(row, row))))
        assertTrue(runCatching { decodeBackup(invalid) }.isFailure)
        val valid = mapOf("Default" to mapOf(Radio.LAN to listOf(row), Radio.BLE to listOf(row)))
        assertEquals(valid, decodeBackup(encodeBackup(valid)))
    }

    @Test fun rejectsDamagedFiles() {
        val good = encodeBackup(mapOf("Default" to mapOf(Radio.LAN to listOf(row))))
        for (bad in listOf("", "{}", good.dropLast(5), good.replace("\"format\":1", "\"format\":9"),
            good.replace("Default", "../escape"), good.replace("\"radio\":\"LAN\"", "\"radio\":\"X\""),
            good.replace("\"count\":3", "\"count\":0"))) {
            assertTrue(bad, runCatching { decodeBackup(bad) }.isFailure)
        }
    }

    @Test fun restoringKeepsNewerReadingsAndPersonalMarks() {
        val current = row.copy(last = 30, detail = "Web", alias = null, favorite = false, hostname = null)
        val merged = merge(current, row.copy(first = 5))
        assertEquals("Web", merged.detail)
        assertEquals(30L, merged.last)
        assertEquals(5L, merged.first)
        assertEquals("Desk", merged.alias)
        assertTrue(merged.favorite)
        assertEquals("desk.local", merged.hostname)
        assertEquals("Mine", merge(row.copy(alias = "Mine"), row).alias)
    }
}
