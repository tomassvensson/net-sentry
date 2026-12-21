package io.netsentry.mobile

import android.content.Context
import android.database.sqlite.SQLiteDatabase
import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/** An update must keep what older releases saved. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class UpgradeTest {
    private val context = ApplicationProvider.getApplicationContext<Context>()

    private fun upgrade(version: Int, extraColumns: String, extraValues: String): Reading {
        val name = "upgrade-$version.db"
        SQLiteDatabase.openOrCreateDatabase(context.getDatabasePath(name).apply { parentFile!!.mkdirs() }, null).use {
            it.execSQL("""CREATE TABLE readings (radio TEXT NOT NULL, address TEXT NOT NULL, name TEXT,
                detail TEXT NOT NULL, first INTEGER NOT NULL, last INTEGER NOT NULL, samples INTEGER NOT NULL,
                history TEXT NOT NULL$extraColumns, PRIMARY KEY(radio, address))""")
            it.execSQL("INSERT INTO readings VALUES ('BLE','02:00:00:00:00:01','Tag','BLE',1,2,3,'-60,-50'$extraValues)")
            it.version = version
        }
        return LocalStore(context, name).use { it.load(Radio.BLE).sorted().single() }
    }

    @Test fun fromTheFirstSchema() {
        val row = upgrade(1, "", "")
        assertEquals("Tag", row.name)
        assertEquals(listOf(-60, -50), row.history)
        assertFalse(row.favorite)
    }

    @Test fun fromTheThirdSchemaAddsKnown() {
        val row = upgrade(3, ", alias TEXT, favorite INTEGER NOT NULL DEFAULT 0, mac TEXT, vendor_hint TEXT, hostname TEXT",
            ",'Keys',1,NULL,NULL,'keys.local'")
        assertEquals("keys.local", row.hostname)
        assertFalse(row.known)
    }

    @Test fun fromTheSecondSchemaKeepsNamesAndStars() {
        val row = upgrade(2, ", alias TEXT, favorite INTEGER NOT NULL DEFAULT 0", ",'Keys',1")
        assertEquals("Keys", row.alias)
        assertTrue(row.favorite)
        assertNull(row.mac)
    }
}
