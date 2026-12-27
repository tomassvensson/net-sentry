package io.netsentry.mobile

import android.content.ContentValues
import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper
import androidx.core.database.sqlite.transaction

/** Accessed only from the single database worker. */
class LocalStore(context: Context, file: String = inventoryFile(context)) : SQLiteOpenHelper(context, file, null, 4) {
    override fun onCreate(db: SQLiteDatabase) {
        db.execSQL("""CREATE TABLE readings (
            radio TEXT NOT NULL, address TEXT NOT NULL, name TEXT, detail TEXT NOT NULL,
            first INTEGER NOT NULL, last INTEGER NOT NULL, samples INTEGER NOT NULL,
            history TEXT NOT NULL, alias TEXT, favorite INTEGER NOT NULL DEFAULT 0,
            mac TEXT, vendor_hint TEXT, hostname TEXT, known INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(radio, address))""")
    }
    override fun onUpgrade(db: SQLiteDatabase, oldVersion: Int, newVersion: Int) {
        if (oldVersion < 2) {
            db.execSQL("ALTER TABLE readings ADD COLUMN alias TEXT")
            db.execSQL("ALTER TABLE readings ADD COLUMN favorite INTEGER NOT NULL DEFAULT 0")
        }
        if (oldVersion < 3) {
            db.execSQL("ALTER TABLE readings ADD COLUMN mac TEXT")
            db.execSQL("ALTER TABLE readings ADD COLUMN vendor_hint TEXT")
            db.execSQL("ALTER TABLE readings ADD COLUMN hostname TEXT")
        }
        if (oldVersion < 4) db.execSQL("ALTER TABLE readings ADD COLUMN known INTEGER NOT NULL DEFAULT 0")
    }

    fun load(radio: Radio): Readings {
        val rows = mutableListOf<Reading>()
        readableDatabase.rawQuery("SELECT address,name,detail,first,last,samples,history,alias,favorite,mac,vendor_hint,hostname,known FROM readings WHERE radio=?",
            arrayOf(radio.name)).use { cursor ->
            while (cursor.moveToNext()) {
                rows += Reading(cursor.getString(0), cursor.getString(1), cursor.getString(2),
                    cursor.getLong(3), cursor.getLong(4), cursor.getLong(5),
                    cursor.getString(6).split(',').filter(String::isNotEmpty).map(String::toInt), cursor.getString(7), cursor.getInt(8) != 0,
                    cursor.getString(9), cursor.getString(10), cursor.getString(11), cursor.getInt(12) != 0)
            }
        }
        return Readings(rows)
    }

    fun save(radio: Radio, rows: List<Reading>) {
        writableDatabase.transaction { write(radio, rows) }
    }

    /** All radios in a single inventory must restore together, including merge reads. */
    fun restore(radios: Map<Radio, List<Reading>>) {
        writableDatabase.transaction {
            for ((radio, rows) in radios) {
                val current = load(radio).sorted().associateBy { it.address }
                write(radio, rows.map { merge(current[it.address], it) })
            }
        }
    }

    private fun SQLiteDatabase.write(radio: Radio, rows: List<Reading>) {
        for (row in rows) {
            val values = ContentValues().apply {
                put("radio", radio.name)
                put("address", row.address)
                put("name", row.name)
                put("detail", row.detail)
                put("mac", row.mac)
                put("vendor_hint", row.vendorHint)
                put("hostname", row.hostname)
                put("known", row.known)
                put("first", row.first)
                put("alias", row.alias)
                put("favorite", row.favorite)
                put("last", row.last)
                put("samples", row.count)
                put("history", row.history.joinToString(","))
            }
            check(replaceOrThrow("readings", null, values) != -1L)
        }
    }

    fun clear(radio: Radio) {
        writableDatabase.delete("readings", "radio=?", arrayOf(radio.name))
    }
}
