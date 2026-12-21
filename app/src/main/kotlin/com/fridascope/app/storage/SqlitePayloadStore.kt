package com.fridascope.app.storage

import android.content.ContentValues
import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper
import com.fridascope.engine.persistence.PayloadLimits
import com.fridascope.engine.persistence.PayloadStore
import com.fridascope.engine.persistence.StoredPayload
import com.fridascope.engine.text.TextBounds

/**
 * Local SQLite store for full network request/response bodies exceeding
 * the 4 KB inline event preview cap.
 */
class SqlitePayloadStore(
    context: Context,
    private val maxBytesPerSession: Long = PayloadLimits.DEFAULT_MAX_BYTES_PER_SESSION,
    private val maxTotalBytes: Long = PayloadLimits.DEFAULT_MAX_TOTAL_BYTES,
) : SQLiteOpenHelper(context.applicationContext, DB_NAME, null, DB_VERSION), PayloadStore {

    companion object {
        const val DB_NAME = "fridascope_payloads.db"
        const val DB_VERSION = 1
        private const val TABLE = "network_payloads"
    }

    private val dbLock = Any()

    init {
        setWriteAheadLoggingEnabled(true)
    }

    override fun onCreate(db: SQLiteDatabase) {
        db.execSQL(
            """
            CREATE TABLE IF NOT EXISTS $TABLE (
                session_id TEXT NOT NULL,
                body_id TEXT NOT NULL,
                direction TEXT NOT NULL,
                content_type TEXT NOT NULL,
                original_bytes INTEGER NOT NULL,
                stored_bytes INTEGER NOT NULL,
                body_text TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                PRIMARY KEY (session_id, body_id)
            )
            """.trimIndent(),
        )
        db.execSQL(
            "CREATE INDEX IF NOT EXISTS idx_payloads_session_created ON $TABLE(session_id, created_at)",
        )
    }

    override fun onUpgrade(db: SQLiteDatabase, oldVersion: Int, newVersion: Int) {
        db.execSQL("DROP TABLE IF EXISTS $TABLE")
        onCreate(db)
    }

    override fun saveBody(
        sessionId: String,
        bodyId: String,
        direction: String,
        contentType: String,
        originalBytes: Int,
        bodyText: String,
    ): Boolean {
        if (!PayloadLimits.VALID_ID_REGEX.matches(sessionId) ||
            !PayloadLimits.VALID_ID_REGEX.matches(bodyId)
        ) {
            return false
        }

        val safeBody = TextBounds.truncate(
            bodyText,
            maxLength = PayloadLimits.FULL_BODY_MAX_CHARS,
        )
        val safeDirection = TextBounds.truncate(direction, maxLength = 32)
        val safeContentType = TextBounds.truncate(contentType, maxLength = 128)
        val storedBytes = safeBody.toByteArray(Charsets.UTF_8).size.toLong()

        return synchronized(dbLock) {
            val db = writableDatabase
            db.beginTransaction()
            try {
                val existingBytes = queryRowBytesLocked(db, sessionId, bodyId)
                val sessionBytes = querySessionBytesLocked(db, sessionId) - existingBytes
                if (sessionBytes + storedBytes > maxBytesPerSession) {
                    return@synchronized false
                }

                var currentTotal = queryTotalBytesLocked(db) - existingBytes
                while (currentTotal + storedBytes > maxTotalBytes) {
                    val oldestSid = queryOldestOtherSessionLocked(db, sessionId) ?: break
                    val freed = querySessionBytesLocked(db, oldestSid)
                    db.delete(TABLE, "session_id = ?", arrayOf(oldestSid))
                    currentTotal = (currentTotal - freed).coerceAtLeast(0L)
                }
                if (currentTotal + storedBytes > maxTotalBytes) {
                    return@synchronized false
                }

                val values = ContentValues().apply {
                    put("session_id", sessionId)
                    put("body_id", bodyId)
                    put("direction", safeDirection)
                    put("content_type", safeContentType)
                    put("original_bytes", originalBytes.coerceAtLeast(0))
                    put("stored_bytes", storedBytes)
                    put("body_text", safeBody)
                    put("created_at", System.currentTimeMillis())
                }
                val rowId = db.insertWithOnConflict(
                    TABLE,
                    null,
                    values,
                    SQLiteDatabase.CONFLICT_REPLACE,
                )
                db.setTransactionSuccessful()
                rowId != -1L
            } finally {
                db.endTransaction()
            }
        }
    }

    override fun loadBody(sessionId: String, bodyId: String): StoredPayload? {
        if (!PayloadLimits.VALID_ID_REGEX.matches(sessionId) ||
            !PayloadLimits.VALID_ID_REGEX.matches(bodyId)
        ) {
            return null
        }
        return synchronized(dbLock) {
            readableDatabase.query(
                TABLE,
                arrayOf("direction", "content_type", "original_bytes", "body_text"),
                "session_id = ? AND body_id = ?",
                arrayOf(sessionId, bodyId),
                null,
                null,
                null,
                "1",
            ).use { cursor ->
                if (!cursor.moveToFirst()) return@use null
                StoredPayload(
                    sessionId = sessionId,
                    bodyId = bodyId,
                    direction = cursor.getString(0) ?: "",
                    contentType = cursor.getString(1) ?: "",
                    originalBytes = cursor.getInt(2),
                    bodyText = cursor.getString(3) ?: "",
                )
            }
        }
    }

    override fun loadAllForSession(sessionId: String): Map<String, StoredPayload> {
        if (!PayloadLimits.VALID_ID_REGEX.matches(sessionId)) return emptyMap()
        return synchronized(dbLock) {
            val out = LinkedHashMap<String, StoredPayload>()
            readableDatabase.query(
                TABLE,
                arrayOf("body_id", "direction", "content_type", "original_bytes", "body_text"),
                "session_id = ?",
                arrayOf(sessionId),
                null,
                null,
                "created_at ASC",
            ).use { cursor ->
                while (cursor.moveToNext()) {
                    val bodyId = cursor.getString(0) ?: continue
                    out[bodyId] = StoredPayload(
                        sessionId = sessionId,
                        bodyId = bodyId,
                        direction = cursor.getString(1) ?: "",
                        contentType = cursor.getString(2) ?: "",
                        originalBytes = cursor.getInt(3),
                        bodyText = cursor.getString(4) ?: "",
                    )
                }
            }
            out
        }
    }

    override fun hasBodiesForSession(sessionId: String): Boolean {
        if (!PayloadLimits.VALID_ID_REGEX.matches(sessionId)) return false
        return synchronized(dbLock) {
            readableDatabase.rawQuery(
                "SELECT 1 FROM $TABLE WHERE session_id = ? LIMIT 1",
                arrayOf(sessionId),
            ).use { cursor ->
                cursor.moveToFirst()
            }
        }
    }

    override fun deleteSessionBodies(sessionId: String): Int {
        if (!PayloadLimits.VALID_ID_REGEX.matches(sessionId)) return 0
        return synchronized(dbLock) {
            writableDatabase.delete(TABLE, "session_id = ?", arrayOf(sessionId))
        }
    }

    override fun clearAll(): Int = synchronized(dbLock) {
        writableDatabase.delete(TABLE, null, null)
    }

    override fun totalBytes(): Long = synchronized(dbLock) {
        queryTotalBytesLocked(readableDatabase)
    }

    private fun queryRowBytesLocked(db: SQLiteDatabase, sessionId: String, bodyId: String): Long =
        db.rawQuery(
            "SELECT stored_bytes FROM $TABLE WHERE session_id = ? AND body_id = ?",
            arrayOf(sessionId, bodyId),
        ).use { cursor ->
            if (cursor.moveToFirst()) cursor.getLong(0) else 0L
        }

    private fun querySessionBytesLocked(db: SQLiteDatabase, sessionId: String): Long =
        db.rawQuery(
            "SELECT COALESCE(SUM(stored_bytes), 0) FROM $TABLE WHERE session_id = ?",
            arrayOf(sessionId),
        ).use { cursor ->
            if (cursor.moveToFirst()) cursor.getLong(0) else 0L
        }

    private fun queryTotalBytesLocked(db: SQLiteDatabase): Long =
        db.rawQuery("SELECT COALESCE(SUM(stored_bytes), 0) FROM $TABLE", null).use { cursor ->
            if (cursor.moveToFirst()) cursor.getLong(0) else 0L
        }

    private fun queryOldestOtherSessionLocked(db: SQLiteDatabase, protectedSessionId: String): String? =
        db.rawQuery(
            """
            SELECT session_id FROM $TABLE
            WHERE session_id != ?
            GROUP BY session_id
            ORDER BY MIN(created_at) ASC
            LIMIT 1
            """.trimIndent(),
            arrayOf(protectedSessionId),
        ).use { cursor ->
            if (cursor.moveToFirst()) cursor.getString(0) else null
        }
}
