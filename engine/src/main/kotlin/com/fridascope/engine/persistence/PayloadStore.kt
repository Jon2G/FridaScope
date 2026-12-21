package com.fridascope.engine.persistence

import com.fridascope.engine.text.TextBounds
import kotlinx.serialization.Serializable

object PayloadLimits {
    const val INLINE_PREVIEW_MAX_CHARS: Int = 4_096
    const val FULL_BODY_MAX_CHARS: Int = 512 * 1024
    const val DEFAULT_MAX_BYTES_PER_SESSION: Long = 10L * 1024L * 1024L
    const val DEFAULT_MAX_TOTAL_BYTES: Long = 50L * 1024L * 1024L
    val VALID_ID_REGEX = Regex("""^[A-Za-z0-9_-]{1,64}$""")
}

@Serializable
data class StoredPayload(
    val sessionId: String,
    val bodyId: String,
    val direction: String,
    val contentType: String = "",
    val originalBytes: Int = 0,
    val bodyText: String,
)

/**
 * Persistence abstraction for full network request/response bodies that exceed
 * the 4 KB inline event preview cap.
 */
interface PayloadStore {
    fun saveBody(
        sessionId: String,
        bodyId: String,
        direction: String,
        contentType: String,
        originalBytes: Int,
        bodyText: String,
    ): Boolean

    fun loadBody(sessionId: String, bodyId: String): StoredPayload?

    fun loadAllForSession(sessionId: String): Map<String, StoredPayload>

    fun hasBodiesForSession(sessionId: String): Boolean

    fun deleteSessionBodies(sessionId: String): Int

    fun clearAll(): Int

    fun totalBytes(): Long
}

/**
 * Thread-safe bounded in-memory [PayloadStore] for JVM tests and lightweight non-Android runs.
 */
class InMemoryPayloadStore(
    private val maxBytesPerSession: Long = PayloadLimits.DEFAULT_MAX_BYTES_PER_SESSION,
    private val maxTotalBytes: Long = PayloadLimits.DEFAULT_MAX_TOTAL_BYTES,
) : PayloadStore {
    private val lock = Any()
    private val sessions = LinkedHashMap<String, LinkedHashMap<String, StoredPayload>>()
    private val sessionByteTotals = HashMap<String, Long>()
    private var currentTotalBytes: Long = 0L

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
        val sizeBytes = safeBody.toByteArray(Charsets.UTF_8).size.toLong()

        synchronized(lock) {
            val sessionMap = sessions.getOrPut(sessionId) { LinkedHashMap() }
            val existingBytes = sessionMap[bodyId]?.bodyText?.toByteArray(Charsets.UTF_8)?.size?.toLong() ?: 0L
            val sessionBytes = (sessionByteTotals[sessionId] ?: 0L) - existingBytes
            if (sessionBytes + sizeBytes > maxBytesPerSession) {
                return false
            }

            // Evict oldest other sessions if total cap would be exceeded.
            while (currentTotalBytes - existingBytes + sizeBytes > maxTotalBytes) {
                val oldestKey = sessions.keys.firstOrNull { it != sessionId } ?: break
                evictSessionLocked(oldestKey)
            }
            if (currentTotalBytes - existingBytes + sizeBytes > maxTotalBytes) {
                return false
            }

            sessionMap[bodyId] = StoredPayload(
                sessionId = sessionId,
                bodyId = bodyId,
                direction = safeDirection,
                contentType = safeContentType,
                originalBytes = originalBytes.coerceAtLeast(0),
                bodyText = safeBody,
            )
            sessionByteTotals[sessionId] = sessionBytes + sizeBytes
            currentTotalBytes = (currentTotalBytes - existingBytes + sizeBytes).coerceAtLeast(0L)
            return true
        }
    }

    override fun loadBody(sessionId: String, bodyId: String): StoredPayload? = synchronized(lock) {
        sessions[sessionId]?.get(bodyId)
    }

    override fun loadAllForSession(sessionId: String): Map<String, StoredPayload> = synchronized(lock) {
        sessions[sessionId]?.toMap().orEmpty()
    }

    override fun hasBodiesForSession(sessionId: String): Boolean = synchronized(lock) {
        sessions[sessionId]?.isNotEmpty() == true
    }

    override fun deleteSessionBodies(sessionId: String): Int = synchronized(lock) {
        evictSessionLocked(sessionId)
    }

    override fun clearAll(): Int = synchronized(lock) {
        val count = sessions.values.sumOf { it.size }
        sessions.clear()
        sessionByteTotals.clear()
        currentTotalBytes = 0L
        count
    }

    override fun totalBytes(): Long = synchronized(lock) { currentTotalBytes }

    private fun evictSessionLocked(sessionId: String): Int {
        val removed = sessions.remove(sessionId) ?: return 0
        val bytes = sessionByteTotals.remove(sessionId) ?: 0L
        currentTotalBytes = (currentTotalBytes - bytes).coerceAtLeast(0L)
        return removed.size
    }
}
