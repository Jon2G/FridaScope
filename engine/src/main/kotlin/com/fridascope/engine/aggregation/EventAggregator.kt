package com.fridascope.engine.aggregation

import com.fridascope.engine.model.SessionSummary
import com.fridascope.engine.model.TraceEvent
import com.fridascope.engine.redaction.SecretRedactor
import java.net.URI

/**
 * Aggregates repeated identical events by (category, api, args) with bounded memory caps.
 */
class EventAggregator(
    private val maxUniqueRows: Int = DEFAULT_MAX_UNIQUE_ROWS,
    private val maxTrackedHosts: Int = DEFAULT_MAX_TRACKED_HOSTS,
) {
    companion object {
        const val DEFAULT_MAX_UNIQUE_ROWS = 1_000
        const val DEFAULT_MAX_TRACKED_HOSTS = 500
    }

    private data class EventKey(
        val category: String,
        val api: String,
        val args: Map<String, String>,
    )

    private val entries = LinkedHashMap<EventKey, TraceEvent>()
    private val categoryTotals = LinkedHashMap<String, Int>()
    private val observedHosts = LinkedHashSet<String>()
    private var droppedCount = 0

    @Synchronized
    fun record(
        timestampSeconds: Double,
        category: String,
        api: String,
        redactedArgs: Map<String, String>,
    ) {
        val key = EventKey(category, api, redactedArgs)
        val existing = entries[key]
        if (existing != null) {
            entries[key] = existing.copy(count = existing.count + 1)
            categoryTotals[category] = (categoryTotals[category] ?: 0) + 1
            recordHostBounded(redactedArgs)
            return
        }

        if (entries.size >= maxUniqueRows) {
            droppedCount += 1
            return
        }

        entries[key] = TraceEvent(
            t = timestampSeconds,
            category = category,
            api = api,
            args = redactedArgs,
            count = 1,
        )
        categoryTotals[category] = (categoryTotals[category] ?: 0) + 1
        recordHostBounded(redactedArgs)
    }

    @Synchronized
    fun events(): List<TraceEvent> = entries.values.toList()

    @Synchronized
    fun summary(): SessionSummary = SessionSummary(
        byCategory = categoryTotals.toMap(),
        hosts = observedHosts.toList(),
    )

    @Synchronized
    fun recordExternalDrops(count: Int) {
        if (count > 0) {
            val updated = droppedCount.toLong() + count.toLong()
            droppedCount = updated.coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
        }
    }

    @Synchronized
    fun droppedEvents(): Int = droppedCount

    @Synchronized
    fun clear() {
        entries.clear()
        categoryTotals.clear()
        observedHosts.clear()
        droppedCount = 0
    }

    private fun recordHostBounded(args: Map<String, String>) {
        if (observedHosts.size >= maxTrackedHosts) return
        extractHost(args)?.let { observedHosts.add(it) }
    }

    private fun extractHost(args: Map<String, String>): String? {
        val explicitHost = args["host"]?.trim()?.takeIf { it.isNotEmpty() }
        if (explicitHost != null) {
            return SecretRedactor.redactAndTruncate(explicitHost, maxLength = 256)
        }
        val url = args["url"]?.trim()?.takeIf { it.isNotEmpty() } ?: return null
        val parsedHost = runCatching { URI(url).host?.takeIf { it.isNotBlank() } }.getOrNull() ?: return null
        return SecretRedactor.redactAndTruncate(parsedHost, maxLength = 256)
    }
}
