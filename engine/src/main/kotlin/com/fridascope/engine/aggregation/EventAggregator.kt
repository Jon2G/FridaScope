package com.fridascope.engine.aggregation

import com.fridascope.engine.model.SessionSummary
import com.fridascope.engine.model.TraceEvent
import com.fridascope.engine.text.TextBounds
import java.net.URI

/**
 * Aggregates repeated identical events by (category, api, args) with bounded memory caps.
 */
class EventAggregator(
    private val maxUniqueRows: Int = DEFAULT_MAX_UNIQUE_ROWS,
    private val maxTrackedHosts: Int = DEFAULT_MAX_TRACKED_HOSTS,
    private val maxTotalArgBytes: Long = DEFAULT_MAX_TOTAL_ARG_BYTES,
) {
    companion object {
        const val DEFAULT_MAX_UNIQUE_ROWS = 1_000
        const val DEFAULT_MAX_TRACKED_HOSTS = 500
        const val DEFAULT_MAX_TOTAL_ARG_BYTES = 8L * 1024L * 1024L
        const val OMITTED_BODY_NOTICE = "[omitted: session inline body budget reached]"
        private val TRIMMABLE_BODY_KEYS = setOf("request_body", "response_body")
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
    private var totalArgBytes = 0L

    @Synchronized
    fun record(
        timestampSeconds: Double,
        category: String,
        api: String,
        args: Map<String, String>,
    ) {
        val rawSize = estimateArgBytes(args)
        val boundedArgs = if (totalArgBytes + rawSize > maxTotalArgBytes) {
            trimLargeBodies(args)
        } else {
            args
        }

        val key = EventKey(category, api, boundedArgs)
        val existing = entries[key]
        if (existing != null) {
            entries[key] = existing.copy(count = existing.count + 1)
            categoryTotals[category] = (categoryTotals[category] ?: 0) + 1
            recordHostBounded(boundedArgs)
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
            args = boundedArgs,
            count = 1,
        )
        totalArgBytes += estimateArgBytes(boundedArgs)
        categoryTotals[category] = (categoryTotals[category] ?: 0) + 1
        recordHostBounded(boundedArgs)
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
        totalArgBytes = 0L
    }

    private fun estimateArgBytes(args: Map<String, String>): Long {
        var bytes = 0L
        for ((k, v) in args) {
            bytes += k.length.toLong() + v.length.toLong()
        }
        return bytes
    }

    private fun trimLargeBodies(args: Map<String, String>): Map<String, String> {
        var modified = false
        val out = LinkedHashMap<String, String>(args.size)
        for ((k, v) in args) {
            if (k in TRIMMABLE_BODY_KEYS && v.length > OMITTED_BODY_NOTICE.length) {
                out[k] = OMITTED_BODY_NOTICE
                modified = true
            } else {
                out[k] = v
            }
        }
        return if (modified) out else args
    }

    private fun recordHostBounded(args: Map<String, String>) {
        if (observedHosts.size >= maxTrackedHosts) return
        extractHost(args)?.let { observedHosts.add(it) }
    }

    private fun extractHost(args: Map<String, String>): String? {
        val explicitHost = args["host"]?.trim()?.takeIf { it.isNotEmpty() }
        if (explicitHost != null) {
            return TextBounds.truncate(explicitHost, maxLength = 256)
        }
        val url = args["url"]?.trim()?.takeIf { it.isNotEmpty() } ?: return null
        val parsedHost = runCatching { URI(url).host?.takeIf { it.isNotBlank() } }.getOrNull() ?: return null
        return TextBounds.truncate(parsedHost, maxLength = 256)
    }
}
