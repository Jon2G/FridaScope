package com.fridascope.engine.proxy

import java.net.URI
import java.util.Locale
import kotlin.math.abs

data class HookHttpCallRecord(
    val api: String,
    val url: String,
    val host: String,
    val method: String,
    val callStack: String,
    val threadName: String,
    val timestampMs: Long,
    val correlationId: String? = null,
)

data class CorrelatedStackMatch(
    val callStack: String,
    val callerApi: String,
    val threadName: String,
    val confidence: String,
)

data class RetroactiveMatch(
    val exchangeId: String,
    val match: CorrelatedStackMatch,
    val statusCode: Int,
    val statusMessage: String,
)

/**
 * Bidirectional correlator pairing Frida HTTP hook events (which carry Java call stacks,
 * thread names, and request start timestamps) with [ProxyHttpExchange] records (which carry
 * exact HTTP response status codes and wire metadata).
 *
 * Key invariants:
 * - **Separate retention age vs start-time proximity**: buffered entries expire only when
 *   `clockMs() - recordedAtMs > retentionTtlMs` (30s default), while match eligibility checks
 *   `abs(hook.timestampMs - proxy.startedAtEpochMs) <= matchWindowMs` (10s default). This
 *   ensures slow HTTP requests (>10s) are not falsely evicted before response completion.
 * - **Duplicate HttpURLConnection hook coalescing**: `URL.openConnection`,
 *   `HttpURLConnection.getResponseCode`, and `HttpURLConnection.exchange` emitted for the
 *   same underlying connection coalesce cleanly instead of polluting subsequent requests.
 * - **Deterministic 1-to-1 concurrent matching**: matched pending entries are consumed once
 *   in closest-timestamp / FIFO order.
 */
class NetworkTraceCorrelator(
    private val matchWindowMs: Long = DEFAULT_MATCH_WINDOW_MS,
    private val hostFallbackWindowMs: Long = DEFAULT_HOST_FALLBACK_WINDOW_MS,
    private val retentionTtlMs: Long = DEFAULT_RETENTION_TTL_MS,
    private val maxEntries: Int = DEFAULT_MAX_ENTRIES,
    private val clockMs: () -> Long = System::currentTimeMillis,
) {
    private data class PendingHookEntry(
        var api: String,
        val normalizedUrl: String,
        val normalizedHost: String,
        val normalizedPath: String,
        var normalizedMethod: String,
        var callStack: String,
        var threadName: String,
        val timestampMs: Long,
        var correlationId: String?,
        val recordedAtMs: Long,
        val coalescedApis: MutableSet<String> = linkedSetOf(api),
        val observedTimestamps: MutableSet<Long> = linkedSetOf(timestampMs),
    )

    private data class PendingProxyEntry(
        val exchangeId: String,
        val normalizedUrl: String,
        val normalizedHost: String,
        val normalizedPath: String,
        val normalizedMethod: String,
        val startedAtEpochMs: Long,
        val statusCode: Int,
        val statusMessage: String,
        val correlationId: String?,
        val recordedAtMs: Long,
    )

    private data class MatchedHookSignature(
        val exchangeId: String,
        val normalizedUrl: String,
        val normalizedMethod: String,
        val timestampMs: Long,
        val matchedFromOpenConnection: Boolean,
        val matchedApis: MutableSet<String>,
        val observedTimestamps: MutableSet<Long>,
        val recordedAtMs: Long,
    )

    private val lock = Any()
    private val pendingHooks = ArrayDeque<PendingHookEntry>()
    private val unmatchedRecentProxy = ArrayDeque<PendingProxyEntry>()
    private val recentMatchedHooks = ArrayDeque<MatchedHookSignature>()

    /**
     * Records an incoming Frida HTTP hook call.
     *
     * Returns a [RetroactiveMatch] when a recent unmatched proxy exchange already arrived
     * and matches this hook, allowing `TraceEngine` to enrich the proxy event in place.
     */
    fun recordHookCall(record: HookHttpCallRecord): RetroactiveMatch? = synchronized(lock) {
        if (record.callStack.isBlank()) return@synchronized null

        val nowMs = clockMs()
        pruneExpiredLocked(nowMs)

        val normUrl = normalizeUrl(record.url)
        val (parsedHost, parsedPath) = extractHostAndPath(normUrl)
        val normHost = record.host.trim().lowercase(Locale.US).ifEmpty { parsedHost }
        val normMethod = record.method.trim().uppercase(Locale.US)
        val corrId = record.correlationId?.trim()?.takeIf { it.isNotEmpty() }

        // 1. Suppress late duplicate HUC lifecycle hooks that belong to an already-correlated exchange.
        if (isDuplicateOfRecentlyMatchedHucLocked(record.api, normUrl, normMethod, record.timestampMs)) {
            return@synchronized null
        }

        // 2. Check if this hook is a duplicate HUC lifecycle stage of an already-buffered hook.
        if (tryCoalesceIntoPendingHookLocked(record, normUrl, normMethod, corrId)) {
            return@synchronized null
        }

        // 3. Path A (retroactive): check unmatched recent proxy exchanges before buffering.
        val matchedProxyIdx = findBestProxyMatchIndexLocked(
            corrId = corrId,
            normUrl = normUrl,
            normHost = normHost,
            normPath = parsedPath,
            normMethod = normMethod,
            hookTimestampMs = record.timestampMs,
        )
        if (matchedProxyIdx != null) {
            val (idx, confidence) = matchedProxyIdx
            val proxy = removeAtIndex(unmatchedRecentProxy, idx)
            recordMatchedSignatureLocked(
                exchangeId = proxy.exchangeId,
                api = record.api,
                normUrl = normUrl.ifEmpty { proxy.normalizedUrl },
                normMethod = normMethod.ifEmpty { proxy.normalizedMethod },
                timestampMs = record.timestampMs,
                nowMs = nowMs,
            )
            return@synchronized RetroactiveMatch(
                exchangeId = proxy.exchangeId,
                match = CorrelatedStackMatch(
                    callStack = record.callStack,
                    callerApi = record.api,
                    threadName = record.threadName,
                    confidence = confidence,
                ),
                statusCode = proxy.statusCode,
                statusMessage = proxy.statusMessage,
            )
        }

        // 4. Otherwise buffer in pendingHooks (bounded FIFO).
        while (pendingHooks.size >= maxEntries) {
            pendingHooks.removeFirst()
        }
        pendingHooks.addLast(
            PendingHookEntry(
                api = record.api,
                normalizedUrl = normUrl,
                normalizedHost = normHost,
                normalizedPath = parsedPath,
                normalizedMethod = normMethod,
                callStack = record.callStack,
                threadName = record.threadName,
                timestampMs = record.timestampMs,
                correlationId = corrId,
                recordedAtMs = nowMs,
            ),
        )
        null
    }

    /**
     * Attempts to match an incoming [ProxyHttpExchange] against buffered Frida hook calls.
     *
     * If a match is found, consumes the matched hook entry and returns [CorrelatedStackMatch].
     * Otherwise stores the proxy exchange in `unmatchedRecentProxy` so a late-arriving Frida
     * hook can retroactively enrich it.
     */
    fun correlateProxyExchange(exchange: ProxyHttpExchange): CorrelatedStackMatch? = synchronized(lock) {
        val nowMs = clockMs()
        pruneExpiredLocked(nowMs)

        val normUrl = normalizeUrl(exchange.url)
        val (parsedHost, parsedPath) = extractHostAndPath(normUrl)
        val normHost = exchange.host.trim().lowercase(Locale.US).ifEmpty { parsedHost }
        val normMethod = exchange.method.trim().uppercase(Locale.US)
        val corrId = exchange.correlationId?.trim()?.takeIf { it.isNotEmpty() }

        val matchedHookIdx = findBestHookMatchIndexLocked(
            corrId = corrId,
            normUrl = normUrl,
            normHost = normHost,
            normPath = parsedPath,
            normMethod = normMethod,
            proxyStartMs = exchange.startedAtEpochMs,
        )

        if (matchedHookIdx != null) {
            val (idx, confidence) = matchedHookIdx
            val hook = removeAtIndex(pendingHooks, idx)
            drainSupersededOpenConnectionDuplicateLocked(hook)
            recordMatchedSignatureLocked(
                exchangeId = exchange.exchangeId,
                api = hook.api,
                normUrl = hook.normalizedUrl.ifEmpty { normUrl },
                normMethod = hook.normalizedMethod.ifEmpty { normMethod },
                timestampMs = hook.timestampMs,
                nowMs = nowMs,
                additionalApis = hook.coalescedApis,
                additionalTimestamps = hook.observedTimestamps,
            )
            return@synchronized CorrelatedStackMatch(
                callStack = hook.callStack,
                callerApi = hook.api,
                threadName = hook.threadName,
                confidence = confidence,
            )
        }

        // Not matched yet -> retain in unmatchedRecentProxy for retroactive correlation.
        while (unmatchedRecentProxy.size >= maxEntries) {
            unmatchedRecentProxy.removeFirst()
        }
        unmatchedRecentProxy.addLast(
            PendingProxyEntry(
                exchangeId = exchange.exchangeId,
                normalizedUrl = normUrl,
                normalizedHost = normHost,
                normalizedPath = parsedPath,
                normalizedMethod = normMethod,
                startedAtEpochMs = exchange.startedAtEpochMs,
                statusCode = exchange.statusCode,
                statusMessage = exchange.statusMessage,
                correlationId = corrId,
                recordedAtMs = nowMs,
            ),
        )
        null
    }

    fun clear() = synchronized(lock) {
        pendingHooks.clear()
        unmatchedRecentProxy.clear()
        recentMatchedHooks.clear()
    }

    internal fun pendingHookCount(): Int = synchronized(lock) { pendingHooks.size }

    internal fun unmatchedProxyCount(): Int = synchronized(lock) { unmatchedRecentProxy.size }

    private fun pruneExpiredLocked(nowMs: Long) {
        while (pendingHooks.isNotEmpty() && (nowMs - pendingHooks.first().recordedAtMs) > retentionTtlMs) {
            pendingHooks.removeFirst()
        }
        while (unmatchedRecentProxy.isNotEmpty() && (nowMs - unmatchedRecentProxy.first().recordedAtMs) > retentionTtlMs) {
            unmatchedRecentProxy.removeFirst()
        }
        while (recentMatchedHooks.isNotEmpty() && (nowMs - recentMatchedHooks.first().recordedAtMs) > retentionTtlMs) {
            recentMatchedHooks.removeFirst()
        }
    }

    private fun isHucFamilyApi(api: String): Boolean =
        api == "URL.openConnection" || api.startsWith("HttpURLConnection.")

    private fun isDuplicateOfRecentlyMatchedHucLocked(
        api: String,
        normUrl: String,
        normMethod: String,
        timestampMs: Long,
    ): Boolean {
        if (!isHucFamilyApi(api) || normUrl.isEmpty()) return false
        for (sig in recentMatchedHooks) {
            if (sig.normalizedUrl != normUrl) continue
            val sameStartTs = timestampMs in sig.observedTimestamps
            val withinOpenConnWindow = sig.matchedFromOpenConnection &&
                abs(timestampMs - sig.timestampMs) <= HUC_COALESCE_WINDOW_MS
            val methodCompatible = sig.normalizedMethod.isEmpty() ||
                normMethod.isEmpty() ||
                sig.normalizedMethod == normMethod
            if ((sameStartTs || withinOpenConnWindow) && methodCompatible && api !in sig.matchedApis) {
                sig.matchedApis.add(api)
                sig.observedTimestamps.add(timestampMs)
                return true
            }
        }
        return false
    }

    private fun tryCoalesceIntoPendingHookLocked(
        record: HookHttpCallRecord,
        normUrl: String,
        normMethod: String,
        corrId: String?,
    ): Boolean {
        if (!isHucFamilyApi(record.api) || normUrl.isEmpty()) return false
        for (entry in pendingHooks) {
            if (!isHucFamilyApi(entry.api)) continue
            if (entry.normalizedUrl != normUrl) continue

            val sameStartTs = record.timestampMs in entry.observedTimestamps
            val openConnUpgrade = entry.api == "URL.openConnection" &&
                entry.normalizedMethod.isEmpty() &&
                record.api != "URL.openConnection" &&
                abs(record.timestampMs - entry.timestampMs) <= HUC_COALESCE_WINDOW_MS
            val reverseOpenConn = record.api == "URL.openConnection" &&
                normMethod.isEmpty() &&
                entry.api != "URL.openConnection" &&
                abs(record.timestampMs - entry.timestampMs) <= HUC_COALESCE_WINDOW_MS
            val methodCompatible = entry.normalizedMethod.isEmpty() ||
                normMethod.isEmpty() ||
                entry.normalizedMethod == normMethod

            if ((sameStartTs || openConnUpgrade || reverseOpenConn) &&
                methodCompatible &&
                record.api !in entry.coalescedApis
            ) {
                entry.coalescedApis.add(record.api)
                entry.observedTimestamps.add(record.timestampMs)
                if (entry.normalizedMethod.isEmpty() && normMethod.isNotEmpty()) {
                    entry.normalizedMethod = normMethod
                }
                if (entry.correlationId == null && corrId != null) {
                    entry.correlationId = corrId
                }
                if (entry.threadName.isEmpty() && record.threadName.isNotEmpty()) {
                    entry.threadName = record.threadName
                }
                // Preserve earliest caller stack; if the earlier entry was blank or a later non-openConnection
                // stage arrived first and URL.openConnection arrived second, keep the earliest timestamp's stack.
                if (entry.callStack.isBlank() ||
                    (reverseOpenConn && record.timestampMs <= entry.timestampMs)
                ) {
                    entry.callStack = record.callStack
                }
                // Upgrade generic URL.openConnection label to more specific HttpURLConnection API if available.
                if (entry.api == "URL.openConnection" && record.api != "URL.openConnection") {
                    entry.api = record.api
                }
                return true
            }
        }
        return false
    }

    private fun drainSupersededOpenConnectionDuplicateLocked(matched: PendingHookEntry) {
        if (!isHucFamilyApi(matched.api) || matched.normalizedUrl.isEmpty()) return
        val iter = pendingHooks.iterator()
        while (iter.hasNext()) {
            val candidate = iter.next()
            if (candidate.api == "URL.openConnection" &&
                candidate.normalizedMethod.isEmpty() &&
                candidate.normalizedUrl == matched.normalizedUrl &&
                abs(candidate.timestampMs - matched.timestampMs) <= HUC_COALESCE_WINDOW_MS
            ) {
                matched.coalescedApis.add(candidate.api)
                iter.remove()
                break
            }
        }
    }

    private fun recordMatchedSignatureLocked(
        exchangeId: String,
        api: String,
        normUrl: String,
        normMethod: String,
        timestampMs: Long,
        nowMs: Long,
        additionalApis: Set<String> = emptySet(),
        additionalTimestamps: Set<Long> = emptySet(),
    ) {
        if (!isHucFamilyApi(api) && additionalApis.none { isHucFamilyApi(it) }) return
        while (recentMatchedHooks.size >= maxEntries) {
            recentMatchedHooks.removeFirst()
        }
        val apis = LinkedHashSet<String>()
        apis.add(api)
        apis.addAll(additionalApis)
        val timestamps = LinkedHashSet<Long>()
        timestamps.add(timestampMs)
        timestamps.addAll(additionalTimestamps)
        recentMatchedHooks.addLast(
            MatchedHookSignature(
                exchangeId = exchangeId,
                normalizedUrl = normUrl,
                normalizedMethod = normMethod,
                timestampMs = timestampMs,
                matchedFromOpenConnection = "URL.openConnection" in apis,
                matchedApis = apis,
                observedTimestamps = timestamps,
                recordedAtMs = nowMs,
            ),
        )
    }

    private fun findBestHookMatchIndexLocked(
        corrId: String?,
        normUrl: String,
        normHost: String,
        normPath: String,
        normMethod: String,
        proxyStartMs: Long,
    ): Pair<Int, String>? {
        // Priority 1: exact correlationId
        if (corrId != null) {
            pendingHooks.forEachIndexed { idx, h ->
                if (h.correlationId == corrId) return idx to "id"
            }
        }

        // Priority 2: exact (normalizedUrl, normalizedMethod) within matchWindowMs
        pickBestIndex(pendingHooks, proxyStartMs, { it.timestampMs }) { h ->
            normUrl.isNotEmpty() &&
                h.normalizedUrl == normUrl &&
                normMethod.isNotEmpty() &&
                h.normalizedMethod == normMethod &&
                abs(h.timestampMs - proxyStartMs) <= matchWindowMs
        }?.let { return it to "exact" }

        // Priority 3: exact normalizedUrl where hook method is blank (e.g. URL.openConnection)
        pickBestIndex(pendingHooks, proxyStartMs, { it.timestampMs }) { h ->
            normUrl.isNotEmpty() &&
                h.normalizedUrl == normUrl &&
                (h.normalizedMethod.isEmpty() || normMethod.isEmpty()) &&
                abs(h.timestampMs - proxyStartMs) <= matchWindowMs
        }?.let { return it to "url" }

        // Priority 4: exact (host, normalizedPath) ignoring query params with matching/blank method
        pickBestIndex(pendingHooks, proxyStartMs, { it.timestampMs }) { h ->
            normHost.isNotEmpty() &&
                normPath.isNotEmpty() &&
                h.normalizedHost == normHost &&
                h.normalizedPath == normPath &&
                (h.normalizedMethod.isEmpty() || normMethod.isEmpty() || h.normalizedMethod == normMethod) &&
                abs(h.timestampMs - proxyStartMs) <= matchWindowMs
        }?.let { return it to "path" }

        // Priority 5: host-only fallback within narrower hostFallbackWindowMs.
        // Strictly restricted to cases where at least one side lacks an explicit URL/path,
        // never cross-matching two records with conflicting explicit paths on the same host.
        pickBestIndex(pendingHooks, proxyStartMs, { it.timestampMs }) { h ->
            normHost.isNotEmpty() &&
                h.normalizedHost == normHost &&
                (h.normalizedUrl.isEmpty() || normUrl.isEmpty()) &&
                abs(h.timestampMs - proxyStartMs) <= hostFallbackWindowMs
        }?.let { return it to "host" }

        return null
    }

    private fun findBestProxyMatchIndexLocked(
        corrId: String?,
        normUrl: String,
        normHost: String,
        normPath: String,
        normMethod: String,
        hookTimestampMs: Long,
    ): Pair<Int, String>? {
        // Priority 1: exact correlationId
        if (corrId != null) {
            unmatchedRecentProxy.forEachIndexed { idx, p ->
                if (p.correlationId == corrId) return idx to "id"
            }
        }

        // Priority 2: exact (normalizedUrl, normalizedMethod) within matchWindowMs
        pickBestIndex(unmatchedRecentProxy, hookTimestampMs, { it.startedAtEpochMs }) { p ->
            normUrl.isNotEmpty() &&
                p.normalizedUrl == normUrl &&
                normMethod.isNotEmpty() &&
                p.normalizedMethod == normMethod &&
                abs(hookTimestampMs - p.startedAtEpochMs) <= matchWindowMs
        }?.let { return it to "exact" }

        // Priority 3: exact normalizedUrl where hook method is blank
        pickBestIndex(unmatchedRecentProxy, hookTimestampMs, { it.startedAtEpochMs }) { p ->
            normUrl.isNotEmpty() &&
                p.normalizedUrl == normUrl &&
                (normMethod.isEmpty() || p.normalizedMethod.isEmpty()) &&
                abs(hookTimestampMs - p.startedAtEpochMs) <= matchWindowMs
        }?.let { return it to "url" }

        // Priority 4: exact (host, normalizedPath) ignoring query params with matching/blank method
        pickBestIndex(unmatchedRecentProxy, hookTimestampMs, { it.startedAtEpochMs }) { p ->
            normHost.isNotEmpty() &&
                normPath.isNotEmpty() &&
                p.normalizedHost == normHost &&
                p.normalizedPath == normPath &&
                (normMethod.isEmpty() || p.normalizedMethod.isEmpty() || normMethod == p.normalizedMethod) &&
                abs(hookTimestampMs - p.startedAtEpochMs) <= matchWindowMs
        }?.let { return it to "path" }

        // Priority 5: host-only fallback within narrower hostFallbackWindowMs.
        // Strictly restricted to cases where at least one side lacks an explicit URL/path,
        // never cross-matching two records with conflicting explicit paths on the same host.
        pickBestIndex(unmatchedRecentProxy, hookTimestampMs, { it.startedAtEpochMs }) { p ->
            normHost.isNotEmpty() &&
                p.normalizedHost == normHost &&
                (normUrl.isEmpty() || p.normalizedUrl.isEmpty()) &&
                abs(hookTimestampMs - p.startedAtEpochMs) <= hostFallbackWindowMs
        }?.let { return it to "host" }

        return null
    }

    /**
     * Picks the candidate with the smallest `abs(candidateTs - targetTs)`,
     * deterministically breaking ties in FIFO order (earliest index wins).
     */
    private inline fun <T> pickBestIndex(
        deque: ArrayDeque<T>,
        targetTs: Long,
        tsSelector: (T) -> Long,
        predicate: (T) -> Boolean,
    ): Int? {
        var bestIdx = -1
        var bestDelta = Long.MAX_VALUE
        for (i in deque.indices) {
            val item = deque[i]
            if (!predicate(item)) continue
            val delta = abs(tsSelector(item) - targetTs)
            if (delta < bestDelta) {
                bestDelta = delta
                bestIdx = i
            }
        }
        return if (bestIdx >= 0) bestIdx else null
    }

    private fun <T> removeAtIndex(deque: ArrayDeque<T>, index: Int): T =
        deque.removeAt(index)

    companion object {
        const val DEFAULT_MATCH_WINDOW_MS: Long = 10_000L
        const val DEFAULT_HOST_FALLBACK_WINDOW_MS: Long = 2_000L
        const val DEFAULT_RETENTION_TTL_MS: Long = 30_000L
        const val DEFAULT_MAX_ENTRIES: Int = 512
        private const val HUC_COALESCE_WINDOW_MS: Long = 150L

        /**
         * Normalizes an HTTP/HTTPS URL for correlation:
         * - Lowercases scheme and host
         * - Strips default ports (`:80` on `http`, `:443` on `https`)
         * - Normalizes empty path to `/`
         * - Preserves path and query string, strips fragment
         */
        fun normalizeUrl(rawUrl: String): String {
            val trimmed = rawUrl.trim()
            if (trimmed.isEmpty()) return ""
            val viaUri = runCatching {
                val uri = URI(trimmed)
                val scheme = uri.scheme?.lowercase(Locale.US) ?: return@runCatching null
                val rawHost = uri.host ?: return@runCatching null
                val hostLower = rawHost.lowercase(Locale.US)
                val port = uri.port
                val includePort = port != -1 &&
                    !((scheme == "http" && port == 80) || (scheme == "https" && port == 443))
                val authority = if (includePort) "$hostLower:$port" else hostLower
                val path = uri.rawPath?.takeIf { it.isNotEmpty() } ?: "/"
                val query = uri.rawQuery
                if (query != null) {
                    "$scheme://$authority$path?$query"
                } else {
                    "$scheme://$authority$path"
                }
            }.getOrNull()
            if (viaUri != null) return viaUri

            return runCatching {
                val parts = HttpWireCodec.parseAbsoluteUrlParts(trimmed)
                HttpWireCodec.buildCanonicalUrl(
                    scheme = parts.scheme,
                    host = parts.host.lowercase(Locale.US),
                    port = parts.port,
                    pathAndQuery = parts.pathAndQuery,
                )
            }.getOrDefault(trimmed)
        }

        internal fun extractHostAndPath(normalizedUrl: String): Pair<String, String> {
            if (normalizedUrl.isEmpty()) return "" to ""
            val viaUri = runCatching {
                val uri = URI(normalizedUrl)
                val host = uri.host?.removePrefix("[")?.removeSuffix("]")?.lowercase(Locale.US).orEmpty()
                val path = uri.rawPath?.takeIf { it.isNotEmpty() } ?: "/"
                if (host.isNotEmpty()) host to path else null
            }.getOrNull()
            if (viaUri != null) return viaUri

            return runCatching {
                val parts = HttpWireCodec.parseAbsoluteUrlParts(normalizedUrl)
                val host = parts.host.removePrefix("[").removeSuffix("]").lowercase(Locale.US)
                val path = parts.pathAndQuery.substringBefore('?').ifEmpty { "/" }
                host to path
            }.getOrDefault("" to "")
        }
    }
}
