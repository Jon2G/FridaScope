package com.fridascope.app

import com.fridascope.engine.model.DetectionRecord
import com.fridascope.engine.model.EngineSnapshot
import com.fridascope.engine.model.RunningProcessInfo
import com.fridascope.engine.model.SessionSummary
import com.fridascope.engine.model.TraceEvent
import java.util.Locale

const val DEFAULT_MAX_RENDERED_ROWS = 1_000

data class InstalledAppInfo(
    val packageName: String,
    val label: String,
    val isSystemApp: Boolean,
)

enum class AppFilterMode(val displayName: String) {
    USER("User"),
    SYSTEM("System"),
    ALL("All"),
}

data class AppSelectorItem(
    val app: InstalledAppInfo,
    val isRecent: Boolean,
    val runningPid: Int?,
)

data class FilteredAppsResult(
    val recents: List<AppSelectorItem> = emptyList(),
    val others: List<AppSelectorItem> = emptyList(),
) {
    val allItems: List<AppSelectorItem>
        get() = recents + others

    val totalCount: Int
        get() = recents.size + others.size
}

fun mapRunningPids(processes: List<RunningProcessInfo>): Map<String, Int> {
    if (processes.isEmpty()) return emptyMap()
    val result = LinkedHashMap<String, Int>(processes.size)
    for (proc in processes) {
        if (proc.pid <= 0) continue
        val key = proc.identifier?.trim()?.takeIf { it.isNotEmpty() }
            ?: proc.name.trim().takeIf { it.isNotEmpty() }
            ?: continue
        result.putIfAbsent(key, proc.pid)
    }
    return result
}

fun filterInstalledApps(
    apps: List<InstalledAppInfo>,
    recents: List<String>,
    runningPids: Map<String, Int>,
    query: String,
    filterMode: AppFilterMode,
): FilteredAppsResult {
    val normalizedQuery = query.trim().lowercase(Locale.US)

    val matchingByPackage = LinkedHashMap<String, InstalledAppInfo>()
    for (app in apps) {
        val passesMode = when (filterMode) {
            AppFilterMode.USER -> !app.isSystemApp
            AppFilterMode.SYSTEM -> app.isSystemApp
            AppFilterMode.ALL -> true
        }
        if (!passesMode) continue

        if (normalizedQuery.isNotEmpty()) {
            val labelMatches = app.label.lowercase(Locale.US).contains(normalizedQuery)
            val pkgMatches = app.packageName.lowercase(Locale.US).contains(normalizedQuery)
            if (!labelMatches && !pkgMatches) continue
        }

        matchingByPackage.putIfAbsent(app.packageName, app)
    }

    val seenRecent = HashSet<String>()
    val recentItems = ArrayList<AppSelectorItem>()
    for (recentPkg in recents) {
        val trimmed = recentPkg.trim()
        if (trimmed.isEmpty() || !seenRecent.add(trimmed)) continue
        val app = matchingByPackage[trimmed] ?: continue
        recentItems.add(
            AppSelectorItem(
                app = app,
                isRecent = true,
                runningPid = runningPids[app.packageName],
            )
        )
    }

    val otherItems = matchingByPackage.values
        .asSequence()
        .filter { it.packageName !in seenRecent }
        .sortedWith(
            compareBy<InstalledAppInfo>(
                { it.label.lowercase(Locale.US) },
                { it.packageName.lowercase(Locale.US) },
            )
        )
        .map { app ->
            AppSelectorItem(
                app = app,
                isRecent = false,
                runningPid = runningPids[app.packageName],
            )
        }
        .toList()

    return FilteredAppsResult(
        recents = recentItems,
        others = otherItems,
    )
}

data class EventKey(
    val category: String,
    val api: String,
    val args: Map<String, String>,
)

fun TraceEvent.eventKey(): EventKey = EventKey(
    category = category,
    api = api,
    args = args,
)

fun buildClearBaseline(events: List<TraceEvent>): Map<EventKey, Int> {
    if (events.isEmpty()) return emptyMap()
    val baseline = LinkedHashMap<EventKey, Int>(events.size)
    for (event in events) {
        val key = event.eventKey()
        val prev = baseline[key] ?: 0
        baseline[key] = maxOf(prev, event.count)
    }
    return baseline
}

data class LiveReportUiFilter(
    val selectedCategories: Set<String> = emptySet(),
    val searchQuery: String = "",
    val paused: Boolean = false,
    val clearedCountMap: Map<EventKey, Int> = emptyMap(),
)

data class FilteredEventsResult(
    val visibleRows: List<TraceEvent> = emptyList(),
    val totalMatchingCount: Int = 0,
    val overflowCount: Int = 0,
)

fun filterAndCapEvents(
    events: List<TraceEvent>,
    filter: LiveReportUiFilter,
    maxRows: Int = DEFAULT_MAX_RENDERED_ROWS,
): FilteredEventsResult {
    val safeMax = maxRows.coerceAtLeast(0)
    val normalizedCategories = filter.selectedCategories
        .asSequence()
        .map { it.trim().lowercase(Locale.US) }
        .filter { it.isNotEmpty() }
        .toSet()
    val normalizedQuery = filter.searchQuery.trim().lowercase(Locale.US)

    val matching = ArrayList<TraceEvent>()
    for (event in events) {
        val adjustedEvent = if (filter.clearedCountMap.isNotEmpty()) {
            val baseline = filter.clearedCountMap[event.eventKey()] ?: 0
            val delta = event.count - baseline
            if (delta <= 0) continue
            if (baseline > 0) event.copy(count = delta) else event
        } else {
            event
        }

        if (normalizedCategories.isNotEmpty()) {
            if (adjustedEvent.category.lowercase(Locale.US) !in normalizedCategories) continue
        }

        if (normalizedQuery.isNotEmpty()) {
            val matches = adjustedEvent.category.lowercase(Locale.US).contains(normalizedQuery) ||
                adjustedEvent.api.lowercase(Locale.US).contains(normalizedQuery) ||
                adjustedEvent.args.entries.any { (k, v) ->
                    k.lowercase(Locale.US).contains(normalizedQuery) ||
                        v.lowercase(Locale.US).contains(normalizedQuery)
                }
            if (!matches) continue
        }

        matching.add(adjustedEvent)
    }

    val visible = if (matching.size > safeMax) {
        matching.subList(0, safeMax).toList()
    } else {
        matching
    }
    return FilteredEventsResult(
        visibleRows = visible,
        totalMatchingCount = matching.size,
        overflowCount = (matching.size - visible.size).coerceAtLeast(0),
    )
}

data class DisplayedLiveSnapshot(
    val events: List<TraceEvent> = emptyList(),
    val summary: SessionSummary = SessionSummary(),
    val detections: List<DetectionRecord> = emptyList(),
    val droppedEvents: Int = 0,
    val bufferedNewEvents: Int = 0,
)

fun resolveDisplayedLiveSnapshot(
    liveSnapshot: EngineSnapshot,
    paused: Boolean,
    frozenSnapshot: EngineSnapshot?,
): DisplayedLiveSnapshot {
    if (!paused || frozenSnapshot == null) {
        return DisplayedLiveSnapshot(
            events = liveSnapshot.events,
            summary = liveSnapshot.summary,
            detections = liveSnapshot.detections,
            droppedEvents = liveSnapshot.droppedEvents,
            bufferedNewEvents = 0,
        )
    }

    val liveCalls = liveSnapshot.events.sumOf { it.count }
    val frozenCalls = frozenSnapshot.events.sumOf { it.count }
    val buffered = (liveCalls - frozenCalls).coerceAtLeast(0)

    return DisplayedLiveSnapshot(
        events = frozenSnapshot.events,
        summary = frozenSnapshot.summary,
        detections = frozenSnapshot.detections,
        droppedEvents = frozenSnapshot.droppedEvents,
        bufferedNewEvents = buffered,
    )
}
