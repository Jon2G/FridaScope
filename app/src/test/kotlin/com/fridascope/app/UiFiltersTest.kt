package com.fridascope.app

import com.fridascope.engine.model.DetectionRecord
import com.fridascope.engine.model.EngineSnapshot
import com.fridascope.engine.model.RunningProcessInfo
import com.fridascope.engine.model.SessionSummary
import com.fridascope.engine.model.TraceEvent
import com.fridascope.engine.model.TraceStatus
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class UiFiltersTest {
    private val sampleApps = listOf(
        InstalledAppInfo("com.zeta.notes", "Zeta Notes", isSystemApp = false),
        InstalledAppInfo("com.alpha.bank", "Alpha Bank", isSystemApp = false),
        InstalledAppInfo("com.fridascope.fixture", "FridaScope Fixture", isSystemApp = false),
        InstalledAppInfo("com.android.settings", "Settings", isSystemApp = true),
        InstalledAppInfo("com.android.systemui", "System UI", isSystemApp = true),
    )

    @Test
    fun filterInstalledApps_respectsUserSystemAllModes() {
        val userOnly = filterInstalledApps(sampleApps, emptyList(), emptyMap(), "", AppFilterMode.USER)
        assertEquals(
            listOf("com.alpha.bank", "com.fridascope.fixture", "com.zeta.notes"),
            userOnly.allItems.map { it.app.packageName },
        )
        assertTrue(userOnly.allItems.none { it.app.isSystemApp })

        val systemOnly = filterInstalledApps(sampleApps, emptyList(), emptyMap(), "", AppFilterMode.SYSTEM)
        assertEquals(
            listOf("com.android.settings", "com.android.systemui"),
            systemOnly.allItems.map { it.app.packageName },
        )
        assertTrue(systemOnly.allItems.all { it.app.isSystemApp })

        val all = filterInstalledApps(sampleApps, emptyList(), emptyMap(), "", AppFilterMode.ALL)
        assertEquals(5, all.totalCount)
    }

    @Test
    fun filterInstalledApps_searchesByLabelAndPackageCaseInsensitively() {
        val byLabel = filterInstalledApps(sampleApps, emptyList(), emptyMap(), "  alpha  ", AppFilterMode.ALL)
        assertEquals(listOf("com.alpha.bank"), byLabel.allItems.map { it.app.packageName })

        val byPackage = filterInstalledApps(sampleApps, emptyList(), emptyMap(), "FRIDASCOPE.FIX", AppFilterMode.ALL)
        assertEquals(listOf("com.fridascope.fixture"), byPackage.allItems.map { it.app.packageName })
    }

    @Test
    fun filterInstalledApps_ordersRecentsFirstWithoutDuplicatesAndMapsRunningPids() {
        val pids = mapRunningPids(
            listOf(
                RunningProcessInfo(pid = 4102, name = "Fixture", identifier = "com.fridascope.fixture"),
                RunningProcessInfo(pid = 1888, name = "com.zeta.notes", identifier = null),
                RunningProcessInfo(pid = 0, name = "com.alpha.bank", identifier = "com.alpha.bank"),
            )
        )
        assertEquals(4102, pids["com.fridascope.fixture"])
        assertEquals(1888, pids["com.zeta.notes"])
        assertNull(pids["com.alpha.bank"])

        val recents = listOf(
            "com.zeta.notes",
            "com.fridascope.fixture",
            "com.zeta.notes", // duplicate should be ignored
            "com.android.settings", // filtered out in USER mode
            "com.missing.app", // uninstalled app ignored cleanly
        )

        val result = filterInstalledApps(sampleApps, recents, pids, "", AppFilterMode.USER)

        assertEquals(
            listOf("com.zeta.notes", "com.fridascope.fixture"),
            result.recents.map { it.app.packageName },
        )
        assertTrue(result.recents.all { it.isRecent })
        assertEquals(1888, result.recents[0].runningPid)
        assertEquals(4102, result.recents[1].runningPid)

        assertEquals(listOf("com.alpha.bank"), result.others.map { it.app.packageName })
        assertFalse(result.others.first().isRecent)
        assertNull(result.others.first().runningPid)
    }

    @Test
    fun filterAndCapEvents_filtersByCategoryAndFreeText() {
        val events = listOf(
            TraceEvent(0.1, "network", "HttpURLConnection.connect", mapOf("url" to "https://api.example.com/v1"), count = 3),
            TraceEvent(0.2, "file", "libc.openat", mapOf("path" to "/data/user/0/app/files/probe.txt"), count = 1),
            TraceEvent(0.3, "crypto", "Cipher.doFinal", mapOf("transformation" to "AES/CBC/PKCS5Padding"), count = 2),
            TraceEvent(0.4, "ipc", "Context.sendBroadcast", mapOf("action" to "com.fridascope.fixture.PING"), count = 1),
        )

        val byCategories = filterAndCapEvents(
            events = events,
            filter = LiveReportUiFilter(selectedCategories = setOf("network", "crypto")),
        )
        assertEquals(listOf("network", "crypto"), byCategories.visibleRows.map { it.category })
        assertEquals(2, byCategories.totalMatchingCount)
        assertEquals(0, byCategories.overflowCount)

        val byArgValue = filterAndCapEvents(
            events = events,
            filter = LiveReportUiFilter(searchQuery = "probe.txt"),
        )
        assertEquals(listOf("libc.openat"), byArgValue.visibleRows.map { it.api })

        val byArgKey = filterAndCapEvents(
            events = events,
            filter = LiveReportUiFilter(searchQuery = "TRANSFORMATION"),
        )
        assertEquals(listOf("Cipher.doFinal"), byArgKey.visibleRows.map { it.api })
    }

    @Test
    fun resolveDisplayedLiveSnapshot_freezesOnPauseAndCatchesUpOnResume() {
        val initialEvents = listOf(
            TraceEvent(0.1, "network", "HttpURLConnection.connect", mapOf("host" to "127.0.0.1"), count = 2),
        )
        val initialSnapshot = EngineSnapshot(
            status = TraceStatus.RUNNING,
            sessionId = "s-1",
            packageName = "com.fridascope.fixture",
            events = initialEvents,
            summary = SessionSummary(byCategory = mapOf("network" to 2)),
            detections = emptyList(),
            droppedEvents = 0,
        )

        val laterEvents = listOf(
            TraceEvent(0.1, "network", "HttpURLConnection.connect", mapOf("host" to "127.0.0.1"), count = 5),
            TraceEvent(0.4, "file", "libc.openat", mapOf("path" to "/system/bin/su"), count = 1),
        )
        val liveSnapshot = initialSnapshot.copy(
            events = laterEvents,
            summary = SessionSummary(byCategory = mapOf("network" to 5, "file" to 1)),
            detections = listOf(DetectionRecord(0.4, "root_probe", "su_path", "/system/bin/su")),
            droppedEvents = 2,
        )

        val pausedView = resolveDisplayedLiveSnapshot(
            liveSnapshot = liveSnapshot,
            paused = true,
            frozenSnapshot = initialSnapshot,
        )
        assertEquals(initialEvents, pausedView.events)
        assertEquals(0, pausedView.detections.size)
        assertEquals(4, pausedView.bufferedNewEvents) // (5 + 1) - 2 = 4 new calls buffered

        val resumedView = resolveDisplayedLiveSnapshot(
            liveSnapshot = liveSnapshot,
            paused = false,
            frozenSnapshot = null,
        )
        assertEquals(laterEvents, resumedView.events)
        assertEquals(1, resumedView.detections.size)
        assertEquals(2, resumedView.droppedEvents)
        assertEquals(0, resumedView.bufferedNewEvents)
    }

    @Test
    fun filterAndCapEvents_clearBaselineHidesOldEventsAndShowsNewDeltas() {
        val ev1 = TraceEvent(0.1, "network", "HttpURLConnection.connect", mapOf("host" to "127.0.0.1"), count = 3)
        val ev2 = TraceEvent(0.2, "file", "libc.openat", mapOf("path" to "/tmp/a"), count = 1)
        val baseline = buildClearBaseline(listOf(ev1, ev2))

        // Immediately after Clear, visible view is empty while engine still holds ev1 & ev2.
        val rightAfterClear = filterAndCapEvents(
            events = listOf(ev1, ev2),
            filter = LiveReportUiFilter(clearedCountMap = baseline),
        )
        assertTrue(rightAfterClear.visibleRows.isEmpty())

        // After new activity arrives: ev1 increments to 5 (+2 delta), ev2 unchanged (hidden), ev3 is brand new.
        val ev1Updated = ev1.copy(count = 5)
        val ev3New = TraceEvent(0.9, "crypto", "MessageDigest.digest", mapOf("alg" to "SHA-256"), count = 1)
        val afterNewEvents = filterAndCapEvents(
            events = listOf(ev1Updated, ev2, ev3New),
            filter = LiveReportUiFilter(clearedCountMap = baseline),
        )
        assertEquals(2, afterNewEvents.visibleRows.size)
        assertEquals("HttpURLConnection.connect", afterNewEvents.visibleRows[0].api)
        assertEquals(2, afterNewEvents.visibleRows[0].count)
        assertEquals("MessageDigest.digest", afterNewEvents.visibleRows[1].api)
        assertEquals(1, afterNewEvents.visibleRows[1].count)
    }

    @Test
    fun filterAndCapEvents_enforcesHard1000RowCapWithExactOverflowCount() {
        val manyEvents = List(1_350) { idx ->
            TraceEvent(
                t = idx * 0.001,
                category = "file",
                api = "libc.openat",
                args = mapOf("path" to "/data/cache/burst_$idx.tmp"),
                count = 1,
            )
        }

        val capped = filterAndCapEvents(
            events = manyEvents,
            filter = LiveReportUiFilter(),
            maxRows = DEFAULT_MAX_RENDERED_ROWS,
        )

        assertEquals(1_000, capped.visibleRows.size)
        assertEquals(1_350, capped.totalMatchingCount)
        assertEquals(350, capped.overflowCount)
    }
}
