package com.fridascope.engine

import com.fridascope.engine.jni.NativeSessionCallback
import com.fridascope.engine.model.AttachMode
import com.fridascope.engine.model.DetectionRecord
import com.fridascope.engine.model.HookProfile
import com.fridascope.engine.model.SessionReport
import com.fridascope.engine.model.SessionSummary
import com.fridascope.engine.model.TraceEvent
import com.fridascope.engine.model.TraceStatus
import com.fridascope.engine.persistence.SessionStore
import com.fridascope.engine.redaction.SecretRedactor
import com.fridascope.engine.transport.ActiveTransportSession
import com.fridascope.engine.transport.FridaTransport
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.io.File
import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class SessionStoreTest {
    private class FakeTransport : FridaTransport {
        var lastCallback: NativeSessionCallback? = null

        override fun fridaVersion(): String = "17.32.1-test"
        override fun pingServer(address: String): String = "ok:1"

        override fun startSession(
            address: String,
            packageName: String,
            attachMode: AttachMode,
            scriptSource: String,
            callback: NativeSessionCallback,
        ): ActiveTransportSession {
            lastCallback = callback
            return object : ActiveTransportSession {
                override val pid: Int = 4321
                override fun postMessage(messageJson: String) {}
                override fun close() {}
            }
        }
    }

    private fun withTempDir(block: (File) -> Unit) {
        val dir = Files.createTempDirectory("fridascope-sessions-test-").toFile()
        try {
            block(dir)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun atomicSaveRoundTripsCanonicalSchemaRedactsAndLeavesNoTmpFiles() = withTempDir { dir ->
        val store = SessionStore(dir)
        val report = SessionReport(
            sessionId = "session_abc-123",
            packageName = "com.example.target",
            startedAt = "2026-12-21T01:00:00Z",
            stoppedAt = "2026-12-21T01:02:00Z",
            mode = "standalone",
            profiles = listOf("network", "crypto"),
            events = listOf(
                TraceEvent(
                    t = 1.25,
                    category = "crypto",
                    api = "SecretKeySpec.<init>",
                    args = mapOf(
                        "algorithm" to "AES",
                        "raw_key" to "CANARY_DIRECT_SAVE_KEY",
                    ),
                    count = 3,
                )
            ),
            summary = SessionSummary(
                byCategory = mapOf("crypto" to 3),
                hosts = listOf("api.example.com"),
            ),
            detections = listOf(
                DetectionRecord(
                    t = 1.5,
                    kind = "root-probe",
                    signal = "File.exists",
                    detail = "/system/xbin/su",
                )
            ),
            droppedEvents = 4,
            avoidRootDetection = true,
        )

        val savedFile = store.saveAtomic(report)
        assertTrue(savedFile.exists())
        assertEquals("session_abc-123.json", savedFile.name)

        // Verify zero leftover .tmp files
        val tmpFiles = dir.listFiles()?.filter { it.name.endsWith(".tmp") }.orEmpty()
        assertTrue(tmpFiles.isEmpty(), "Unexpected leftover .tmp files: $tmpFiles")

        // Verify canonical JSON top-level keys and mandatory redaction on disk
        val rawJson = savedFile.readText(Charsets.UTF_8)
        assertFalse(rawJson.contains("CANARY_DIRECT_SAVE_KEY"))
        assertTrue(rawJson.contains(SecretRedactor.MARKER_CRYPTO_KEY))

        val jsonObj = Json.parseToJsonElement(rawJson).jsonObject
        val expectedKeys = setOf(
            "session_id",
            "package",
            "started_at",
            "stopped_at",
            "mode",
            "profiles",
            "events",
            "summary",
            "detections",
            "dropped_events",
            "avoid_root_detection",
        )
        assertEquals(expectedKeys, jsonObj.keys)
        assertTrue(jsonObj.getValue("avoid_root_detection").jsonPrimitive.boolean)

        val loaded = assertNotNull(store.loadSession("session_abc-123"))
        assertEquals("session_abc-123", loaded.sessionId)
        assertEquals("com.example.target", loaded.packageName)
        assertEquals("2026-12-21T01:00:00Z", loaded.startedAt)
        assertEquals("2026-12-21T01:02:00Z", loaded.stoppedAt)
        assertEquals("standalone", loaded.mode)
        assertEquals(listOf("network", "crypto"), loaded.profiles)
        assertEquals(4, loaded.droppedEvents)
        assertTrue(loaded.avoidRootDetection)
        assertEquals(1, loaded.detections.size)
        assertEquals(SecretRedactor.MARKER_CRYPTO_KEY, loaded.events[0].args["raw_key"])
    }

    @Test
    fun deserializesLegacyTenKeyV010ReportWithAvoidRootDetectionDefaultingFalse() = withTempDir { dir ->
        val store = SessionStore(dir)
        val legacyJson = """
            {
              "session_id": "legacy_v010_sess",
              "package": "com.example.legacy",
              "started_at": "2026-12-20T12:00:00Z",
              "stopped_at": "2026-12-20T12:05:00Z",
              "mode": "standalone",
              "profiles": ["network", "lifecycle"],
              "events": [
                {
                  "t": 0.42,
                  "category": "lifecycle",
                  "api": "Activity.onResume",
                  "args": {"activity": "MainActivity"},
                  "count": 1
                }
              ],
              "summary": {
                "by_category": {"lifecycle": 1},
                "hosts": []
              },
              "detections": [
                {
                  "t": 0.5,
                  "kind": "root-probe",
                  "signal": "File.exists",
                  "detail": "/system/bin/su"
                }
              ],
              "dropped_events": 2
            }
        """.trimIndent()
        File(dir, "legacy_v010_sess.json").writeText(legacyJson, Charsets.UTF_8)

        val rawLegacyObj = Json.parseToJsonElement(legacyJson).jsonObject
        assertEquals(10, rawLegacyObj.keys.size)
        assertFalse("avoid_root_detection" in rawLegacyObj.keys)

        val loaded = assertNotNull(store.loadSession("legacy_v010_sess"))
        assertEquals("legacy_v010_sess", loaded.sessionId)
        assertEquals("com.example.legacy", loaded.packageName)
        assertEquals("2026-12-20T12:00:00Z", loaded.startedAt)
        assertEquals("2026-12-20T12:05:00Z", loaded.stoppedAt)
        assertEquals(listOf("network", "lifecycle"), loaded.profiles)
        assertEquals(1, loaded.events.size)
        assertEquals(1, loaded.detections.size)
        assertEquals(2, loaded.droppedEvents)
        assertFalse(loaded.avoidRootDetection)

        val listed = store.listSessions()
        assertEquals(1, listed.size)
        assertEquals("legacy_v010_sess", listed[0].sessionId)
        assertFalse(listed[0].avoidRootDetection)

        val engine = TraceEngine(
            transport = FakeTransport(),
            scriptLoader = { "// stub" },
            sessionStore = store,
        )
        val reExported = assertNotNull(engine.exportSessionJson("legacy_v010_sess"))
        val reExportedObj = Json.parseToJsonElement(reExported).jsonObject
        assertEquals(11, reExportedObj.keys.size)
        assertFalse(reExportedObj.getValue("avoid_root_detection").jsonPrimitive.boolean)
    }

    @Test
    fun listsSessionsOrderedByStartedAtDescAndSkipsTmpAndCorruptFiles() = withTempDir { dir ->
        val store = SessionStore(dir)
        store.saveAtomic(
            SessionReport(
                sessionId = "older_session",
                packageName = "com.example.one",
                startedAt = "2026-12-20T10:00:00Z",
                stoppedAt = "2026-12-20T10:05:00Z",
                events = listOf(TraceEvent(t = 0.5, category = "network", api = "connect", count = 2)),
            )
        )
        store.saveAtomic(
            SessionReport(
                sessionId = "newest_session",
                packageName = "com.example.two",
                startedAt = "2026-12-21T15:30:00Z",
                stoppedAt = "2026-12-21T15:31:00Z",
                profiles = listOf("network", "ipc"),
                events = listOf(TraceEvent(t = 0.1, category = "ipc", api = "startActivity", count = 4)),
                detections = listOf(DetectionRecord(t = 0.2, kind = "frida-probe", signal = "maps")),
                droppedEvents = 7,
                avoidRootDetection = true,
            )
        )
        store.saveAtomic(
            SessionReport(
                sessionId = "middle_session",
                packageName = "com.example.three",
                startedAt = "2026-12-21T09:00:00Z",
            )
        )

        // Add corrupt JSON and stray .tmp file that must be skipped safely
        File(dir, "corrupt_file.json").writeText("{not valid json", Charsets.UTF_8)
        File(dir, "partial_write.json.tmp").writeText("""{"session_id":"partial"}""", Charsets.UTF_8)

        val listed = store.listSessions()
        assertEquals(listOf("newest_session", "middle_session", "older_session"), listed.map { it.sessionId })

        val newestMeta = listed[0]
        assertEquals("com.example.two", newestMeta.packageName)
        assertEquals(listOf("network", "ipc"), newestMeta.profiles)
        assertEquals(4, newestMeta.eventCount)
        assertEquals(1, newestMeta.detectionCount)
        assertEquals(7, newestMeta.droppedEvents)
        assertTrue(newestMeta.avoidRootDetection)
        assertFalse(listed[1].avoidRootDetection)
        assertFalse(listed[2].avoidRootDetection)
        assertTrue(File(newestMeta.filePath).exists())

        assertNull(store.loadSession("does_not_exist"))
        assertNull(store.loadSession("corrupt_file"))
    }

    @Test
    fun rejectsPathTraversalAndInvalidSessionIds() = withTempDir { dir ->
        val store = SessionStore(dir)
        val badIds = listOf(
            "",
            "..",
            "../evil",
            "..\\evil",
            "nested/session",
            "nested\\session",
            "has.dot",
            "has space",
            "a".repeat(65),
        )
        for (badId in badIds) {
            assertFailsWith<IllegalArgumentException>("Expected rejection for sessionFile('$badId')") {
                store.sessionFile(badId)
            }
            assertFailsWith<IllegalArgumentException>("Expected rejection for loadSession('$badId')") {
                store.loadSession(badId)
            }
            assertFailsWith<IllegalArgumentException>("Expected rejection for saveAtomic('$badId')") {
                store.saveAtomic(
                    SessionReport(
                        sessionId = badId,
                        packageName = "com.example.app",
                        startedAt = "2026-12-21T00:00:00Z",
                    )
                )
            }
        }
    }

    @Test
    fun periodicCheckpointFlushesWhileRunningAndFinalWriteOccursOnStopTrace() = withTempDir { dir ->
        val store = SessionStore(dir)
        val fake = FakeTransport()
        var nowTick = 0
        val timestamps = listOf("2026-12-21T03:00:00Z", "2026-12-21T03:01:00Z")
        val engine = TraceEngine(
            transport = fake,
            scriptLoader = { "// stub" },
            nowIsoProvider = { timestamps[nowTick.coerceAtMost(timestamps.lastIndex)].also { nowTick++ } },
            sessionStore = store,
            checkpointIntervalMs = 40L,
        )

        val sessionId = engine.startTrace(
            packageName = "com.example.checkpoint",
            attachMode = AttachMode.SPAWN,
            profiles = setOf(HookProfile.NETWORK, HookProfile.CRYPTO),
        ).getOrThrow()

        val cb = assertNotNull(fake.lastCallback)
        cb.onScriptMessage(
            """{"type":"send","payload":{"kind":"event","category":"network","api":"OkHttp.enqueue","args":{"url":"https://api.example.com/v1","host":"api.example.com"}}}"""
        )

        // Wait up to 2s for periodic checkpoint to flush to disk while still RUNNING
        val checkpointed = waitUntil(2_000L) {
            val loaded = store.loadSession(sessionId)
            loaded != null && loaded.events.size == 1
        }
        assertTrue(checkpointed, "Expected periodic checkpoint to persist running session")

        val runningSaved = assertNotNull(store.loadSession(sessionId))
        assertNull(runningSaved.stoppedAt)
        assertEquals(TraceStatus.RUNNING, engine.state.value.status)
        assertNotNull(engine.state.value.persistedSessionPath)

        // Stop trace -> final atomic write with stopped_at populated and scheduler shut down
        val finalReport = assertNotNull(engine.stopTrace())
        assertEquals("2026-12-21T03:01:00Z", finalReport.stoppedAt)

        val persistedAfterStop = assertNotNull(engine.loadSavedSession(sessionId))
        assertEquals("2026-12-21T03:01:00Z", persistedAfterStop.stoppedAt)
        assertEquals(listOf("network", "crypto"), persistedAfterStop.profiles)
        assertEquals(1, engine.listSavedSessions().size)
        assertEquals(store.sessionFile(sessionId).absolutePath, engine.state.value.persistedSessionPath)

        // Ensure checkpoint scheduler thread terminated cleanly
        val threadStopped = waitUntil(1_000L) {
            Thread.getAllStackTraces().keys.none { it.name == "fridascope-checkpoint-$sessionId" }
        }
        assertTrue(threadStopped, "Checkpoint thread leaked after stopTrace()")
    }

    @Test
    fun finalAtomicWriteOccursOnUnexpectedSessionDetachAndStopsScheduler() = withTempDir { dir ->
        val store = SessionStore(dir)
        val fake = FakeTransport()
        var nowTick = 0
        val timestamps = listOf("2026-12-21T04:00:00Z", "2026-12-21T04:00:15Z")
        val engine = TraceEngine(
            transport = fake,
            scriptLoader = { "// stub" },
            nowIsoProvider = { timestamps[nowTick.coerceAtMost(timestamps.lastIndex)].also { nowTick++ } },
            sessionStore = store,
            checkpointIntervalMs = 5_000L,
        )

        val sessionId = engine.startTrace("com.example.crash", AttachMode.ATTACH, HookProfile.ALL).getOrThrow()
        val cb = assertNotNull(fake.lastCallback)
        cb.onScriptMessage(
            """{"type":"send","payload":{"kind":"event","category":"ipc","api":"Intent.putExtra","args":{"extra_key":"token","extra_value":"CANARY_CRASH_TOK"}}}"""
        )

        // Simulate unexpected target crash / detach
        cb.onSessionDetached("process-terminated", "SIGSEGV in target")

        assertEquals(TraceStatus.STOPPED, engine.state.value.status)
        assertNull(engine.state.value.lastError)
        assertTrue(
            waitUntil(2_000L) {
                engine.state.value.persistedSessionPath == store.sessionFile(sessionId).absolutePath
            },
            "Expected detach cleanup thread to persist final report and update persistedSessionPath",
        )

        val persisted = assertNotNull(engine.loadSavedSession(sessionId))
        assertEquals("2026-12-21T04:00:15Z", persisted.stoppedAt)
        assertEquals(1, persisted.events.size)
        assertEquals(SecretRedactor.MARKER_TOKEN, persisted.events[0].args["extra_value"])
        assertEquals(1, persisted.detections.size)
        assertEquals("session-detach", persisted.detections[0].kind)
        assertEquals("process-terminated", persisted.detections[0].signal)

        val rawJson = store.sessionFile(sessionId).readText(Charsets.UTF_8)
        assertFalse(rawJson.contains("CANARY_CRASH_TOK"))

        val threadStopped = waitUntil(1_000L) {
            Thread.getAllStackTraces().keys.none { it.name == "fridascope-checkpoint-$sessionId" }
        }
        assertTrue(threadStopped, "Checkpoint thread leaked after unexpected detach")
    }

    @Test
    fun startTraceSupersedingActiveSessionAtomicallyPersistsPriorSessionWithStoppedAt() = withTempDir { dir ->
        val store = SessionStore(dir)
        val fake = FakeTransport()
        var nowTick = 0
        val timestamps = listOf(
            "2026-12-21T05:00:00Z", // session 1 started_at
            "2026-12-21T05:00:30Z", // session 1 stopped_at (when superseded)
            "2026-12-21T05:00:31Z", // session 2 started_at
            "2026-12-21T05:01:00Z", // session 2 stopped_at
        )
        val engine = TraceEngine(
            transport = fake,
            scriptLoader = { "// stub" },
            nowIsoProvider = { timestamps[nowTick.coerceAtMost(timestamps.lastIndex)].also { nowTick++ } },
            sessionStore = store,
            checkpointIntervalMs = 60_000L, // ensure persistence comes from supersede finalization, not timer
        )

        val session1Id = engine.startTrace("com.example.first", AttachMode.SPAWN, setOf(HookProfile.NETWORK)).getOrThrow()
        val cb1 = assertNotNull(fake.lastCallback)
        cb1.onScriptMessage(
            """{"type":"send","payload":{"kind":"event","category":"network","api":"OkHttp.enqueue","args":{"url":"https://one.example.com/a","host":"one.example.com","Authorization":"Bearer CANARY_SUPERSEDED_1"}}}"""
        )
        cb1.onScriptMessage(
            """{"type":"send","payload":{"kind":"event","category":"network","api":"OkHttp.enqueue","args":{"url":"https://one.example.com/b","host":"one.example.com"}}}"""
        )

        // Supersede active session 1 directly with a new startTrace() call (without calling stopTrace())
        val session2Id = engine.startTrace("com.example.second", AttachMode.ATTACH, setOf(HookProfile.IPC)).getOrThrow()

        // Prior session must already be atomically persisted with stopped_at populated and zero lost events
        val persisted1 = assertNotNull(store.loadSession(session1Id))
        assertEquals("com.example.first", persisted1.packageName)
        assertEquals("2026-12-21T05:00:00Z", persisted1.startedAt)
        assertEquals("2026-12-21T05:00:30Z", persisted1.stoppedAt)
        assertEquals(listOf("network"), persisted1.profiles)
        assertEquals(2, persisted1.events.size)
        val rawJson1 = store.sessionFile(session1Id).readText(Charsets.UTF_8)
        assertFalse(rawJson1.contains("CANARY_SUPERSEDED_1"))
        assertTrue(rawJson1.contains(SecretRedactor.MARKER_AUTHORIZATION))

        val tmpFiles = dir.listFiles()?.filter { it.name.endsWith(".tmp") }.orEmpty()
        assertTrue(tmpFiles.isEmpty(), "Unexpected leftover .tmp files after supersede: $tmpFiles")

        val session1ThreadStopped = waitUntil(1_000L) {
            Thread.getAllStackTraces().keys.none { it.name == "fridascope-checkpoint-$session1Id" }
        }
        assertTrue(session1ThreadStopped, "Checkpoint thread leaked for superseded session")

        // Record an event in session 2 and stop cleanly
        val cb2 = assertNotNull(fake.lastCallback)
        cb2.onScriptMessage(
            """{"type":"send","payload":{"kind":"event","category":"ipc","api":"Context.startActivity","args":{"action":"com.example.OPEN"}}}"""
        )
        val final2 = assertNotNull(engine.stopTrace())
        assertEquals(session2Id, final2.sessionId)
        assertEquals("2026-12-21T05:00:31Z", final2.startedAt)
        assertEquals("2026-12-21T05:01:00Z", final2.stoppedAt)

        val listed = engine.listSavedSessions()
        assertEquals(listOf(session2Id, session1Id), listed.map { it.sessionId })
        assertEquals(1, listed[0].eventCount)
        assertEquals(2, listed[1].eventCount)
    }

    @Test
    fun exportSessionJsonReturnsCanonicalRedactedJsonAndValidatesSessionId() = withTempDir { dir ->
        val store = SessionStore(dir)
        val fake = FakeTransport()
        val engine = TraceEngine(
            transport = fake,
            scriptLoader = { "// stub" },
            nowIsoProvider = { "2026-12-21T06:00:00Z" },
            sessionStore = store,
            checkpointIntervalMs = 60_000L,
        )

        val sid = engine.startTrace("com.example.export", AttachMode.SPAWN, setOf(HookProfile.NETWORK, HookProfile.CRYPTO)).getOrThrow()
        val cb = assertNotNull(fake.lastCallback)
        cb.onScriptMessage(
            """{"type":"send","payload":{"kind":"event","category":"crypto","api":"SecretKeySpec.<init>","args":{"algorithm":"AES","raw_key":"CANARY_EXPORT_KEY"}}}"""
        )
        engine.stopTrace()

        val exported = assertNotNull(engine.exportSessionJson(sid))
        assertFalse(exported.contains("CANARY_EXPORT_KEY"))
        assertTrue(exported.contains(SecretRedactor.MARKER_CRYPTO_KEY))

        val parsedObj = Json.parseToJsonElement(exported).jsonObject
        assertEquals(
            setOf(
                "session_id",
                "package",
                "started_at",
                "stopped_at",
                "mode",
                "profiles",
                "events",
                "summary",
                "detections",
                "dropped_events",
                "avoid_root_detection",
            ),
            parsedObj.keys,
        )
        assertFalse(parsedObj.getValue("avoid_root_detection").jsonPrimitive.boolean)
        assertEquals(store.sessionFile(sid).readText(Charsets.UTF_8), exported)
        assertNull(engine.exportSessionJson("missing_session_id"))
        assertFailsWith<IllegalArgumentException> {
            engine.exportSessionJson("../traversal")
        }
    }

    @Test
    fun retentionPrunesOldestByMaxSessionsPreservesProtectedAndCleansStaleTmpOnly() = withTempDir { dir ->
        val store = SessionStore(dir, maxSessions = 3, maxTotalBytes = 10L * 1024L * 1024L)

        // Fresh stray .tmp (must NOT be deleted by pruneToBounds) and stale .tmp (>5 min old, MUST be cleaned)
        val freshTmp = File(dir, "in_flight.json.tmp").apply { writeText("partial", Charsets.UTF_8) }
        val staleTmp = File(dir, "abandoned.json.tmp").apply {
            writeText("abandoned", Charsets.UTF_8)
            setLastModified(System.currentTimeMillis() - (10L * 60L * 1000L))
        }

        for (i in 1..5) {
            store.saveAtomic(
                SessionReport(
                    sessionId = "sess_$i",
                    packageName = "com.example.pkg$i",
                    startedAt = "2026-12-21T0$i:00:00Z",
                    stoppedAt = "2026-12-21T0$i:05:00Z",
                )
            )
        }

        val remainingIds = store.listSessions().map { it.sessionId }
        assertEquals(listOf("sess_5", "sess_4", "sess_3"), remainingIds)
        assertFalse(store.sessionFile("sess_1").exists())
        assertFalse(store.sessionFile("sess_2").exists())
        assertTrue(freshTmp.exists(), "Fresh .tmp file should not be removed during pruneToBounds")
        assertFalse(staleTmp.exists(), "Stale .tmp file older than 5 minutes should be cleaned")

        // Saving a report whose startedAt is older than existing sessions must still NEVER delete protectedSessionId
        store.saveAtomic(
            SessionReport(
                sessionId = "protected_backdated",
                packageName = "com.example.protected",
                startedAt = "2020-01-01T00:00:00Z",
            )
        )
        assertNotNull(store.loadSession("protected_backdated"))
        assertEquals(3, store.storageStats().sessionCount)
        assertFalse(store.sessionFile("sess_3").exists())
    }

    @Test
    fun retentionPrunesOldestByMaxTotalBytesAndNeverDeletesProtectedSession() = withTempDir { dir ->
        val sample = SessionReport(
            sessionId = "measure",
            packageName = "com.example.bytes",
            startedAt = "2026-12-21T01:00:00Z",
            events = (1..8).map { idx ->
                TraceEvent(
                    t = idx.toDouble(),
                    category = "network",
                    api = "OkHttp.enqueue",
                    args = mapOf("url" to "https://api.example.com/resource/$idx/${"x".repeat(40)}"),
                )
            },
        )
        val probeStore = SessionStore(dir)
        val singleSize = probeStore.saveAtomic(sample).length()
        probeStore.clearAllSessions()

        // Allow ~2.5 sessions worth of bytes so 3rd save must evict the oldest session
        val maxBytes = (singleSize * 2L) + (singleSize / 2L)
        val boundedStore = SessionStore(dir, maxSessions = 50, maxTotalBytes = maxBytes)

        for (i in 1..4) {
            boundedStore.saveAtomic(
                sample.copy(
                    sessionId = "byte_sess_$i",
                    startedAt = "2026-12-21T0$i:00:00Z",
                )
            )
        }

        val stats = boundedStore.storageStats()
        assertEquals(2, stats.sessionCount)
        assertTrue(stats.totalBytes <= maxBytes, "Expected totalBytes (${stats.totalBytes}) <= $maxBytes")
        assertEquals(50, stats.maxSessions)
        assertEquals(maxBytes, stats.maxTotalBytes)
        assertEquals(listOf("byte_sess_4", "byte_sess_3"), boundedStore.listSessions().map { it.sessionId })

        // Even if a single newly saved protected session exceeds maxTotalBytes on its own, it is preserved
        val tinyBudgetStore = SessionStore(dir, maxSessions = 50, maxTotalBytes = 64L)
        tinyBudgetStore.saveAtomic(
            sample.copy(
                sessionId = "oversized_protected",
                startedAt = "2026-12-21T10:00:00Z",
            )
        )
        val afterOversized = tinyBudgetStore.listSessions().map { it.sessionId }
        assertEquals(listOf("oversized_protected"), afterOversized)
    }

    @Test
    fun deleteSessionClearAllSessionsAndStorageStatsEnforcePathTraversalAndEngineDelegation() = withTempDir { dir ->
        val store = SessionStore(dir, maxSessions = 10, maxTotalBytes = 1024L * 1024L)
        val fake = FakeTransport()
        val engine = TraceEngine(
            transport = fake,
            scriptLoader = { "// stub" },
            nowIsoProvider = { "2026-12-21T07:00:00Z" },
            sessionStore = store,
            checkpointIntervalMs = 60_000L,
        )

        val initialStats = assertNotNull(engine.sessionStorageStats())
        assertEquals(0, initialStats.sessionCount)
        assertEquals(0L, initialStats.totalBytes)
        assertEquals(10, initialStats.maxSessions)
        assertEquals(1024L * 1024L, initialStats.maxTotalBytes)

        for (i in 1..3) {
            store.saveAtomic(
                SessionReport(
                    sessionId = "manage_$i",
                    packageName = "com.example.manage$i",
                    startedAt = "2026-12-21T0$i:00:00Z",
                )
            )
        }
        val strayTmp = File(dir, "stray.json.tmp").apply { writeText("{}", Charsets.UTF_8) }

        val statsBeforeDelete = assertNotNull(engine.sessionStorageStats())
        assertEquals(3, statsBeforeDelete.sessionCount)
        assertTrue(statsBeforeDelete.totalBytes > 0L)

        // Path traversal must be rejected on deleteSession / deleteSavedSession
        assertFailsWith<IllegalArgumentException> { store.deleteSession("../escape") }
        assertFailsWith<IllegalArgumentException> { engine.deleteSavedSession("bad/id") }

        assertTrue(engine.deleteSavedSession("manage_2"))
        assertFalse(engine.deleteSavedSession("manage_2"))
        assertFalse(store.sessionFile("manage_2").exists())
        assertEquals(2, store.storageStats().sessionCount)

        val clearedCount = engine.clearSavedSessions()
        assertEquals(2, clearedCount)
        assertFalse(strayTmp.exists(), "clearAllSessions should clean leftover .tmp files")

        val statsAfterClear = assertNotNull(engine.sessionStorageStats())
        assertEquals(0, statsAfterClear.sessionCount)
        assertEquals(0L, statsAfterClear.totalBytes)
        assertTrue(engine.listSavedSessions().isEmpty())

        // Engine without SessionStore returns safe defaults
        val noStoreEngine = TraceEngine(transport = fake, scriptLoader = { "// stub" })
        assertFalse(noStoreEngine.deleteSavedSession("manage_1"))
        assertEquals(0, noStoreEngine.clearSavedSessions())
        assertNull(noStoreEngine.sessionStorageStats())
    }

    private fun waitUntil(timeoutMs: Long, condition: () -> Boolean): Boolean {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            if (condition()) return true
            Thread.sleep(15L)
        }
        return condition()
    }
}
