package com.fridascope.engine

import com.fridascope.engine.detection.DetectionObserver
import com.fridascope.engine.hooks.HookAssetLoader
import com.fridascope.engine.jni.FridaNativeBridge
import com.fridascope.engine.jni.NativeSessionCallback
import com.fridascope.engine.model.AttachMode
import com.fridascope.engine.model.HookProfile
import com.fridascope.engine.model.RunningProcessInfo
import com.fridascope.engine.model.SessionReport
import com.fridascope.engine.model.TraceStatus
import com.fridascope.engine.persistence.SessionStore
import com.fridascope.engine.text.EngineLogger
import com.fridascope.engine.transport.ActiveTransportSession
import com.fridascope.engine.transport.FridaTransport
import com.fridascope.engine.transport.JniFridaTransport
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.nio.file.Files
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class TraceEngineTest {
    private class FakeTransport : FridaTransport {
        var lastAttachMode: AttachMode? = null
        var lastAddress: String? = null
        var lastScriptSource: String? = null
        var lastCallback: NativeSessionCallback? = null
        var closedCount = 0
        var closeLatch: CountDownLatch? = null
        var nextStartFailure: Throwable? = null
        var nextPid = 12345
        var processesToReturn: List<RunningProcessInfo> = emptyList()
        var enumerateFailure: Throwable? = null

        override fun fridaVersion(): String = "17.32.1-test"
        override fun pingServer(address: String): String = "ok:42"
        override fun enumerateRunningProcesses(address: String): List<RunningProcessInfo> {
            lastAddress = address
            enumerateFailure?.let { throw it }
            return processesToReturn
        }

        override fun startSession(
            address: String,
            packageName: String,
            attachMode: AttachMode,
            scriptSource: String,
            callback: NativeSessionCallback,
        ): ActiveTransportSession {
            lastAddress = address
            lastAttachMode = attachMode
            lastScriptSource = scriptSource
            lastCallback = callback
            nextStartFailure?.let { err ->
                nextStartFailure = null
                throw err
            }
            val assignedPid = nextPid
            return object : ActiveTransportSession {
                override val pid: Int = assignedPid
                override fun postMessage(messageJson: String) {}
                override fun close() {
                    closedCount += 1
                    closeLatch?.countDown()
                }
            }
        }
    }

    @Test
    fun hookProfileParsingAndConfigPreambleContract() {
        assertEquals(6, HookProfile.ALL.size)
        assertEquals(setOf(HookProfile.LIFECYCLE, HookProfile.NETWORK), HookProfile.BASIC)
        assertEquals(HookProfile.CRYPTO, HookProfile.fromId("crypto"))
        assertEquals(HookProfile.IPC, HookProfile.fromId(" IPC "))
        assertNull(HookProfile.fromId("unknown"))

        assertEquals(HookProfile.ALL, HookProfile.parseCsv(""))
        assertEquals(HookProfile.ALL, HookProfile.parseCsv("   "))
        assertEquals(HookProfile.ALL, HookProfile.parseCsv("all"))
        assertEquals(HookProfile.ALL, HookProfile.parseCsv("ALL"))
        assertEquals(setOf(HookProfile.NETWORK, HookProfile.CRYPTO), HookProfile.parseCsv("network, crypto"))
        assertEquals(HookProfile.BASIC, HookProfile.parseCsv("basic"))

        val preamble = HookAssetLoader.buildConfigPreamble(
            profiles = setOf(HookProfile.CRYPTO, HookProfile.NETWORK),
            noiseFilter = true,
        )
        assertEquals(
            "globalThis.__FRIDASCOPE_CONFIG__ = {\"profiles\":[\"network\",\"crypto\"],\"noiseFilter\":true,\"avoidRootDetection\":false,\"captureNetworkBodies\":true};\n",
            preamble,
        )

        val preambleAvoidOn = HookAssetLoader.buildConfigPreamble(
            profiles = setOf(HookProfile.NETWORK),
            noiseFilter = true,
            avoidRootDetection = true,
        )
        assertEquals(
            "globalThis.__FRIDASCOPE_CONFIG__ = {\"profiles\":[\"network\"],\"noiseFilter\":true,\"avoidRootDetection\":true,\"captureNetworkBodies\":true};\n",
            preambleAvoidOn,
        )
    }

    @Test
    fun avoidRootDetectionFlowsThroughScriptLoaderSnapshotReportAndPreservesRedaction() {
        val fake = FakeTransport()
        val optionsCalls = mutableListOf<Pair<Set<HookProfile>, Boolean>>()
        val engine = TraceEngine(
            transport = fake,
            scriptLoaderWithOptions = { profiles, avoid ->
                optionsCalls.add(profiles to avoid)
                HookAssetLoader.buildConfigPreamble(profiles, avoidRootDetection = avoid) + "// stub"
            },
        )

        // Default is false
        assertTrue(engine.startTrace("com.fridascope.fixture", AttachMode.SPAWN, HookProfile.BASIC).isSuccess)
        assertFalse(engine.state.value.avoidRootDetection)
        assertEquals(listOf(HookProfile.BASIC to false), optionsCalls)
        assertTrue(fake.lastScriptSource.orEmpty().contains(""""avoidRootDetection":false"""))
        val offReport = assertNotNull(engine.stopTrace())
        assertFalse(offReport.avoidRootDetection)
        assertFalse(engine.state.value.avoidRootDetection)
        val offJsonObj = Json.parseToJsonElement(assertNotNull(engine.exportReportJson())).jsonObject
        assertFalse(offJsonObj.getValue("avoid_root_detection").jsonPrimitive.boolean)

        // Explicit avoidRootDetection = true via set-profile overload, verifying redaction stays mandatory
        assertTrue(
            engine.startTrace(
                packageName = "com.fridascope.fixture",
                attachMode = AttachMode.SPAWN,
                profiles = setOf(HookProfile.NETWORK, HookProfile.CRYPTO),
                avoidRootDetection = true,
            ).isSuccess
        )
        assertTrue(engine.state.value.avoidRootDetection)
        assertEquals(setOf(HookProfile.NETWORK, HookProfile.CRYPTO) to true, optionsCalls.last())
        assertTrue(fake.lastScriptSource.orEmpty().contains(""""avoidRootDetection":true"""))

        val cb = assertNotNull(fake.lastCallback)
        cb.onScriptMessage(
            """
            {
              "type": "send",
              "payload": {
                "kind": "event",
                "category": "network",
                "api": "OkHttp.enqueue",
                "args": {
                  "url": "https://api.example.com/v1/protected",
                  "host": "api.example.com",
                  "Authorization": "Bearer CANARY_AVOID_ON_AUTH"
                }
              }
            }
            """.trimIndent()
        )
        cb.onScriptMessage(
            """{"type":"send","payload":{"kind":"detection","detection_kind":"root-probe","signal":"File.exists","detail":"/system/bin/su"}}"""
        )

        val onReport = assertNotNull(engine.stopTrace())
        assertTrue(onReport.avoidRootDetection)
        assertTrue(engine.state.value.avoidRootDetection)
        assertEquals(1, onReport.detections.size)
        assertEquals("/system/bin/su", onReport.detections[0].detail)
        val onExported = assertNotNull(engine.exportReportJson())
        assertTrue(onExported.contains("CANARY_AVOID_ON_AUTH"))
        val onJsonObj = Json.parseToJsonElement(onExported).jsonObject
        assertTrue(onJsonObj.getValue("avoid_root_detection").jsonPrimitive.boolean)

        // Single-profile overload forwards avoidRootDetection = true
        assertTrue(
            engine.startTrace(
                packageName = "com.fridascope.fixture",
                attachMode = AttachMode.ATTACH,
                profile = HookProfile.CRYPTO,
                avoidRootDetection = true,
            ).isSuccess
        )
        assertTrue(engine.state.value.avoidRootDetection)
        assertEquals(setOf(HookProfile.CRYPTO) to true, optionsCalls.last())
        val singleReport = assertNotNull(engine.stopTrace())
        assertTrue(singleReport.avoidRootDetection)
    }

    @Test
    fun legacyScriptLoaderTakesPrecedenceOverScriptLoaderWithOptions() {
        val fake = FakeTransport()
        var legacyCalled = 0
        var optionsCalled = 0
        val engine = TraceEngine(
            transport = fake,
            scriptLoader = { profiles ->
                legacyCalled += 1
                "// legacy:${profiles.size}"
            },
            scriptLoaderWithOptions = { _, _ ->
                optionsCalled += 1
                "// options"
            },
        )

        assertTrue(
            engine.startTrace(
                packageName = "com.fridascope.fixture",
                attachMode = AttachMode.SPAWN,
                profiles = setOf(HookProfile.NETWORK),
                avoidRootDetection = true,
            ).isSuccess
        )
        assertEquals(1, legacyCalled)
        assertEquals(0, optionsCalled)
        assertEquals("// legacy:1", fake.lastScriptSource)
        assertTrue(engine.state.value.avoidRootDetection)
        val report = assertNotNull(engine.stopTrace())
        assertTrue(report.avoidRootDetection)
    }

    @Test
    fun aggregatesRepeatedEventsRedactsSecretsAndExportsCanonicalSchema() {
        val fake = FakeTransport()
        val logs = mutableListOf<String>()
        var fakeNanos = 1_000_000_000L
        var nowTick = 0
        val timestamps = listOf("2026-12-20T22:00:00Z", "2026-12-20T22:05:00Z")
        val engine = TraceEngine(
            transport = fake,
            logger = EngineLogger { _, _, m -> logs.add(m) },
            scriptLoader = { profiles -> HookAssetLoader.buildConfigPreamble(profiles) + "// stub-script" },
            clockNanos = { fakeNanos },
            nowIsoProvider = { timestamps[nowTick.coerceAtMost(timestamps.lastIndex)].also { nowTick++ } },
        )

        val result = engine.startTrace("com.fridascope.fixture", AttachMode.SPAWN, HookProfile.BASIC)
        assertTrue(result.isSuccess)
        assertEquals(AttachMode.SPAWN, fake.lastAttachMode)
        assertEquals(TraceStatus.RUNNING, engine.state.value.status)
        assertEquals(HookProfile.BASIC, engine.state.value.profiles)
        assertTrue(fake.lastScriptSource.orEmpty().contains(""""profiles":["network","lifecycle"]"""))

        val cb = assertNotNull(fake.lastCallback)
        repeat(5) {
            fakeNanos += 100_000_000L
            cb.onScriptMessage(
                """
                {
                  "type": "send",
                  "payload": {
                    "kind": "event",
                    "category": "network",
                    "api": "HttpURLConnection.setRequestProperty",
                    "args": {
                      "url": "http://127.0.0.1:8080/ping?api_key=SMOKE_SECRET_QUERY",
                      "host": "127.0.0.1",
                      "header": "Authorization",
                      "value": "Bearer SMOKE_SECRET"
                    }
                  }
                }
                """.trimIndent()
            )
        }

        cb.onScriptMessage(
            """
            {
              "type": "send",
              "payload": {
                "kind": "event",
                "category": "lifecycle",
                "api": "Activity.onResume",
                "args": {
                  "activity": "com.fridascope.fixture.MainActivity"
                }
              }
            }
            """.trimIndent()
        )

        val report = assertNotNull(engine.stopTrace())
        assertEquals(TraceStatus.STOPPED, engine.state.value.status)
        assertEquals(1, fake.closedCount)
        assertEquals("com.fridascope.fixture", report.packageName)
        assertEquals("2026-12-20T22:00:00Z", report.startedAt)
        assertEquals("2026-12-20T22:05:00Z", report.stoppedAt)
        assertEquals(listOf("network", "lifecycle"), report.profiles)
        assertEquals(2, report.events.size)

        val netEvent = report.events.first { it.category == "network" }
        assertEquals(5, netEvent.count)
        assertEquals("Bearer SMOKE_SECRET", netEvent.args["value"])
        assertEquals(5, report.summary.byCategory["network"])
        assertEquals(1, report.summary.byCategory["lifecycle"])
        assertTrue(report.summary.hosts.contains("127.0.0.1"))

        val exportedJson = assertNotNull(engine.exportReportJson())
        assertTrue(exportedJson.contains("Bearer SMOKE_SECRET"))
        assertTrue(exportedJson.contains("SMOKE_SECRET_QUERY"))

        val decoded = Json.decodeFromString<SessionReport>(exportedJson)
        assertEquals(report.sessionId, decoded.sessionId)
        assertEquals(report.stoppedAt, decoded.stoppedAt)
        assertEquals(report.profiles, decoded.profiles)
        assertEquals(report.events.size, decoded.events.size)
    }

    @Test
    fun supportsSingleProfileConvenienceOverload() {
        val fake = FakeTransport()
        var loadedProfiles: Set<HookProfile>? = null
        val engine = TraceEngine(
            transport = fake,
            scriptLoader = { profiles ->
                loadedProfiles = profiles
                "// stub"
            },
        )

        val res = engine.startTrace("com.fridascope.fixture", AttachMode.SPAWN, HookProfile.CRYPTO)
        assertTrue(res.isSuccess)
        assertEquals(setOf(HookProfile.CRYPTO), loadedProfiles)
        assertEquals(setOf(HookProfile.CRYPTO), engine.state.value.profiles)
        engine.stopTrace()
    }

    @Test
    fun aggregatesJsSideDroppedEventsAndDetectionProbes() {
        val fake = FakeTransport()
        val engine = TraceEngine(
            transport = fake,
            scriptLoader = { "// stub" },
            maxUniqueRows = 2,
        )

        assertTrue(engine.startTrace("com.fridascope.fixture", AttachMode.SPAWN, HookProfile.ALL).isSuccess)
        val cb = assertNotNull(fake.lastCallback)

        // Trigger 1 engine-side row-cap drop (3 unique events with maxUniqueRows = 2)
        for (i in 1..3) {
            cb.onScriptMessage(
                """{"type":"send","payload":{"kind":"event","category":"crypto","api":"Cipher.init","args":{"raw_key":"CANARY_RAW_KEY_$i","algorithm":"AES-$i"}}}"""
            )
        }

        // JS-side rate limiter drop telemetry
        cb.onScriptMessage("""{"type":"send","payload":{"kind":"dropped","count":17}}""")
        cb.onScriptMessage("""{"type":"send","payload":{"kind":"dropped","count":5}}""")

        // Read-only root-probe and frida-probe detection signals
        cb.onScriptMessage(
            """{"type":"send","payload":{"kind":"detection","detection_kind":"root-probe","signal":"File.exists","detail":"/system/xbin/su"}}"""
        )
        cb.onScriptMessage(
            """{"type":"send","payload":{"kind":"detection","detection_kind":"frida-probe","signal":"openat","detail":"/proc/self/maps check Authorization: Bearer CANARY_DET"}}"""
        )

        val report = assertNotNull(engine.stopTrace())
        assertEquals(2, report.events.size)
        assertEquals(23, report.droppedEvents) // 1 row-cap + 17 + 5 JS-side drops
        assertTrue(report.events.all { it.args["raw_key"].orEmpty().startsWith("CANARY_RAW_KEY_") })

        assertEquals(2, report.detections.size)
        assertEquals("root-probe", report.detections[0].kind)
        assertEquals("File.exists", report.detections[0].signal)
        assertEquals("/system/xbin/su", report.detections[0].detail)

        assertEquals("frida-probe", report.detections[1].kind)
        assertEquals("openat", report.detections[1].signal)
        assertTrue(report.detections[1].detail.contains("CANARY_DET"))
    }

    @Test
    fun recordsUnexpectedDetachInDetectionsWithoutBypass() {
        val fake = FakeTransport()
        val engine = TraceEngine(
            transport = fake,
            scriptLoader = { "// stub" },
        )

        assertTrue(engine.startTrace("com.fridascope.fixture", AttachMode.ATTACH).isSuccess)
        assertEquals(AttachMode.ATTACH, fake.lastAttachMode)

        val cb = assertNotNull(fake.lastCallback)
        cb.onSessionDetached("process-terminated", "SIGABRT in target")

        val state = engine.state.value
        assertEquals(TraceStatus.STOPPED, state.status)
        assertEquals(1, state.detections.size)
        assertEquals("session-detach", state.detections[0].kind)
        assertEquals("process-terminated", state.detections[0].signal)
        assertEquals("SIGABRT in target", state.detections[0].detail)
    }

    @Test
    fun enforcesLoopbackOnlyAddress() {
        FridaNativeBridge.validateLoopbackAddress("127.0.0.1:27042")
        assertFailsWith<IllegalArgumentException> {
            FridaNativeBridge.validateLoopbackAddress("0.0.0.0:27042")
        }
        assertFailsWith<IllegalArgumentException> {
            FridaNativeBridge.validateLoopbackAddress("192.168.1.50:27042")
        }
    }

    @Test
    fun doesNotDeadlockWhenCallbackFiresDuringStartSession() {
        val reentrantTransport = object : FridaTransport {
            override fun fridaVersion(): String = "17.32.1-test"
            override fun pingServer(address: String): String = "ok:1"
            override fun startSession(
                address: String,
                packageName: String,
                attachMode: AttachMode,
                scriptSource: String,
                callback: NativeSessionCallback,
            ): ActiveTransportSession {
                val worker = Thread {
                    callback.onScriptMessage(
                        """{"type":"send","payload":{"kind":"event","category":"lifecycle","api":"FridaScope.ready","args":{"runtime":"frida-java-bridge"}}}"""
                    )
                }
                worker.start()
                worker.join(2_000)
                assertFalse(worker.isAlive, "Deadlock detected while delivering onScriptMessage during startSession")
                return object : ActiveTransportSession {
                    override val pid: Int = 777
                    override fun postMessage(messageJson: String) {}
                    override fun close() {}
                }
            }
        }

        val engine = TraceEngine(
            transport = reentrantTransport,
            scriptLoader = { "// stub" },
        )
        assertTrue(engine.startTrace("com.fridascope.fixture", AttachMode.ATTACH).isSuccess)
        assertEquals(TraceStatus.RUNNING, engine.state.value.status)
        assertEquals(1, engine.state.value.events.size)
        assertEquals("FridaScope.ready", engine.state.value.events[0].api)
    }

    @Test
    fun decodesFourByteUtf8EmojiPayloadsSafelyAndOmitsReportJsonWhileRunning() {
        val fake = FakeTransport()
        val engine = TraceEngine(
            transport = fake,
            scriptLoader = { "// stub" },
        )
        assertTrue(engine.startTrace("com.fridascope.fixture", AttachMode.SPAWN).isSuccess)
        val cb = assertNotNull(fake.lastCallback)

        val emojiJson = """{"type":"send","payload":{"kind":"event","category":"network","api":"HttpURLConnection.setRequestProperty","args":{"header":"X-Note","value":"hello 🔥 emoji"}}}"""
        cb.onScriptMessageUtf8(emojiJson.toByteArray(Charsets.UTF_8))

        val runningSnapshot = engine.state.value
        assertEquals(TraceStatus.RUNNING, runningSnapshot.status)
        assertEquals(null, runningSnapshot.reportJson)
        assertEquals(1, runningSnapshot.events.size)
        assertEquals("hello 🔥 emoji", runningSnapshot.events[0].args["value"])

        engine.stopTrace()
        assertNotNull(engine.state.value.reportJson)
    }

    @Test
    fun enforcesBoundedRowCapAndTracksDroppedEvents() {
        val fake = FakeTransport()
        val engine = TraceEngine(
            transport = fake,
            scriptLoader = { "// stub" },
            maxUniqueRows = 2,
        )
        assertTrue(engine.startTrace("com.fridascope.fixture").isSuccess)
        val cb = assertNotNull(fake.lastCallback)

        for (i in 1..5) {
            cb.onScriptMessage(
                """{"type":"send","payload":{"kind":"event","category":"lifecycle","api":"Activity.onCreate","args":{"activity":"Act$i"}}}"""
            )
        }

        val state = engine.state.value
        assertEquals(2, state.events.size)
        assertEquals(3, state.droppedEvents)
    }

    @Test
    fun listRunningProcessesRedactsPropagatesErrorsAndEnforcesLoopback() {
        val fake = FakeTransport().apply {
            processesToReturn = listOf(
                RunningProcessInfo(pid = 1001, name = "com.fridascope.fixture", identifier = "com.fridascope.fixture"),
                RunningProcessInfo(pid = 1002, name = "worker Authorization: Bearer CANARY_PROC_1", identifier = null),
            )
        }
        val engine = TraceEngine(transport = fake, scriptLoader = { "// stub" })

        val okResult = engine.listRunningProcesses("127.0.0.1:27042")
        assertTrue(okResult.isSuccess)
        val procs = okResult.getOrThrow()
        assertEquals(2, procs.size)
        assertEquals(1001, procs[0].pid)
        assertEquals("com.fridascope.fixture", procs[0].identifier)
        assertTrue(procs[1].name.contains("CANARY_PROC_1"))

        // Failure propagation
        fake.enumerateFailure = RuntimeException("frida-server unreachable")
        val failResult = engine.listRunningProcesses("127.0.0.1:27042")
        assertTrue(failResult.isFailure)
        assertEquals("frida-server unreachable", failResult.exceptionOrNull()?.message)

        // Loopback address enforcement at both TraceEngine and JniFridaTransport boundaries
        fake.enumerateFailure = null
        val nonLoopback = engine.listRunningProcesses("0.0.0.0:27042")
        assertTrue(nonLoopback.isFailure)
        assertTrue(nonLoopback.exceptionOrNull() is IllegalArgumentException)
        assertFailsWith<IllegalArgumentException> {
            JniFridaTransport().enumerateRunningProcesses("192.168.1.50:27042")
        }

        // Direct JSON parsing + UTF-8 check for JniFridaTransport
        val parsed = JniFridaTransport.parseProcessesJson(
            """[{"pid":42,"name":"App 🔥","identifier":"com.example.app"},{"pid":43,"name":"daemon token=CANARY_JSON_PROC"}]"""
        )
        assertEquals(2, parsed.size)
        assertEquals("App 🔥", parsed[0].name)
        assertEquals("com.example.app", parsed[0].identifier)
        assertNull(parsed[1].identifier)
        assertTrue(parsed[1].name.contains("CANARY_JSON_PROC"))
    }

    @Test
    fun serverTerminatedMidTracePersistsPartialSessionSetsActionableErrorReleasesHandlesAndRecovers() {
        val dir = Files.createTempDirectory("fridascope-fault-server-").toFile()
        try {
            val store = SessionStore(dir)
            val fake = FakeTransport()
            val closeLatch = CountDownLatch(1)
            fake.closeLatch = closeLatch
            var nowTick = 0
            val timestamps = listOf(
                "2026-12-21T08:00:00Z", // session 1 start
                "2026-12-21T08:00:12Z", // session 1 server-terminated detach
                "2026-12-21T08:01:00Z", // session 2 start after recovery
                "2026-12-21T08:01:30Z", // session 2 stop
            )
            val engine = TraceEngine(
                transport = fake,
                scriptLoader = { "// stub" },
                nowIsoProvider = { timestamps[nowTick.coerceAtMost(timestamps.lastIndex)].also { nowTick++ } },
                sessionStore = store,
                checkpointIntervalMs = 60_000L,
            )

            val session1Id = engine.startTrace(
                packageName = "com.fridascope.fixture",
                attachMode = AttachMode.SPAWN,
                profiles = setOf(HookProfile.NETWORK, HookProfile.CRYPTO),
            ).getOrThrow()

            val cb1 = assertNotNull(fake.lastCallback)
            cb1.onScriptMessage(
                """{"type":"send","payload":{"kind":"event","category":"network","api":"OkHttp.enqueue","args":{"url":"https://api.example.com/data","host":"api.example.com","Authorization":"Bearer CANARY_DISCONNECT_TOK"}}}"""
            )
            cb1.onScriptMessage(
                """{"type":"send","payload":{"kind":"event","category":"crypto","api":"Cipher.doFinal","args":{"algorithm":"AES/GCM/NoPadding"}}}"""
            )

            // Inject frida-server termination mid-trace
            cb1.onSessionDetached("server-terminated", "connection closed unexpectedly")

            val detachedState = engine.state.value
            assertEquals(TraceStatus.STOPPED, detachedState.status)
            assertNull(detachedState.pid)
            assertEquals(
                "frida-server disconnected (server-terminated); partial session saved.",
                detachedState.lastError,
            )
            assertEquals(1, detachedState.detections.size)
            assertEquals("session-detach", detachedState.detections[0].kind)
            assertEquals("server-terminated", detachedState.detections[0].signal)
            assertEquals("connection closed unexpectedly", detachedState.detections[0].detail)

            // Native handle teardown must execute asynchronously off the detach thread
            assertTrue(closeLatch.await(2, TimeUnit.SECONDS), "Expected native session handle close() on disconnect")
            assertEquals(1, fake.closedCount)

            // Partial report must be persisted atomically with all captured events and zero secrets
            val persisted1 = assertNotNull(engine.loadSavedSession(session1Id))
            assertEquals("2026-12-21T08:00:00Z", persisted1.startedAt)
            assertEquals("2026-12-21T08:00:12Z", persisted1.stoppedAt)
            assertEquals(2, persisted1.events.size)
            assertEquals(1, persisted1.detections.size)
            assertEquals("session-detach", persisted1.detections[0].kind)
            assertEquals("server-terminated", persisted1.detections[0].signal)
            val rawJson1 = store.sessionFile(session1Id).readText(Charsets.UTF_8)
            assertTrue(rawJson1.contains("CANARY_DISCONNECT_TOK"))

            // Immediate fresh startTrace() must succeed once frida-server restarts
            fake.nextPid = 54321
            val session2Id = engine.startTrace(
                packageName = "com.fridascope.fixture",
                attachMode = AttachMode.ATTACH,
                profiles = setOf(HookProfile.LIFECYCLE),
            ).getOrThrow()

            val recoveredState = engine.state.value
            assertEquals(TraceStatus.RUNNING, recoveredState.status)
            assertEquals(session2Id, recoveredState.sessionId)
            assertEquals(54321, recoveredState.pid)
            assertNull(recoveredState.lastError)

            val cb2 = assertNotNull(fake.lastCallback)
            cb2.onScriptMessage(
                """{"type":"send","payload":{"kind":"event","category":"lifecycle","api":"Activity.onResume","args":{"activity":"MainActivity"}}}"""
            )
            val report2 = assertNotNull(engine.stopTrace())
            assertEquals(1, report2.events.size)
            assertEquals(2, engine.listSavedSessions().size)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun processTerminatedFinalizesSessionRecordsDetectionsAndLeaksNoCheckpointThreads() {
        val dir = Files.createTempDirectory("fridascope-fault-proc-").toFile()
        try {
            val store = SessionStore(dir)
            val fake = FakeTransport()
            val closeLatch = CountDownLatch(1)
            fake.closeLatch = closeLatch
            var nowTick = 0
            val timestamps = listOf("2026-12-21T09:00:00Z", "2026-12-21T09:00:08Z")
            val engine = TraceEngine(
                transport = fake,
                scriptLoader = { "// stub" },
                nowIsoProvider = { timestamps[nowTick.coerceAtMost(timestamps.lastIndex)].also { nowTick++ } },
                sessionStore = store,
                checkpointIntervalMs = 50L,
            )

            val sessionId = engine.startTrace("com.fridascope.fixture", AttachMode.ATTACH, HookProfile.ALL).getOrThrow()
            val cb = assertNotNull(fake.lastCallback)
            cb.onScriptMessage(
                """{"type":"send","payload":{"kind":"event","category":"file","api":"FileOutputStream.<init>","args":{"path":"/data/local/tmp/out.txt"}}}"""
            )

            cb.onSessionDetached("process-terminated", "Target force-stopped")

            val state = engine.state.value
            assertEquals(TraceStatus.STOPPED, state.status)
            assertNull(state.pid)
            assertNull(state.lastError)
            assertEquals(1, state.detections.size)
            assertEquals("session-detach", state.detections[0].kind)
            assertEquals("process-terminated", state.detections[0].signal)

            assertTrue(closeLatch.await(2, TimeUnit.SECONDS), "Expected active handle release on process-terminated")
            assertEquals(1, fake.closedCount)

            val persisted = assertNotNull(engine.loadSavedSession(sessionId))
            assertEquals("2026-12-21T09:00:08Z", persisted.stoppedAt)
            assertEquals(1, persisted.events.size)
            assertEquals(1, persisted.detections.size)

            // Verify checkpoint scheduler thread shuts down with no leaks
            val deadline = System.currentTimeMillis() + 1_500L
            while (System.currentTimeMillis() < deadline &&
                Thread.getAllStackTraces().keys.any { it.name == "fridascope-checkpoint-$sessionId" }
            ) {
                Thread.sleep(15L)
            }
            assertTrue(
                Thread.getAllStackTraces().keys.none { it.name == "fridascope-checkpoint-$sessionId" },
                "Checkpoint thread leaked after process-terminated detach",
            )
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun failedScriptInjectionDuringSpawnTransitionsToErrorRecordsDetectionAndAllowsSubsequentTraces() {
        val dir = Files.createTempDirectory("fridascope-fault-spawn-").toFile()
        try {
            val store = SessionStore(dir)
            val fake = FakeTransport()
            fake.nextStartFailure = RuntimeException("Failed to load Frida script: SyntaxError with Bearer CANARY_SCRIPT_ERR")

            val engine = TraceEngine(
                transport = fake,
                scriptLoader = { "// broken script" },
                nowIsoProvider = { "2026-12-21T10:00:00Z" },
                sessionStore = store,
                checkpointIntervalMs = 60_000L,
            )

            val failedResult = engine.startTrace("com.fridascope.fixture", AttachMode.SPAWN, HookProfile.ALL)
            assertTrue(failedResult.isFailure)

            val errState = engine.state.value
            assertEquals(TraceStatus.ERROR, errState.status)
            assertNull(errState.pid)
            val errMsg = assertNotNull(errState.lastError)
            assertTrue(errMsg.contains("CANARY_SCRIPT_ERR"))
            assertEquals(1, errState.detections.size)
            assertEquals("session-start-error", errState.detections[0].kind)
            assertEquals("frida-start-error", errState.detections[0].signal)
            assertTrue(errState.detections[0].detail.contains("CANARY_SCRIPT_ERR"))
            assertEquals(0, fake.closedCount)

            // Subsequent trace must succeed cleanly without stale error state or leaked handles
            fake.nextPid = 24680
            val okResult = engine.startTrace("com.fridascope.fixture", AttachMode.SPAWN, setOf(HookProfile.NETWORK))
            assertTrue(okResult.isSuccess)
            val runningState = engine.state.value
            assertEquals(TraceStatus.RUNNING, runningState.status)
            assertEquals(24680, runningState.pid)
            assertNull(runningState.lastError)
            assertTrue(runningState.detections.isEmpty())

            val stopped = assertNotNull(engine.stopTrace())
            assertEquals(okResult.getOrThrow(), stopped.sessionId)
            assertEquals(1, fake.closedCount)
            assertEquals(1, engine.listSavedSessions().size)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun detectionObserverDefaultsTo1024AndRetainsCriticalFaultsMonotonicallyUnderProbeSaturation() {
        assertEquals(1024, DetectionObserver.DEFAULT_MAX_RECORDS)
        assertEquals(16, DetectionObserver.CRITICAL_HEADROOM)

        // Default capacity holds 1024 probes and drops the 1025th non-critical probe.
        val defaultObserver = DetectionObserver()
        for (i in 1..1030) {
            defaultObserver.recordProbe(i.toDouble(), "root-probe", "libc.access", "/system/bin/su#$i")
        }
        val defaultSnap = defaultObserver.snapshot()
        assertEquals(1024, defaultSnap.size)
        assertEquals("/system/bin/su#1", defaultSnap.first().detail)
        assertEquals("/system/bin/su#1024", defaultSnap.last().detail)

        // Critical faults (session-detach, session-start-error, script-error) are never dropped under
        // probe saturation and preserve monotonic timestamps via remove-and-append.
        val observer = DetectionObserver(maxRecords = 5)
        for (i in 1..10) {
            observer.recordProbe(i.toDouble(), "root-probe", "File.exists", "/probe/$i")
        }
        assertEquals(5, observer.snapshot().size)

        observer.recordScriptError(20.0, "TypeError in hook")
        observer.recordStartError(25.0, "spawn failure")
        observer.recordDetach(30.0, "process-terminated", "SIGSEGV")

        val snap = observer.snapshot()
        assertEquals(5, snap.size)
        assertEquals(listOf(1.0, 2.0, 20.0, 25.0, 30.0), snap.map { it.t })
        assertEquals(
            listOf("root-probe", "root-probe", "script-error", "session-start-error", "session-detach"),
            snap.map { it.kind },
        )
        assertEquals("process-terminated", snap.last().signal)
        assertEquals("SIGSEGV", snap.last().detail)

        // Further normal probes after saturation are still ignored and never displace critical faults.
        observer.recordProbe(31.0, "frida-probe", "libc.open", "/proc/self/maps")
        assertEquals(snap, observer.snapshot())

        // Application-requested detaches continue to be ignored.
        observer.recordDetach(32.0, "application-requested", "")
        assertEquals(snap, observer.snapshot())
    }

    @Test
    fun detectionObserverAllowsCriticalHeadroomWhenAllSlotsAreCriticalFaults() {
        val observer = DetectionObserver(maxRecords = 2)
        // Fill base slots with critical faults, then push beyond maxRecords + CRITICAL_HEADROOM.
        for (i in 1..25) {
            observer.recordScriptError(i.toDouble(), "err#$i")
        }
        val snap = observer.snapshot()
        assertEquals(2 + DetectionObserver.CRITICAL_HEADROOM, snap.size)
        assertEquals((1..18).map { it.toDouble() }, snap.map { it.t })
        assertEquals("err#1", snap.first().detail)
        assertEquals("err#18", snap.last().detail)
    }

    @Test
    fun traceEngineRetainsUnexpectedDetachAfterProbeSaturation() {
        val fake = FakeTransport()
        var fakeNanos = 1_000_000_000L
        val engine = TraceEngine(
            transport = fake,
            scriptLoader = { "// stub" },
            clockNanos = { fakeNanos },
        )

        assertTrue(engine.startTrace("com.fridascope.fixture", AttachMode.SPAWN, HookProfile.ALL).isSuccess)
        val cb = assertNotNull(fake.lastCallback)

        for (i in 1..(DetectionObserver.DEFAULT_MAX_RECORDS + 50)) {
            fakeNanos += 1_000_000L
            cb.onScriptMessage(
                """{"type":"send","payload":{"kind":"detection","detection_kind":"root-probe","signal":"libc.open","detail":"/system/bin/su#$i"}}"""
            )
        }
        fakeNanos += 1_000_000_000L
        cb.onSessionDetached("process-terminated", "target exited after probe burst")

        val detections = engine.state.value.detections
        assertEquals(DetectionObserver.DEFAULT_MAX_RECORDS, detections.size)
        assertEquals("session-detach", detections.last().kind)
        assertEquals("process-terminated", detections.last().signal)
        assertEquals("target exited after probe burst", detections.last().detail)
        // Verify timestamps remain monotonically non-decreasing.
        for (i in 1 until detections.size) {
            assertTrue(
                detections[i].t >= detections[i - 1].t,
                "Expected monotonic timestamps at index $i: ${detections[i - 1].t} -> ${detections[i].t}",
            )
        }
    }
}
