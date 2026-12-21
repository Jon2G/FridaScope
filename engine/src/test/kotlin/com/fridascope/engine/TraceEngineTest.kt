package com.fridascope.engine

import com.fridascope.engine.hooks.HookAssetLoader
import com.fridascope.engine.jni.FridaNativeBridge
import com.fridascope.engine.jni.NativeSessionCallback
import com.fridascope.engine.model.AttachMode
import com.fridascope.engine.model.HookProfile
import com.fridascope.engine.model.RunningProcessInfo
import com.fridascope.engine.model.SessionReport
import com.fridascope.engine.model.TraceStatus
import com.fridascope.engine.redaction.RedactingLogger
import com.fridascope.engine.redaction.SecretRedactor
import com.fridascope.engine.transport.ActiveTransportSession
import com.fridascope.engine.transport.FridaTransport
import com.fridascope.engine.transport.JniFridaTransport
import kotlinx.serialization.json.Json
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
            return object : ActiveTransportSession {
                override val pid: Int = 12345
                override fun postMessage(messageJson: String) {}
                override fun close() {
                    closedCount += 1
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
            "globalThis.__FRIDASCOPE_CONFIG__ = {\"profiles\":[\"network\",\"crypto\"],\"noiseFilter\":true};\n",
            preamble,
        )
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
            logger = RedactingLogger { _, _, m -> logs.add(m) },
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
        assertEquals(SecretRedactor.MARKER_AUTHORIZATION, netEvent.args["value"])
        assertEquals(5, report.summary.byCategory["network"])
        assertEquals(1, report.summary.byCategory["lifecycle"])
        assertTrue(report.summary.hosts.contains("127.0.0.1"))

        val exportedJson = assertNotNull(engine.exportReportJson())
        assertFalse(exportedJson.contains("SMOKE_SECRET"))
        assertTrue(exportedJson.contains(SecretRedactor.MARKER_AUTHORIZATION))
        assertTrue(exportedJson.contains(SecretRedactor.MARKER_TOKEN))
        assertTrue(logs.none { it.contains("SMOKE_SECRET") })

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
        assertTrue(report.events.all { it.args["raw_key"] == SecretRedactor.MARKER_CRYPTO_KEY })

        assertEquals(2, report.detections.size)
        assertEquals("root-probe", report.detections[0].kind)
        assertEquals("File.exists", report.detections[0].signal)
        assertEquals("/system/xbin/su", report.detections[0].detail)

        assertEquals("frida-probe", report.detections[1].kind)
        assertEquals("openat", report.detections[1].signal)
        assertFalse(report.detections[1].detail.contains("CANARY_DET"))
        assertTrue(report.detections[1].detail.contains(SecretRedactor.MARKER_AUTHORIZATION))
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
        assertFalse(procs[1].name.contains("CANARY_PROC_1"))
        assertTrue(procs[1].name.contains(SecretRedactor.MARKER_AUTHORIZATION))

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

        // Direct JSON parsing + UTF-8/redaction check for JniFridaTransport
        val parsed = JniFridaTransport.parseAndRedactProcessesJson(
            """[{"pid":42,"name":"App 🔥","identifier":"com.example.app"},{"pid":43,"name":"daemon token=CANARY_JSON_PROC"}]"""
        )
        assertEquals(2, parsed.size)
        assertEquals("App 🔥", parsed[0].name)
        assertEquals("com.example.app", parsed[0].identifier)
        assertNull(parsed[1].identifier)
        assertFalse(parsed[1].name.contains("CANARY_JSON_PROC"))
        assertTrue(parsed[1].name.contains(SecretRedactor.MARKER_TOKEN))
    }
}
