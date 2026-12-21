package com.fridascope.engine

import com.fridascope.engine.jni.FridaNativeBridge
import com.fridascope.engine.jni.NativeSessionCallback
import com.fridascope.engine.model.AttachMode
import com.fridascope.engine.model.HookProfile
import com.fridascope.engine.model.SessionReport
import com.fridascope.engine.model.TraceStatus
import com.fridascope.engine.redaction.RedactingLogger
import com.fridascope.engine.redaction.SecretRedactor
import com.fridascope.engine.transport.ActiveTransportSession
import com.fridascope.engine.transport.FridaTransport
import kotlinx.serialization.json.Json
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class TraceEngineTest {
    private class FakeTransport : FridaTransport {
        var lastAttachMode: AttachMode? = null
        var lastAddress: String? = null
        var lastCallback: NativeSessionCallback? = null
        var closedCount = 0

        override fun fridaVersion(): String = "17.32.1-test"
        override fun pingServer(address: String): String = "ok:42"

        override fun startSession(
            address: String,
            packageName: String,
            attachMode: AttachMode,
            scriptSource: String,
            callback: NativeSessionCallback,
        ): ActiveTransportSession {
            lastAddress = address
            lastAttachMode = attachMode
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
    fun aggregatesRepeatedEventsRedactsSecretsAndExportsCanonicalSchema() {
        val fake = FakeTransport()
        val logs = mutableListOf<String>()
        var fakeNanos = 1_000_000_000L
        val engine = TraceEngine(
            transport = fake,
            logger = RedactingLogger { _, _, m -> logs.add(m) },
            scriptLoader = { "// stub-script" },
            clockNanos = { fakeNanos },
            nowIsoProvider = { "2026-12-20T22:00:00Z" },
        )

        val result = engine.startTrace("com.fridascope.fixture", AttachMode.SPAWN, HookProfile.BASIC)
        assertTrue(result.isSuccess)
        assertEquals(AttachMode.SPAWN, fake.lastAttachMode)
        assertEquals(TraceStatus.RUNNING, engine.state.value.status)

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
        assertEquals(report.events.size, decoded.events.size)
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
}
