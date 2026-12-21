package com.fridascope.pccli

import com.fridascope.engine.TraceEngine
import com.fridascope.engine.jni.NativeSessionCallback
import com.fridascope.engine.model.AttachMode
import com.fridascope.engine.model.RunningProcessInfo
import com.fridascope.engine.model.SessionReport
import com.fridascope.engine.persistence.SessionStore
import com.fridascope.engine.redaction.SecretRedactor
import com.fridascope.engine.transport.ActiveTransportSession
import com.fridascope.engine.transport.FridaTransport
import com.fridascope.pccli.adb.AdbClient
import com.fridascope.pccli.adb.CommandResult
import com.fridascope.pccli.adb.CommandRunner
import com.fridascope.pccli.parity.ReportParityChecker
import com.fridascope.pccli.server.AppsResponse
import com.fridascope.pccli.server.DevicesResponse
import com.fridascope.pccli.server.HealthResponse
import com.fridascope.pccli.server.LiveEventsResponse
import com.fridascope.pccli.server.LocalControlServer
import com.fridascope.pccli.server.ProfilesResponse
import com.fridascope.pccli.server.SessionsResponse
import com.fridascope.pccli.server.StartTraceResponse
import com.fridascope.pccli.server.StopTraceResponse
import kotlinx.serialization.json.Json
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.file.Files
import java.time.Duration
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class LocalControlServerTest {
    private val json = Json { ignoreUnknownKeys = true }
    private val httpClient = HttpClient.newBuilder()
        .connectTimeout(Duration.ofSeconds(5))
        .build()

    private class FakeTransport(
        private val onCloseEvent: ((Int) -> Unit)? = null,
    ) : FridaTransport {
        var lastCallback: NativeSessionCallback? = null
        var closedCount = 0
        var sessionCounter = 0
        var runningProcesses: List<RunningProcessInfo> = listOf(
            RunningProcessInfo(pid = 2100, name = "Fixture", identifier = "com.fridascope.fixture"),
        )

        override fun fridaVersion(): String = "17.9.1-test"
        override fun pingServer(address: String): String = "ok:12"
        override fun enumerateRunningProcesses(address: String): List<RunningProcessInfo> = runningProcesses

        override fun startSession(
            address: String,
            packageName: String,
            attachMode: AttachMode,
            scriptSource: String,
            callback: NativeSessionCallback,
        ): ActiveTransportSession {
            lastCallback = callback
            val sessionNum = ++sessionCounter
            return object : ActiveTransportSession {
                override val pid: Int = 2100 + sessionNum - 1
                override fun postMessage(messageJson: String) {}
                override fun close() {
                    closedCount += 1
                    onCloseEvent?.invoke(sessionNum)
                }
            }
        }
    }

    private val expectedFridaCheckShellCmd =
        "su -c '(ss -ltnp 2>/dev/null || netstat -ltnp 2>/dev/null) | grep :27042'"

    private fun createMockAdbClient(
        forwardRemoves: MutableList<List<String>>,
        timeline: MutableList<String>? = null,
        fridaBindLine: String = """LISTEN 0 128 ::ffff:127.0.0.1:27042 :::* users:(("frida-server",pid=999,fd=5))""",
    ): AdbClient {
        val runner = object : CommandRunner {
            override fun run(args: List<String>, timeoutMs: Long): CommandResult = when {
                args.contains("devices") -> CommandResult(
                    0,
                    "List of devices attached\nPIXEL11   device model:Pixel_11_Pro_XL device:mustang\n",
                    "",
                )
                args.contains("-3") -> CommandResult(
                    0,
                    "package:com.fridascope.fixture\npackage:com.example.idle\n",
                    "",
                )
                args.contains("-s") && args.last() == "-s" -> CommandResult(
                    0,
                    "package:com.android.settings\n",
                    "",
                )
                args.size == 5 && args[3] == "shell" && args[4] == expectedFridaCheckShellCmd -> {
                    timeline?.add("check-frida")
                    CommandResult(0, fridaBindLine, "")
                }
                args.contains("--remove") -> {
                    forwardRemoves.add(args)
                    timeline?.add("forward-remove")
                    CommandResult(0, "", "")
                }
                args.contains("forward") -> {
                    timeline?.add("forward-add")
                    CommandResult(0, "27042\n", "")
                }
                else -> CommandResult(0, "", "")
            }
        }
        return AdbClient("adb", runner)
    }

    @Test
    fun enforcesLoopbackOnlyHostBinding() {
        val engine = TraceEngine(transport = FakeTransport(), scriptLoader = { "// stub" })
        val adb = createMockAdbClient(mutableListOf())

        for (badHost in listOf("0.0.0.0", "::", "192.168.1.50", "10.0.0.1", "example.com", "")) {
            assertFailsWith<IllegalArgumentException>("Expected rejection for host='$badHost'") {
                LocalControlServer(engine = engine, adbClient = adb, host = badHost, port = 0)
            }
        }

        // 127.0.0.1 and localhost are accepted
        LocalControlServer(engine = engine, adbClient = adb, host = "127.0.0.1", port = 0).close()
        LocalControlServer(engine = engine, adbClient = adb, host = "localhost", port = 0).close()
    }

    @Test
    fun servesAllEndpointsWithDeterministicCursorPaginationCanonicalReportAndZeroCanaryLeaks() {
        val tmpDir = Files.createTempDirectory("fridascope-control-srv-").toFile()
        val forwardRemoves = mutableListOf<List<String>>()
        val transport = FakeTransport()
        val engine = TraceEngine(
            transport = transport,
            mode = "pc",
            scriptLoader = { "// stub" },
            sessionStore = SessionStore(tmpDir),
            checkpointIntervalMs = 60_000L,
        )
        val adb = createMockAdbClient(forwardRemoves)
        val server = LocalControlServer(
            engine = engine,
            adbClient = adb,
            host = "127.0.0.1",
            port = 0,
            mode = "pc",
        )

        val canaries = listOf(
            "CANARY_HTTP_AUTH_111",
            "CANARY_HTTP_KEY_222",
            "CANARY_HTTP_COOKIE_333",
            "CANARY_HTTP_DET_444",
        )

        try {
            server.start()
            val base = server.baseUrl

            // 1. GET /health
            val healthResp = httpGet("$base/health")
            assertEquals(200, healthResp.statusCode())
            val health = json.decodeFromString<HealthResponse>(healthResp.body())
            assertEquals("ok", health.status)
            assertEquals("pc", health.mode)
            assertEquals("17.9.1-test", health.fridaVersion)

            // 2. GET /devices
            val devResp = httpGet("$base/devices")
            assertEquals(200, devResp.statusCode())
            val devices = json.decodeFromString<DevicesResponse>(devResp.body()).devices
            assertEquals(1, devices.size)
            assertEquals("PIXEL11", devices[0].serial)

            // 3. GET /apps (all user apps & running=true)
            val appsResp = httpGet("$base/apps?filter=user&running=false")
            assertEquals(200, appsResp.statusCode())
            val apps = json.decodeFromString<AppsResponse>(appsResp.body()).apps
            assertEquals(2, apps.size)
            assertTrue(apps.first { it.packageName == "com.fridascope.fixture" }.running)

            val runningAppsResp = httpGet("$base/apps?filter=user&running=true")
            assertEquals(200, runningAppsResp.statusCode())
            val runningApps = json.decodeFromString<AppsResponse>(runningAppsResp.body()).apps
            assertEquals(1, runningApps.size)
            assertEquals(2100, runningApps[0].pid)

            // 4. GET /profiles
            val profResp = httpGet("$base/profiles")
            assertEquals(200, profResp.statusCode())
            val profiles = json.decodeFromString<ProfilesResponse>(profResp.body()).profiles
            assertEquals(6, profiles.size)
            assertEquals(listOf("network", "file", "crypto", "ipc", "location", "lifecycle"), profiles.map { it.id })

            // Policy guard: reject unknown/bypass parameters in /traces/start
            val bypassResp = httpPost(
                "$base/traces/start",
                """{"package":"com.fridascope.fixture","mode":"spawn","disable_redaction":true}""",
            )
            assertEquals(400, bypassResp.statusCode())

            // 5. POST /traces/start
            val startResp = httpPost(
                "$base/traces/start",
                """{"device":"PIXEL11","package":"com.fridascope.fixture","mode":"spawn","profiles":["network","file","crypto","lifecycle"]}""",
            )
            assertEquals(200, startResp.statusCode())
            val started = json.decodeFromString<StartTraceResponse>(startResp.body())
            assertEquals("RUNNING", started.status)
            assertEquals(2100, started.pid)
            assertFalse(started.avoidRootDetection)
            val sid = started.sessionId

            // Emit 7 distinct events (including canary secrets + detections + drops)
            val cb = assertNotNull(transport.lastCallback)
            val scriptedEvents = listOf(
                """{"type":"send","payload":{"kind":"event","t":0.1,"category":"lifecycle","api":"Activity.onCreate","args":{"activity":"MainActivity"}}}""",
                """{"type":"send","payload":{"kind":"event","t":0.2,"category":"network","api":"OkHttp.addHeader","args":{"host":"api.test.local","header":"Authorization","value":"Bearer CANARY_HTTP_AUTH_111"}}}""",
                """{"type":"send","payload":{"kind":"event","t":0.3,"category":"network","api":"OkHttp.addHeader","args":{"host":"api.test.local","header":"Cookie","value":"sid=CANARY_HTTP_COOKIE_333"}}}""",
                """{"type":"send","payload":{"kind":"event","t":0.4,"category":"crypto","api":"SecretKeySpec.<init>","args":{"algorithm":"AES","raw_key":"CANARY_HTTP_KEY_222"}}}""",
                """{"type":"send","payload":{"kind":"event","t":0.5,"category":"file","api":"FileInputStream.<init>","args":{"path":"/data/local/tmp/a.txt"}}}""",
                """{"type":"send","payload":{"kind":"event","t":0.6,"category":"file","api":"FileInputStream.<init>","args":{"path":"/data/local/tmp/b.txt"}}}""",
                """{"type":"send","payload":{"kind":"event","t":0.7,"category":"file","api":"FileInputStream.<init>","args":{"path":"/data/local/tmp/c.txt"}}}""",
                """{"type":"send","payload":{"kind":"dropped","count":4}}""",
                """{"type":"send","payload":{"kind":"detection","detection_kind":"root-probe","signal":"File.exists","detail":"/su Bearer CANARY_HTTP_DET_444"}}""",
            )
            for (msg in scriptedEvents) {
                cb.onScriptMessage(msg)
            }

            // 6. GET /traces/{session_id}/events?cursor=...&limit=3 — deterministic multi-page pagination
            val collectedApis = mutableListOf<Pair<String, Map<String, String>>>()
            var cursor = 0L
            var pages = 0
            while (true) {
                val evResp = httpGet("$base/traces/$sid/events?cursor=$cursor&limit=3")
                assertEquals(200, evResp.statusCode())
                assertTrue(
                    ReportParityChecker.findCanaryLeaks(evResp.body(), canaries).isEmpty(),
                    "Canary secret leaked in /events response!",
                )
                val page = json.decodeFromString<LiveEventsResponse>(evResp.body())
                assertEquals(sid, page.sessionId)
                assertEquals("RUNNING", page.status)
                assertEquals(cursor, page.cursor)
                assertEquals(4, page.droppedEvents)
                assertEquals(1, page.detections.size)
                assertFalse(page.detections[0].detail.contains("CANARY_HTTP_DET_444"))

                for (ev in page.events) {
                    collectedApis.add(ev.api to ev.args)
                }
                cursor = page.nextCursor
                pages += 1
                if (!page.hasMore) break
            }

            // 7 events with limit=3 => 3 pages (3 + 3 + 1), zero skipped, zero duplicated
            assertEquals(3, pages)
            assertEquals(7, collectedApis.size)
            assertEquals(7, collectedApis.toSet().size)
            assertEquals(7L, cursor)

            // Polling again at end cursor returns empty page with same cursor and has_more=false
            val tailResp = httpGet("$base/traces/$sid/events?cursor=$cursor&limit=3")
            assertEquals(200, tailResp.statusCode())
            val tail = json.decodeFromString<LiveEventsResponse>(tailResp.body())
            assertTrue(tail.events.isEmpty())
            assertEquals(cursor, tail.nextCursor)
            assertFalse(tail.hasMore)

            // 7. POST /traces/stop
            val removesBeforeStop = forwardRemoves.size
            val stopResp = httpPost("$base/traces/stop", """{"session_id":"$sid"}""")
            assertEquals(200, stopResp.statusCode())
            assertTrue(ReportParityChecker.findCanaryLeaks(stopResp.body(), canaries).isEmpty())
            val stopped = json.decodeFromString<StopTraceResponse>(stopResp.body())
            assertEquals(sid, stopped.sessionId)
            assertEquals("com.fridascope.fixture", stopped.packageName)
            assertNotNull(stopped.stoppedAt)
            assertEquals(1, stopped.detectionCount)
            assertEquals(4, stopped.droppedEvents)
            assertEquals(2, stopped.summary.byCategory["network"])
            assertEquals(3, stopped.summary.byCategory["file"])
            assertTrue(forwardRemoves.size > removesBeforeStop, "Expected ADB forward cleanup on stop")

            // 8. GET /traces/{session_id}/report — exact canonical JSON with zero canary leaks
            val reportResp = httpGet("$base/traces/$sid/report")
            assertEquals(200, reportResp.statusCode())
            val rawReport = reportResp.body()
            assertTrue(ReportParityChecker.findCanaryLeaks(rawReport, canaries).isEmpty())
            assertTrue(rawReport.contains(SecretRedactor.MARKER_AUTHORIZATION))
            assertTrue(rawReport.contains(SecretRedactor.MARKER_CRYPTO_KEY))
            assertTrue(rawReport.contains(SecretRedactor.MARKER_COOKIE))

            val parsedReport = json.decodeFromString<SessionReport>(rawReport)
            assertEquals(sid, parsedReport.sessionId)
            assertEquals("pc", parsedReport.mode)
            assertFalse(parsedReport.avoidRootDetection)
            assertEquals(7, parsedReport.events.size)
            assertEquals(1, parsedReport.detections.size)
            assertEquals(4, parsedReport.droppedEvents)

            // 9. GET /sessions
            val sessionsResp = httpGet("$base/sessions")
            assertEquals(200, sessionsResp.statusCode())
            val sessions = json.decodeFromString<SessionsResponse>(sessionsResp.body()).sessions
            assertEquals(1, sessions.size)
            assertEquals(sid, sessions[0].sessionId)
            assertEquals(7, sessions[0].eventCount)
            assertFalse(sessions[0].avoidRootDetection)
        } finally {
            server.stop(0)
            tmpDir.deleteRecursively()
        }
    }

    @Test
    fun supportsDirectLoopbackModeForOnDeviceTermuxWithoutAdb() {
        val tmpDir = Files.createTempDirectory("fridascope-direct-loopback-").toFile()
        val transport = FakeTransport()
        val engine = TraceEngine(
            transport = transport,
            mode = "standalone",
            scriptLoader = { "// stub" },
            sessionStore = SessionStore(tmpDir),
        )
        val server = LocalControlServer(
            engine = engine,
            adbClient = null,
            host = "127.0.0.1",
            port = 0,
            directLoopback = true,
        )
        try {
            server.start()
            val base = server.baseUrl

            val health = json.decodeFromString<HealthResponse>(httpGet("$base/health").body())
            assertEquals("ok", health.status)
            assertEquals("standalone", health.mode)

            val devices = json.decodeFromString<DevicesResponse>(httpGet("$base/devices").body()).devices
            assertEquals(1, devices.size)
            assertEquals("local", devices[0].serial)

            val startResp = httpPost("$base/traces/start", """{"package":"com.fridascope.fixture","mode":"attach"}""")
            assertEquals(200, startResp.statusCode())
            val started = json.decodeFromString<StartTraceResponse>(startResp.body())
            assertEquals("RUNNING", started.status)

            val stopResp = httpPost("$base/traces/stop", """{"session_id":"${started.sessionId}"}""")
            assertEquals(200, stopResp.statusCode())
        } finally {
            server.stop(0)
            tmpDir.deleteRecursively()
        }
    }

    @Test
    fun boundsSessionEventLogUnderHighVolumeWhileKeepingCursorMonotonic() {
        val tmpDir = Files.createTempDirectory("fridascope-log-bound-").toFile()
        val transport = FakeTransport()
        val engine = TraceEngine(
            transport = transport,
            mode = "pc",
            scriptLoader = { "// stub" },
            sessionStore = SessionStore(tmpDir),
            checkpointIntervalMs = 60_000L,
        )
        val server = LocalControlServer(
            engine = engine,
            adbClient = null,
            host = "127.0.0.1",
            port = 0,
            directLoopback = true,
            maxLogEntries = 5,
            maxTrackedSessions = 2,
        )
        try {
            server.start()
            val base = server.baseUrl

            val startResp = httpPost("$base/traces/start", """{"package":"com.fridascope.fixture","mode":"spawn"}""")
            assertEquals(200, startResp.statusCode())
            val sid = json.decodeFromString<StartTraceResponse>(startResp.body()).sessionId
            val cb = assertNotNull(transport.lastCallback)

            // Emit 12 distinct events (> cap of 5)
            for (i in 1..12) {
                cb.onScriptMessage(
                    """{"type":"send","payload":{"kind":"event","t":${i * 0.1},"category":"file","api":"FileInputStream.<init>","args":{"path":"/tmp/f$i.txt"}}}"""
                )
            }

            // Polling from cursor=0 must return only the bounded latest 5 entries (f8..f12) with monotonic next_cursor=12
            val page1Resp = httpGet("$base/traces/$sid/events?cursor=0&limit=100")
            assertEquals(200, page1Resp.statusCode())
            val page1 = json.decodeFromString<LiveEventsResponse>(page1Resp.body())
            assertEquals(5, page1.events.size)
            assertEquals(
                listOf("/tmp/f8.txt", "/tmp/f9.txt", "/tmp/f10.txt", "/tmp/f11.txt", "/tmp/f12.txt"),
                page1.events.map { it.args["path"] },
            )
            assertEquals(12L, page1.nextCursor)
            assertFalse(page1.hasMore)

            // Emit 2 more events; polling from cursor=12 advances monotonically to 14
            for (i in 13..14) {
                cb.onScriptMessage(
                    """{"type":"send","payload":{"kind":"event","t":${i * 0.1},"category":"file","api":"FileInputStream.<init>","args":{"path":"/tmp/f$i.txt"}}}"""
                )
            }
            val page2Resp = httpGet("$base/traces/$sid/events?cursor=12&limit=100")
            assertEquals(200, page2Resp.statusCode())
            val page2 = json.decodeFromString<LiveEventsResponse>(page2Resp.body())
            assertEquals(2, page2.events.size)
            assertEquals(listOf("/tmp/f13.txt", "/tmp/f14.txt"), page2.events.map { it.args["path"] })
            assertEquals(14L, page2.nextCursor)
            assertFalse(page2.hasMore)
        } finally {
            server.stop(0)
            tmpDir.deleteRecursively()
        }
    }

    @Test
    fun cleansUpActiveForwardAutomaticallyOnUnexpectedSessionDetach() {
        val tmpDir = Files.createTempDirectory("fridascope-detach-fwd-").toFile()
        val forwardRemoves = mutableListOf<List<String>>()
        val transport = FakeTransport()
        val engine = TraceEngine(
            transport = transport,
            mode = "pc",
            scriptLoader = { "// stub" },
            sessionStore = SessionStore(tmpDir),
            checkpointIntervalMs = 60_000L,
        )
        val adb = createMockAdbClient(forwardRemoves)
        val server = LocalControlServer(
            engine = engine,
            adbClient = adb,
            host = "127.0.0.1",
            port = 0,
        )
        try {
            server.start()
            val base = server.baseUrl

            val startResp = httpPost(
                "$base/traces/start",
                """{"device":"PIXEL11","package":"com.fridascope.fixture","mode":"attach"}""",
            )
            assertEquals(200, startResp.statusCode())
            val removesAfterStart = forwardRemoves.size

            // Inject unexpected frida-server detach mid-trace
            val cb = assertNotNull(transport.lastCallback)
            cb.onSessionDetached("server-terminated", "USB cable disconnected")

            // StateFlow collector must automatically close and remove the active ADB forward
            val deadline = System.currentTimeMillis() + 3_000L
            while (System.currentTimeMillis() < deadline && forwardRemoves.size <= removesAfterStart) {
                Thread.sleep(15L)
            }
            assertTrue(
                forwardRemoves.size > removesAfterStart,
                "Expected automatic adb forward --remove cleanup on unexpected session detach",
            )
        } finally {
            server.stop(0)
            tmpDir.deleteRecursively()
        }
    }

    @Test
    fun stopsActiveTraceCleanlyBeforeRebindingForwardOnConsecutiveStartTrace() {
        val tmpDir = Files.createTempDirectory("fridascope-rebind-order-").toFile()
        val forwardRemoves = mutableListOf<List<String>>()
        val timeline = mutableListOf<String>()
        val transport = FakeTransport(onCloseEvent = { sessionNum -> timeline.add("session-$sessionNum-close") })
        val engine = TraceEngine(
            transport = transport,
            mode = "pc",
            scriptLoader = { "// stub" },
            sessionStore = SessionStore(tmpDir),
            checkpointIntervalMs = 60_000L,
        )
        val adb = createMockAdbClient(forwardRemoves, timeline = timeline)
        val server = LocalControlServer(
            engine = engine,
            adbClient = adb,
            host = "127.0.0.1",
            port = 0,
        )
        try {
            server.start()
            val base = server.baseUrl

            // First start
            val start1 = httpPost(
                "$base/traces/start",
                """{"device":"PIXEL11","package":"com.fridascope.fixture","mode":"spawn"}""",
            )
            assertEquals(200, start1.statusCode())
            val sid1 = json.decodeFromString<StartTraceResponse>(start1.body()).sessionId
            timeline.clear()

            // Second start WITHOUT explicit /traces/stop: must stop session 1 BEFORE closing/rebinding forward
            val start2 = httpPost(
                "$base/traces/start",
                """{"device":"PIXEL11","package":"com.fridascope.fixture","mode":"attach"}""",
            )
            assertEquals(200, start2.statusCode())
            val sid2 = json.decodeFromString<StartTraceResponse>(start2.body()).sessionId
            assertTrue(sid1 != sid2)

            val closeIdx = timeline.indexOf("session-1-close")
            val firstRemoveIdx = timeline.indexOf("forward-remove")
            val addIdx = timeline.indexOf("forward-add")
            assertTrue(closeIdx >= 0, "Expected session-1-close in timeline=$timeline")
            assertTrue(firstRemoveIdx > closeIdx, "Expected session-1-close before forward-remove in timeline=$timeline")
            assertTrue(addIdx > firstRemoveIdx, "Expected forward-add after forward-remove in timeline=$timeline")
        } finally {
            server.stop(0)
            tmpDir.deleteRecursively()
        }
    }

    @Test
    fun propagatesExplicitAvoidRootDetectionFlagThroughEngineReportAndSessions() {
        val tmpDir = Files.createTempDirectory("fridascope-avoid-root-srv-").toFile()
        val transport = FakeTransport()
        val observedAvoidFlags = mutableListOf<Boolean>()
        val engine = TraceEngine(
            transport = transport,
            mode = "pc",
            sessionStore = SessionStore(tmpDir),
            checkpointIntervalMs = 60_000L,
            scriptLoaderWithOptions = { _, avoid ->
                observedAvoidFlags.add(avoid)
                "// stub avoid=$avoid"
            },
        )
        val server = LocalControlServer(
            engine = engine,
            adbClient = null,
            host = "127.0.0.1",
            port = 0,
            directLoopback = true,
            mode = "pc",
        )
        try {
            server.start()
            val base = server.baseUrl

            // Default (omitted) -> false
            val defaultStartResp = httpPost(
                "$base/traces/start",
                """{"package":"com.fridascope.fixture","mode":"spawn"}""",
            )
            assertEquals(200, defaultStartResp.statusCode())
            val defaultStarted = json.decodeFromString<StartTraceResponse>(defaultStartResp.body())
            assertFalse(defaultStarted.avoidRootDetection)
            val defaultStopResp = httpPost("$base/traces/stop", """{"session_id":"${defaultStarted.sessionId}"}""")
            assertEquals(200, defaultStopResp.statusCode())
            assertFalse(json.decodeFromString<StopTraceResponse>(defaultStopResp.body()).avoidRootDetection)

            // Explicit avoid_root_detection = true -> propagated to engine, start/stop responses, report, and sessions
            val enabledStartResp = httpPost(
                "$base/traces/start",
                """{"package":"com.fridascope.fixture","mode":"spawn","avoid_root_detection":true}""",
            )
            assertEquals(200, enabledStartResp.statusCode())
            val enabledStarted = json.decodeFromString<StartTraceResponse>(enabledStartResp.body())
            assertTrue(enabledStarted.avoidRootDetection)
            assertEquals(listOf(false, true), observedAvoidFlags)

            val enabledStopResp = httpPost("$base/traces/stop", """{"session_id":"${enabledStarted.sessionId}"}""")
            assertEquals(200, enabledStopResp.statusCode())
            assertTrue(json.decodeFromString<StopTraceResponse>(enabledStopResp.body()).avoidRootDetection)

            val reportResp = httpGet("$base/traces/${enabledStarted.sessionId}/report")
            assertEquals(200, reportResp.statusCode())
            val parsedReport = json.decodeFromString<SessionReport>(reportResp.body())
            assertTrue(parsedReport.avoidRootDetection)
            assertTrue(reportResp.body().contains(""""avoid_root_detection": true"""))

            val sessionsResp = httpGet("$base/sessions")
            assertEquals(200, sessionsResp.statusCode())
            val sessionsById = json.decodeFromString<SessionsResponse>(sessionsResp.body()).sessions
                .associateBy { it.sessionId }
            assertEquals(false, sessionsById[defaultStarted.sessionId]?.avoidRootDetection)
            assertEquals(true, sessionsById[enabledStarted.sessionId]?.avoidRootDetection)
        } finally {
            server.stop(0)
            tmpDir.deleteRecursively()
        }
    }

    private fun httpGet(url: String): HttpResponse<String> {
        val req = HttpRequest.newBuilder()
            .uri(URI.create(url))
            .GET()
            .timeout(Duration.ofSeconds(5))
            .build()
        return httpClient.send(req, HttpResponse.BodyHandlers.ofString(Charsets.UTF_8))
    }

    private fun httpPost(url: String, jsonBody: String): HttpResponse<String> {
        val req = HttpRequest.newBuilder()
            .uri(URI.create(url))
            .header("Content-Type", "application/json")
            .POST(HttpRequest.BodyPublishers.ofString(jsonBody, Charsets.UTF_8))
            .timeout(Duration.ofSeconds(5))
            .build()
        return httpClient.send(req, HttpResponse.BodyHandlers.ofString(Charsets.UTF_8))
    }
}
