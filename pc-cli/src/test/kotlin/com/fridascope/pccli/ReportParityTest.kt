package com.fridascope.pccli

import com.fridascope.engine.TraceEngine
import com.fridascope.engine.jni.NativeSessionCallback
import com.fridascope.engine.model.AttachMode
import com.fridascope.engine.model.HookProfile
import com.fridascope.engine.persistence.SessionStore
import com.fridascope.engine.redaction.SecretRedactor
import com.fridascope.engine.transport.ActiveTransportSession
import com.fridascope.engine.transport.FridaTransport
import com.fridascope.pccli.adb.AdbClient
import com.fridascope.pccli.adb.CommandResult
import com.fridascope.pccli.adb.CommandRunner
import com.fridascope.pccli.parity.ReportParityChecker
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.PrintStream
import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class ReportParityTest {
    companion object {
        val CANARIES = listOf(
            "CANARY_PARITY_BEARER_9911",
            "CANARY_PARITY_QUERY_KEY_2233",
            "CANARY_PARITY_RAW_AES_KEY_4455",
            "CANARY_PARITY_COOKIE_6677",
            "CANARY_PARITY_DET_SECRET_8899",
        )

        val DETERMINISTIC_FIXTURE_MESSAGES = listOf(
            """{"type":"send","payload":{"kind":"event","t":0.10,"category":"lifecycle","api":"Activity.onCreate","args":{"activity":"com.fridascope.fixture.MainActivity"}}}""",
            """{"type":"send","payload":{"kind":"event","t":0.25,"category":"network","api":"HttpURLConnection.setRequestProperty","args":{"url":"https://api.fixture.test/v1/profile?api_key=CANARY_PARITY_QUERY_KEY_2233","host":"api.fixture.test","header":"Authorization","value":"Bearer CANARY_PARITY_BEARER_9911"}}}""",
            """{"type":"send","payload":{"kind":"event","t":0.30,"category":"network","api":"HttpURLConnection.setRequestProperty","args":{"url":"https://api.fixture.test/v1/profile?api_key=CANARY_PARITY_QUERY_KEY_2233","host":"api.fixture.test","header":"Authorization","value":"Bearer CANARY_PARITY_BEARER_9911"}}}""",
            """{"type":"send","payload":{"kind":"event","t":0.35,"category":"network","api":"OkHttp.addHeader","args":{"host":"cdn.fixture.test","header":"Cookie","value":"session=CANARY_PARITY_COOKIE_6677"}}}""",
            """{"type":"send","payload":{"kind":"event","t":0.50,"category":"file","api":"FileOutputStream.<init>","args":{"path":"/data/user/0/com.fridascope.fixture/files/cache.dat"}}}""",
            """{"type":"send","payload":{"kind":"event","t":0.65,"category":"crypto","api":"SecretKeySpec.<init>","args":{"algorithm":"AES","raw_key":"CANARY_PARITY_RAW_AES_KEY_4455"}}}""",
            """{"type":"send","payload":{"kind":"event","t":0.80,"category":"ipc","api":"Context.startActivity","args":{"action":"android.intent.action.VIEW","component":"com.fridascope.fixture/.DetailActivity"}}}""",
            """{"type":"send","payload":{"kind":"event","t":0.95,"category":"location","api":"LocationManager.getLastKnownLocation","args":{"provider":"gps"}}}""",
            """{"type":"send","payload":{"kind":"dropped","count":3}}""",
            """{"type":"send","payload":{"kind":"detection","detection_kind":"root-probe","signal":"File.exists","detail":"/system/xbin/su Authorization: Bearer CANARY_PARITY_DET_SECRET_8899"}}""",
            """{"type":"send","payload":{"kind":"detection","detection_kind":"frida-probe","signal":"openat","detail":"/proc/self/maps"}}""",
        )
    }

    private class ScriptedTransport(
        private val messages: List<String>,
        private val onStartEmitImmediately: Boolean = false,
    ) : FridaTransport {
        var callback: NativeSessionCallback? = null
        var closedCount = 0

        override fun fridaVersion(): String = "17.9.1-test"
        override fun pingServer(address: String): String = "ok:10"
        override fun startSession(
            address: String,
            packageName: String,
            attachMode: AttachMode,
            scriptSource: String,
            callback: NativeSessionCallback,
        ): ActiveTransportSession {
            this.callback = callback
            if (onStartEmitImmediately) {
                for (msg in messages) {
                    callback.onScriptMessage(msg)
                }
            }
            return object : ActiveTransportSession {
                override val pid: Int = 8842
                override fun postMessage(messageJson: String) {}
                override fun close() {
                    closedCount += 1
                }
            }
        }
    }

    @Test
    fun standaloneAndPcModesProduceSchemaIdenticalCanonicalJsonWithZeroCanaryLeaks() {
        val standaloneDir = Files.createTempDirectory("fridascope-parity-standalone-").toFile()
        val pcDir = Files.createTempDirectory("fridascope-parity-pc-").toFile()
        try {
            val standaloneTransport = ScriptedTransport(DETERMINISTIC_FIXTURE_MESSAGES)
            val pcTransport = ScriptedTransport(DETERMINISTIC_FIXTURE_MESSAGES)

            var standaloneClock = 10_000_000_000L
            var pcClock = 90_000_000_000L
            var standaloneTsIdx = 0
            var pcTsIdx = 0
            val standaloneTimestamps = listOf("2026-12-21T07:00:00Z", "2026-12-21T07:01:00Z")
            val pcTimestamps = listOf("2026-12-21T08:30:00Z", "2026-12-21T08:31:00Z")

            val standaloneEngine = TraceEngine(
                transport = standaloneTransport,
                mode = "standalone",
                scriptLoader = { "// stub" },
                clockNanos = { standaloneClock },
                nowIsoProvider = { standaloneTimestamps[standaloneTsIdx.coerceAtMost(1)].also { standaloneTsIdx++ } },
                sessionStore = SessionStore(standaloneDir),
                checkpointIntervalMs = 60_000L,
            )

            val pcEngine = TraceEngine(
                transport = pcTransport,
                mode = "pc",
                scriptLoader = { "// stub" },
                clockNanos = { pcClock },
                nowIsoProvider = { pcTimestamps[pcTsIdx.coerceAtMost(1)].also { pcTsIdx++ } },
                sessionStore = SessionStore(pcDir),
                checkpointIntervalMs = 60_000L,
            )

            assertTrue(standaloneEngine.startTrace("com.fridascope.fixture", AttachMode.SPAWN, HookProfile.ALL).isSuccess)
            assertTrue(pcEngine.startTrace("com.fridascope.fixture", AttachMode.SPAWN, HookProfile.ALL).isSuccess)

            val sCb = assertNotNull(standaloneTransport.callback)
            val pCb = assertNotNull(pcTransport.callback)

            for (msg in DETERMINISTIC_FIXTURE_MESSAGES) {
                standaloneClock += 100_000_000L
                pcClock += 250_000_000L
                sCb.onScriptMessage(msg)
                pCb.onScriptMessage(msg)
            }

            assertNotNull(standaloneEngine.stopTrace())
            assertNotNull(pcEngine.stopTrace())

            val standaloneJson = assertNotNull(standaloneEngine.exportReportJson())
            val pcJson = assertNotNull(pcEngine.exportReportJson())

            // Zero canary leakage in both reports
            assertTrue(ReportParityChecker.findCanaryLeaks(standaloneJson, CANARIES).isEmpty())
            assertTrue(ReportParityChecker.findCanaryLeaks(pcJson, CANARIES).isEmpty())
            assertTrue(standaloneJson.contains(SecretRedactor.MARKER_AUTHORIZATION))
            assertTrue(standaloneJson.contains(SecretRedactor.MARKER_TOKEN))
            assertTrue(standaloneJson.contains(SecretRedactor.MARKER_CRYPTO_KEY))
            assertTrue(standaloneJson.contains(SecretRedactor.MARKER_COOKIE))

            val parity = ReportParityChecker.compare(standaloneJson, pcJson)
            assertTrue(parity.equivalent, "Expected standalone and PC reports to have parity, diffs=${parity.differences}")
            assertEquals("standalone", parity.standaloneMode)
            assertEquals("pc", parity.pcMode)
            assertNotEquals(parity.standaloneSessionId, parity.pcSessionId)
            assertEquals(7, parity.standaloneEventRows)
            assertEquals(7, parity.pcEventRows)

            // Verify CLI `parity` subcommand agrees on disk files
            val sFile = File(standaloneDir, "standalone.json").apply { writeText(standaloneJson, Charsets.UTF_8) }
            val pFile = File(pcDir, "pc.json").apply { writeText(pcJson, Charsets.UTF_8) }
            val stdout = ByteArrayOutputStream()
            val stderr = ByteArrayOutputStream()
            val cli = FridaScopeCli(
                out = PrintStream(stdout, true, Charsets.UTF_8),
                err = PrintStream(stderr, true, Charsets.UTF_8),
            )
            val exitCode = cli.execute(arrayOf("parity", "--standalone", sFile.absolutePath, "--pc", pFile.absolutePath))
            assertEquals(0, exitCode)
            assertTrue(stdout.toString(Charsets.UTF_8).contains("PARITY OK"))
        } finally {
            standaloneDir.deleteRecursively()
            pcDir.deleteRecursively()
        }
    }

    @Test
    fun parityCheckerReportsDivergencesAccurately() {
        val baseJson = """
            {
              "session_id": "s1",
              "package": "com.fridascope.fixture",
              "started_at": "2026-12-21T07:00:00Z",
              "stopped_at": "2026-12-21T07:01:00Z",
              "mode": "standalone",
              "profiles": ["network"],
              "events": [
                {
                  "t": 0.1,
                  "category": "network",
                  "api": "OkHttp.newCall",
                  "args": { "host": "api.example.com" },
                  "count": 2
                }
              ],
              "summary": {
                "by_category": { "network": 2 },
                "hosts": ["api.example.com"]
              },
              "detections": [],
              "dropped_events": 0
            }
        """.trimIndent()

        val modifiedPcJson = baseJson
            .replace(""""mode": "standalone"""", """"mode": "pc"""")
            .replace(""""count": 2""", """"count": 5""")
            .replace(""""network": 2""", """"network": 5""")

        val result = ReportParityChecker.compare(baseJson, modifiedPcJson)
        assertFalse(result.equivalent)
        assertTrue(result.differences.any { it.contains("events[0]") })
        assertTrue(result.differences.any { it.contains("summary.by_category") })
    }

    @Test
    fun cliTraceWritesAtomicRedactedOutputAndNeverLeaksSecretsToStdoutOrStderr() {
        val tmpDir = Files.createTempDirectory("fridascope-cli-trace-").toFile()
        try {
            val outFile = File(tmpDir, "report.json")
            val sessionsDir = File(tmpDir, "sessions")

            val fakeRunner = object : CommandRunner {
                override fun run(args: List<String>, timeoutMs: Long): CommandResult = when {
                    args.contains("devices") -> CommandResult(
                        0,
                        "List of devices attached\nPIXEL11   device model:Pixel_11_Pro_XL device:mustang\n",
                        "",
                    )
                    args.size == 5 && args[3] == "shell" &&
                        args[4] == "su -c '(ss -ltnp 2>/dev/null || netstat -ltnp 2>/dev/null) | grep :27042'" -> CommandResult(
                        0,
                        """LISTEN 0 128 127.0.0.1:27042 0.0.0.0:* users:(("frida-server",pid=500,fd=5))""",
                        "",
                    )
                    args.contains("forward") -> CommandResult(0, "27042\n", "")
                    else -> CommandResult(0, "", "")
                }
            }
            val transport = ScriptedTransport(DETERMINISTIC_FIXTURE_MESSAGES, onStartEmitImmediately = true)
            val stdout = ByteArrayOutputStream()
            val stderr = ByteArrayOutputStream()

            val cli = FridaScopeCli(
                adbClient = AdbClient("adb", fakeRunner),
                transportFactory = { transport },
                out = PrintStream(stdout, true, Charsets.UTF_8),
                err = PrintStream(stderr, true, Charsets.UTF_8),
                defaultSessionsDir = sessionsDir,
            )

            val code = cli.execute(
                arrayOf(
                    "trace",
                    "--package", "com.fridascope.fixture",
                    "--mode", "spawn",
                    "--profiles", "all",
                    "--duration", "1",
                    "--out", outFile.absolutePath,
                    "--sessions-dir", sessionsDir.absolutePath,
                )
            )
            assertEquals(0, code)
            assertTrue(outFile.isFile, "Expected atomic report written to --out")
            assertEquals(1, transport.closedCount)

            val stdoutStr = stdout.toString(Charsets.UTF_8)
            val stderrStr = stderr.toString(Charsets.UTF_8)
            val reportStr = outFile.readText(Charsets.UTF_8)

            // Zero canary leakage anywhere: stdout, stderr, or written JSON file
            assertTrue(ReportParityChecker.findCanaryLeaks(stdoutStr, CANARIES).isEmpty())
            assertTrue(ReportParityChecker.findCanaryLeaks(stderrStr, CANARIES).isEmpty())
            assertTrue(ReportParityChecker.findCanaryLeaks(reportStr, CANARIES).isEmpty())
            assertTrue(reportStr.contains(""""mode": "pc""""))
            assertTrue(SessionStore(sessionsDir).listSessions().size == 1)
        } finally {
            tmpDir.deleteRecursively()
        }
    }

    @Test
    fun cliParityRelaxedAllowsReorderedEventsAndDetectionsButRejectsMissingDetection() {
        val tmpDir = Files.createTempDirectory("fridascope-parity-relaxed-").toFile()
        try {
            val standaloneJson = """
                {
                  "session_id": "s1",
                  "package": "com.fridascope.fixture",
                  "started_at": "2026-12-21T07:00:00Z",
                  "stopped_at": "2026-12-21T07:01:00Z",
                  "mode": "standalone",
                  "profiles": ["network"],
                  "events": [
                    { "t": 0.1, "category": "network", "api": "A", "args": {}, "count": 1 },
                    { "t": 0.2, "category": "network", "api": "B", "args": {}, "count": 3 }
                  ],
                  "summary": { "by_category": { "network": 4 }, "hosts": [] },
                  "detections": [
                    { "t": 0.3, "kind": "root-probe", "signal": "File.exists", "detail": "/su" },
                    { "t": 0.4, "kind": "frida-probe", "signal": "openat", "detail": "/proc/self/maps" }
                  ],
                  "dropped_events": 0
                }
            """.trimIndent()

            // Reordered events + different counts + reordered detections => PASSES --relaxed
            val pcReorderedJson = """
                {
                  "session_id": "s2",
                  "package": "com.fridascope.fixture",
                  "started_at": "2026-12-21T08:00:00Z",
                  "stopped_at": "2026-12-21T08:01:00Z",
                  "mode": "pc",
                  "profiles": ["network"],
                  "events": [
                    { "t": 0.1, "category": "network", "api": "B", "args": {}, "count": 2 },
                    { "t": 0.2, "category": "network", "api": "A", "args": {}, "count": 4 }
                  ],
                  "summary": { "by_category": { "network": 6 }, "hosts": [] },
                  "detections": [
                    { "t": 0.3, "kind": "frida-probe", "signal": "openat", "detail": "/proc/self/maps" },
                    { "t": 0.4, "kind": "root-probe", "signal": "File.exists", "detail": "/su" }
                  ],
                  "dropped_events": 0
                }
            """.trimIndent()

            // Missing detection => FAILS even with --relaxed
            val pcMissingDetJson = """
                {
                  "session_id": "s3",
                  "package": "com.fridascope.fixture",
                  "started_at": "2026-12-21T08:00:00Z",
                  "stopped_at": "2026-12-21T08:01:00Z",
                  "mode": "pc",
                  "profiles": ["network"],
                  "events": [
                    { "t": 0.1, "category": "network", "api": "B", "args": {}, "count": 2 },
                    { "t": 0.2, "category": "network", "api": "A", "args": {}, "count": 4 }
                  ],
                  "summary": { "by_category": { "network": 6 }, "hosts": [] },
                  "detections": [
                    { "t": 0.3, "kind": "frida-probe", "signal": "openat", "detail": "/proc/self/maps" }
                  ],
                  "dropped_events": 0
                }
            """.trimIndent()

            val sFile = File(tmpDir, "standalone.json").apply { writeText(standaloneJson, Charsets.UTF_8) }
            val pOkFile = File(tmpDir, "pc_ok.json").apply { writeText(pcReorderedJson, Charsets.UTF_8) }
            val pMissingFile = File(tmpDir, "pc_missing.json").apply { writeText(pcMissingDetJson, Charsets.UTF_8) }

            val stdout = ByteArrayOutputStream()
            val stderr = ByteArrayOutputStream()
            val cli = FridaScopeCli(
                out = PrintStream(stdout, true, Charsets.UTF_8),
                err = PrintStream(stderr, true, Charsets.UTF_8),
            )

            assertEquals(
                0,
                cli.execute(arrayOf("parity", "--standalone", sFile.absolutePath, "--pc", pOkFile.absolutePath, "--relaxed")),
            )

            stdout.reset()
            assertEquals(
                1,
                cli.execute(arrayOf("parity", "--standalone", sFile.absolutePath, "--pc", pMissingFile.absolutePath, "--relaxed")),
            )
            assertTrue(stdout.toString(Charsets.UTF_8).contains("detections"))
        } finally {
            tmpDir.deleteRecursively()
        }
    }

    @Test
    fun parityHandlesElevenKeySchemaLegacyTenKeyBackwardCompatAndAvoidRootDetectionMismatch() {
        val legacyTenKeyStandalone = """
            {
              "session_id": "legacy-s1",
              "package": "com.fridascope.fixture",
              "started_at": "2026-12-21T07:00:00Z",
              "stopped_at": "2026-12-21T07:01:00Z",
              "mode": "standalone",
              "profiles": ["network"],
              "events": [
                { "t": 0.1, "category": "network", "api": "OkHttp.newCall", "args": { "host": "api.example.com" }, "count": 1 }
              ],
              "summary": { "by_category": { "network": 1 }, "hosts": ["api.example.com"] },
              "detections": [],
              "dropped_events": 0
            }
        """.trimIndent()

        val elevenKeyPcFalse = """
            {
              "session_id": "new-p1",
              "package": "com.fridascope.fixture",
              "started_at": "2026-12-21T08:00:00Z",
              "stopped_at": "2026-12-21T08:01:00Z",
              "mode": "pc",
              "profiles": ["network"],
              "events": [
                { "t": 0.1, "category": "network", "api": "OkHttp.newCall", "args": { "host": "api.example.com" }, "count": 1 }
              ],
              "summary": { "by_category": { "network": 1 }, "hosts": ["api.example.com"] },
              "detections": [],
              "dropped_events": 0,
              "avoid_root_detection": false
            }
        """.trimIndent()

        val elevenKeyStandaloneTrue = elevenKeyPcFalse
            .replace(""""session_id": "new-p1"""", """"session_id": "new-s2"""")
            .replace(""""mode": "pc"""", """"mode": "standalone"""")
            .replace(""""avoid_root_detection": false""", """"avoid_root_detection": true""")

        val elevenKeyPcTrue = elevenKeyPcFalse
            .replace(""""session_id": "new-p1"""", """"session_id": "new-p2"""")
            .replace(""""avoid_root_detection": false""", """"avoid_root_detection": true""")

        // 1. Legacy 10-key v0.1.0 report vs 11-key report with avoid_root_detection=false => PASSES
        val legacyVsFalse = ReportParityChecker.compare(legacyTenKeyStandalone, elevenKeyPcFalse)
        assertTrue(legacyVsFalse.equivalent, "Expected legacy 10-key vs 11-key(false) parity OK, diffs=${legacyVsFalse.differences}")

        // 2. 11-key(true) vs 11-key(true) => PASSES
        val bothTrue = ReportParityChecker.compare(elevenKeyStandaloneTrue, elevenKeyPcTrue)
        assertTrue(bothTrue.equivalent, "Expected 11-key(true) parity OK, diffs=${bothTrue.differences}")

        // 3. 11-key(true) vs 11-key(false) => FAILS
        val trueVsFalse = ReportParityChecker.compare(elevenKeyStandaloneTrue, elevenKeyPcFalse)
        assertFalse(trueVsFalse.equivalent)
        assertTrue(trueVsFalse.differences.any { it.contains("avoid_root_detection") })

        // 4. Legacy 10-key (implicitly false) vs 11-key(true) => FAILS
        val legacyVsTrue = ReportParityChecker.compare(legacyTenKeyStandalone, elevenKeyPcTrue)
        assertFalse(legacyVsTrue.equivalent)
        assertTrue(legacyVsTrue.differences.any { it.contains("avoid_root_detection") })

        // 5. Unknown extra top-level key => FAILS with structured ParityResult (no exception)
        val unknownKeyPc = elevenKeyPcFalse.replace(
            """"avoid_root_detection": false""",
            """"avoid_root_detection": false, "unexpected_field": 123""",
        )
        val unknownKeyResult = ReportParityChecker.compare(elevenKeyPcFalse, unknownKeyPc)
        assertFalse(unknownKeyResult.equivalent)
        assertTrue(
            unknownKeyResult.differences.any { it.contains("unknown top-level keys") && it.contains("unexpected_field") },
            "Expected structured unknown-key difference, got=${unknownKeyResult.differences}",
        )
    }

    @Test
    fun cliTraceSupportsAvoidRootDetectionAndNoAvoidRootDetectionFlags() {
        val tmpDir = Files.createTempDirectory("fridascope-cli-avoid-flags-").toFile()
        try {
            val outDefault = File(tmpDir, "default.json")
            val outEnabled = File(tmpDir, "enabled.json")
            val outDisabled = File(tmpDir, "disabled.json")
            val sessionsDir = File(tmpDir, "sessions")

            val stdout = ByteArrayOutputStream()
            val stderr = ByteArrayOutputStream()
            val cli = FridaScopeCli(
                transportFactory = { ScriptedTransport(DETERMINISTIC_FIXTURE_MESSAGES, onStartEmitImmediately = true) },
                out = PrintStream(stdout, true, Charsets.UTF_8),
                err = PrintStream(stderr, true, Charsets.UTF_8),
                defaultSessionsDir = sessionsDir,
            )

            // Default -> avoid_root_detection: false
            assertEquals(
                0,
                cli.execute(
                    arrayOf(
                        "trace",
                        "--package", "com.fridascope.fixture",
                        "--direct-loopback",
                        "--duration", "1",
                        "--out", outDefault.absolutePath,
                        "--sessions-dir", sessionsDir.absolutePath,
                    )
                ),
            )
            assertTrue(outDefault.readText(Charsets.UTF_8).contains(""""avoid_root_detection": false"""))

            // --avoid-root-detection -> avoid_root_detection: true
            assertEquals(
                0,
                cli.execute(
                    arrayOf(
                        "trace",
                        "--package", "com.fridascope.fixture",
                        "--direct-loopback",
                        "--avoid-root-detection",
                        "--duration", "1",
                        "--out", outEnabled.absolutePath,
                        "--sessions-dir", sessionsDir.absolutePath,
                    )
                ),
            )
            assertTrue(outEnabled.readText(Charsets.UTF_8).contains(""""avoid_root_detection": true"""))

            // --no-avoid-root-detection overrides earlier --avoid-root-detection -> false
            assertEquals(
                0,
                cli.execute(
                    arrayOf(
                        "trace",
                        "--package", "com.fridascope.fixture",
                        "--direct-loopback",
                        "--avoid-root-detection",
                        "--no-avoid-root-detection",
                        "--duration", "1",
                        "--out", outDisabled.absolutePath,
                        "--sessions-dir", sessionsDir.absolutePath,
                    )
                ),
            )
            assertTrue(outDisabled.readText(Charsets.UTF_8).contains(""""avoid_root_detection": false"""))

            // Help documents both flags
            stdout.reset()
            assertEquals(0, cli.execute(arrayOf("trace", "--help")))
            val helpText = stdout.toString(Charsets.UTF_8)
            assertTrue(helpText.contains("--avoid-root-detection"))
            assertTrue(helpText.contains("--no-avoid-root-detection"))
        } finally {
            tmpDir.deleteRecursively()
        }
    }
}
