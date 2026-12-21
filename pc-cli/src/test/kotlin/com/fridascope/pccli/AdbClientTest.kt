package com.fridascope.pccli

import com.fridascope.engine.model.RunningProcessInfo
import com.fridascope.engine.model.SessionReport
import com.fridascope.engine.redaction.SecretRedactor
import com.fridascope.pccli.adb.AdbClient
import com.fridascope.pccli.adb.AdbException
import com.fridascope.pccli.adb.CommandResult
import com.fridascope.pccli.adb.CommandRunner
import com.fridascope.pccli.adb.PackageFilter
import kotlinx.serialization.json.Json
import java.io.File
import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class AdbClientTest {
    private class RecordingCommandRunner(
        private val handler: (List<String>) -> CommandResult,
    ) : CommandRunner {
        val recordedCalls = mutableListOf<List<String>>()

        override fun run(args: List<String>, timeoutMs: Long): CommandResult {
            recordedCalls.add(args)
            return handler(args)
        }
    }

    @Test
    fun parsesAdbDevicesLongOutputAndHandlesDaemonBanner() {
        val output = """
            * daemon not running; starting now at tcp:5037
            * daemon started successfully
            List of devices attached
            5B190DLAQ00123         device product:mustang model:Pixel_11_Pro_XL device:mustang transport_id:1
            emulator-5554          offline transport_id:2
            R5CR123456X            unauthorized usb:1-2 transport_id:3
        """.trimIndent()

        val runner = RecordingCommandRunner { CommandResult(0, output, "") }
        val client = AdbClient(adbPath = "adb", runner = runner)

        val devices = client.listDevices()
        assertEquals(3, devices.size)

        assertEquals("5B190DLAQ00123", devices[0].serial)
        assertEquals("device", devices[0].state)
        assertTrue(devices[0].isOnline)
        assertEquals("Pixel_11_Pro_XL", devices[0].model)
        assertEquals("mustang", devices[0].product)
        assertEquals("mustang", devices[0].device)

        assertEquals("emulator-5554", devices[1].serial)
        assertEquals("offline", devices[1].state)
        assertFalse(devices[1].isOnline)

        assertEquals("R5CR123456X", devices[2].serial)
        assertEquals("unauthorized", devices[2].state)
        assertNull(devices[2].model)
    }

    @Test
    fun resolvesSingleOnlineDeviceAndRejectsAmbiguousOrMissingDevices() {
        // 0 devices -> actionable error
        val emptyClient = AdbClient("adb", RecordingCommandRunner {
            CommandResult(0, "List of devices attached\n\n", "")
        })
        val zeroErr = assertFailsWith<AdbException> { emptyClient.resolveDevice(null) }
        assertTrue(zeroErr.message!!.contains("No Android devices connected"))

        // Multiple online devices without --device -> actionable error listing serials
        val multiOutput = """
            List of devices attached
            SER001   device model:Pixel_11_Pro_XL device:mustang
            SER002   device model:Pixel_9 device:tokay
        """.trimIndent()
        val multiClient = AdbClient("adb", RecordingCommandRunner {
            CommandResult(0, multiOutput, "")
        })
        val multiErr = assertFailsWith<AdbException> { multiClient.resolveDevice(null) }
        assertTrue(multiErr.message!!.contains("SER001"))
        assertTrue(multiErr.message!!.contains("SER002"))
        assertTrue(multiErr.message!!.contains("--device"))

        // Explicit --device selects exact serial
        val selected = multiClient.resolveDevice("SER002")
        assertEquals("SER002", selected.serial)
        assertEquals("Pixel_9", selected.model)

        // Unknown explicit serial fails cleanly
        val unknownErr = assertFailsWith<AdbException> { multiClient.resolveDevice("SER999") }
        assertTrue(unknownErr.message!!.contains("SER999"))

        // Unauthorized device fails even when requested explicitly
        val unauthClient = AdbClient("adb", RecordingCommandRunner {
            CommandResult(0, "List of devices attached\nSER003   unauthorized\n", "")
        })
        val unauthErr = assertFailsWith<AdbException> { unauthClient.resolveDevice("SER003") }
        assertTrue(unauthErr.message!!.contains("unauthorized"))
    }

    @Test
    fun autoResolvesAdbExecutableInPriorityOrder() {
        val envOverride = AdbClient.resolveAdbExecutable(
            env = mapOf("FRIDASCOPE_ADB" to "/custom/adb", "ANDROID_HOME" to "/sdk"),
            isWindows = false,
            fileExists = { true },
        )
        assertEquals("/custom/adb", envOverride)

        val expectedAndroidHome = File(File("/sdk", "platform-tools"), "adb.exe").path
        val fromAndroidHome = AdbClient.resolveAdbExecutable(
            env = mapOf("ANDROID_HOME" to "/sdk"),
            isWindows = true,
            fileExists = { it.path == expectedAndroidHome },
        )
        assertEquals(expectedAndroidHome, fromAndroidHome)

        val defaultWin = AdbClient.resolveAdbExecutable(
            env = emptyMap(),
            isWindows = true,
            fileExists = { it.path == """C:\android\android-sdk\platform-tools\adb.exe""" },
        )
        assertEquals("""C:\android\android-sdk\platform-tools\adb.exe""", defaultWin)

        val fallbackPath = AdbClient.resolveAdbExecutable(
            env = emptyMap(),
            isWindows = true,
            fileExists = { false },
        )
        assertEquals("adb", fallbackPath)
    }

    @Test
    fun checksFridaServerLoopbackBindingAndFlagsNonLoopbackViolation() {
        // Loopback-only OK — verify exact single shell-quoted su -c '...' argument
        val okRunner = RecordingCommandRunner {
            CommandResult(
                0,
                """LISTEN 0 128 127.0.0.1:27042 0.0.0.0:* users:(("frida-server",pid=999,fd=5))""",
                "",
            )
        }
        val okClient = AdbClient("adb", okRunner)
        val okStatus = okClient.checkFridaServerReady("SER001")
        assertTrue(okStatus.running)
        assertTrue(okStatus.loopbackOnly)
        assertEquals("127.0.0.1:27042", okStatus.bindAddress)
        assertEquals(
            listOf(
                "adb",
                "-s",
                "SER001",
                "shell",
                "su -c '(ss -ltnp 2>/dev/null || netstat -ltnp 2>/dev/null) | grep :27042'",
            ),
            okRunner.recordedCalls.single(),
        )

        // IPv4-mapped IPv6 loopback (unbracketed `::ffff:127.0.0.1:27042` from ss/netstat) must be accepted
        val ipv4MappedClient = AdbClient("adb", RecordingCommandRunner {
            CommandResult(
                0,
                """LISTEN 0 128 ::ffff:127.0.0.1:27042 :::* users:(("frida-server",pid=999,fd=5))""",
                "",
            )
        })
        val ipv4MappedStatus = ipv4MappedClient.checkFridaServerReady("SER001")
        assertTrue(ipv4MappedStatus.running)
        assertTrue(ipv4MappedStatus.loopbackOnly)
        assertEquals("::ffff:127.0.0.1:27042", ipv4MappedStatus.bindAddress)

        // Non-loopback 0.0.0.0:27042 MUST be flagged as loopbackOnly=false
        val badClient = AdbClient("adb", RecordingCommandRunner {
            CommandResult(
                0,
                """LISTEN 0 128 0.0.0.0:27042 0.0.0.0:* users:(("frida-server",pid=999,fd=5))""",
                "",
            )
        })
        val badStatus = badClient.checkFridaServerReady("SER001")
        assertTrue(badStatus.running)
        assertFalse(badStatus.loopbackOnly)
        assertEquals("0.0.0.0:27042", badStatus.bindAddress)
        assertTrue(badStatus.details.contains("SECURITY VIOLATION"))

        // Not running (grep exit 1)
        val downClient = AdbClient("adb", RecordingCommandRunner {
            CommandResult(1, "", "")
        })
        val downStatus = downClient.checkFridaServerReady("SER001")
        assertFalse(downStatus.running)
        assertFalse(downStatus.loopbackOnly)
    }

    @Test
    fun rejectsLeadingDashSerialsToPreventAdbOptionInjection() {
        val runner = RecordingCommandRunner { CommandResult(0, "List of devices attached\n", "") }
        val client = AdbClient("adb", runner)

        for (badSerial in listOf("-e", "-d", "--help", "-s", ".bad", ":bad")) {
            assertFailsWith<IllegalArgumentException>("Expected rejection for serial='$badSerial'") {
                client.checkFridaServerReady(badSerial)
            }
            assertFailsWith<IllegalArgumentException>("Expected rejection for resolveDevice('$badSerial')") {
                client.resolveDevice(badSerial)
            }
        }
    }

    @Test
    fun filtersInstalledPackagesAndMergesRunningPids() {
        val runner = RecordingCommandRunner { args ->
            when {
                args.endsWith(listOf("pm", "list", "packages", "-3")) -> CommandResult(
                    0,
                    "package:com.fridascope.fixture\npackage:com.example.userapp\n",
                    "",
                )
                args.endsWith(listOf("pm", "list", "packages", "-s")) -> CommandResult(
                    0,
                    "package:com.android.settings\npackage:android\n",
                    "",
                )
                else -> CommandResult(1, "", "unexpected command: $args")
            }
        }
        val client = AdbClient("adb", runner)
        val procs = listOf(
            RunningProcessInfo(pid = 4242, name = "Fixture", identifier = "com.fridascope.fixture"),
            RunningProcessInfo(pid = 1001, name = "com.android.settings", identifier = "com.android.settings"),
        )

        val userApps = client.listInstalledApps("SER001", PackageFilter.USER, procs)
        assertEquals(2, userApps.size)
        assertEquals("com.example.userapp", userApps[0].packageName)
        assertFalse(userApps[0].system)
        assertFalse(userApps[0].running)
        assertNull(userApps[0].pid)

        assertEquals("com.fridascope.fixture", userApps[1].packageName)
        assertFalse(userApps[1].system)
        assertTrue(userApps[1].running)
        assertEquals(4242, userApps[1].pid)

        val sysApps = client.listInstalledApps("SER001", PackageFilter.SYSTEM, procs)
        assertEquals(2, sysApps.size)
        assertTrue(sysApps.all { it.system })
        val settings = sysApps.first { it.packageName == "com.android.settings" }
        assertTrue(settings.running)
        assertEquals(1001, settings.pid)

        val allApps = client.listInstalledApps("SER001", PackageFilter.ALL, procs)
        assertEquals(4, allApps.size)
        assertFalse(allApps.first { it.packageName == "com.fridascope.fixture" }.system)
        assertTrue(allApps.first { it.packageName == "android" }.system)
    }

    @Test
    fun removesStaleForwardBeforeCreatingNewForwardAndCleansUpIdempotently() {
        val runner = RecordingCommandRunner { args ->
            if (args.contains("--remove")) {
                CommandResult(1, "", "error: listener 'tcp:27042' not found")
            } else {
                CommandResult(0, "27042\n", "")
            }
        }
        val client = AdbClient("adb", runner)

        val handle = client.forwardFridaPort("SER001", localPort = 27042, remotePort = 27042)
        assertEquals("127.0.0.1:27042", handle.loopbackAddress)
        assertEquals(2, runner.recordedCalls.size)
        assertEquals(listOf("adb", "-s", "SER001", "forward", "--remove", "tcp:27042"), runner.recordedCalls[0])
        assertEquals(listOf("adb", "-s", "SER001", "forward", "tcp:27042", "tcp:27042"), runner.recordedCalls[1])

        // Double close must remove forward exactly once
        handle.close()
        handle.close()
        assertEquals(3, runner.recordedCalls.size)
        assertEquals(listOf("adb", "-s", "SER001", "forward", "--remove", "tcp:27042"), runner.recordedCalls[2])
    }

    @Test
    fun validatesSessionIdAgainstPathTraversalAndPullsAtomicallyWithRedaction() {
        val runner = RecordingCommandRunner { args ->
            assertEquals(
                listOf("adb", "-s", "SER001", "exec-out", "run-as", "com.fridascope.app", "cat", "files/sessions/sess_01-ok.json"),
                args,
            )
            CommandResult(
                0,
                """
                {
                  "session_id": "sess_01-ok",
                  "package": "com.fridascope.fixture",
                  "started_at": "2026-12-21T07:00:00Z",
                  "stopped_at": "2026-12-21T07:00:10Z",
                  "mode": "standalone",
                  "profiles": ["network"],
                  "events": [
                    {
                      "t": 0.5,
                      "category": "network",
                      "api": "OkHttp.newCall",
                      "args": {
                        "url": "https://api.example.com/v1?api_key=CANARY_PULL_SECRET",
                        "host": "api.example.com"
                      },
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
                """.trimIndent(),
                "",
            )
        }
        val client = AdbClient("adb", runner)
        val tmpDir = Files.createTempDirectory("fridascope-pull-test-").toFile()
        try {
            val dest = File(tmpDir, "pulled.json")

            // Reject path traversal & shell metacharacters BEFORE invoking ADB
            for (badId in listOf("", "../etc/passwd", "a/b", "a\\b", "sess;id", "sess id", "a".repeat(65))) {
                assertFailsWith<IllegalArgumentException>("Expected rejection for sessionId='$badId'") {
                    client.pullStandaloneSession("SER001", badId, dest)
                }
            }
            assertEquals(0, runner.recordedCalls.size)

            // Valid session ID pulls cleanly, validates JSON, and enforces redaction
            val saved = client.pullStandaloneSession("SER001", "sess_01-ok", dest)
            assertTrue(saved.isFile)
            val content = saved.readText(Charsets.UTF_8)
            assertFalse(content.contains("CANARY_PULL_SECRET"))
            assertTrue(content.contains(SecretRedactor.MARKER_TOKEN))
            val parsed = Json.decodeFromString<SessionReport>(content)
            assertEquals("sess_01-ok", parsed.sessionId)
            assertEquals("standalone", parsed.mode)
        } finally {
            tmpDir.deleteRecursively()
        }
    }

    private fun List<String>.endsWith(suffix: List<String>): Boolean {
        if (size < suffix.size) return false
        return subList(size - suffix.size, size) == suffix
    }
}
