package com.fridascope.app

import com.fridascope.app.root.RootFridaServerManager
import com.fridascope.app.root.ServerHealthKind
import com.fridascope.app.root.ServerProbeSnapshot
import com.fridascope.app.service.NotificationContentFormatter
import com.fridascope.engine.model.SessionStorageStats
import com.fridascope.engine.model.TraceEvent
import com.fridascope.engine.model.TraceStatus
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class StandaloneHardeningTest {

    @Test
    fun classifyDiagnostics_runningLoopback() {
        val diag = RootFridaServerManager.classifyDiagnostics(
            ServerProbeSnapshot(
                rootGranted = true,
                binaryExists = true,
                binaryExecutable = true,
                serverVersion = "17.9.1\n",
                engineVersion = "17.9.1",
                ssOutput = """LISTEN 0 128 127.0.0.1:27042 0.0.0.0:* users:(("frida-server",pid=8421,fd=5))""",
                pgrepOutput = "8421\n",
                pingSucceeded = true,
                pingMessage = "OK (42 processes)",
            )
        )

        assertEquals(ServerHealthKind.RUNNING_LOOPBACK, diag.kind)
        assertEquals("17.9.1", diag.serverVersion)
        assertEquals("17.9.1", diag.engineVersion)
        assertEquals(8421, diag.runningPid)
        assertFalse(diag.canStart)
        assertTrue(diag.canStop)
        assertTrue(diag.headline.contains("127.0.0.1:27042"))
    }

    @Test
    fun classifyDiagnostics_stopped() {
        val diag = RootFridaServerManager.classifyDiagnostics(
            ServerProbeSnapshot(
                rootGranted = true,
                binaryExists = true,
                binaryExecutable = true,
                serverVersion = "17.9.1",
                engineVersion = "17.9.1",
                ssOutput = "",
                pgrepOutput = "",
                pingSucceeded = false,
                pingMessage = "Connection refused",
            )
        )

        assertEquals(ServerHealthKind.STOPPED, diag.kind)
        assertNull(diag.runningPid)
        assertTrue(diag.canStart)
        assertFalse(diag.canStop)
    }

    @Test
    fun classifyDiagnostics_rootDenied() {
        val diag = RootFridaServerManager.classifyDiagnostics(
            ServerProbeSnapshot(
                rootGranted = false,
                rootError = "su: permission denied",
                engineVersion = "17.9.1",
            )
        )

        assertEquals(ServerHealthKind.ROOT_DENIED, diag.kind)
        assertTrue(diag.detail.contains("KernelSU", ignoreCase = true))
        assertTrue(diag.detail.contains("Magisk", ignoreCase = true))
        assertFalse(diag.canStart)
        assertFalse(diag.canStop)
    }

    @Test
    fun classifyDiagnostics_binaryMissingAndNotExecutable() {
        val missing = RootFridaServerManager.classifyDiagnostics(
            ServerProbeSnapshot(
                rootGranted = true,
                binaryExists = false,
                binaryExecutable = false,
                engineVersion = "17.9.1",
            )
        )

        assertEquals(ServerHealthKind.BINARY_MISSING, missing.kind)
        assertTrue(missing.detail.contains("/data/local/tmp/frida-server"))
        assertFalse(missing.canStart)
        assertFalse(missing.canStop)

        val notExec = RootFridaServerManager.classifyDiagnostics(
            ServerProbeSnapshot(
                rootGranted = true,
                binaryExists = true,
                binaryExecutable = false,
                engineVersion = "17.9.1",
            )
        )

        assertEquals(ServerHealthKind.BINARY_MISSING, notExec.kind)
        assertTrue(notExec.canStart)
        assertFalse(notExec.canStop)
    }

    @Test
    fun classifyDiagnostics_versionMismatch() {
        val diag = RootFridaServerManager.classifyDiagnostics(
            ServerProbeSnapshot(
                rootGranted = true,
                binaryExists = true,
                binaryExecutable = true,
                serverVersion = "16.5.9",
                engineVersion = "17.9.1",
                pgrepOutput = "9123",
            )
        )

        assertEquals(ServerHealthKind.VERSION_MISMATCH, diag.kind)
        assertEquals("16.5.9", diag.serverVersion)
        assertEquals("17.9.1", diag.engineVersion)
        assertEquals(9123, diag.runningPid)
        assertFalse(diag.canStart)
        assertTrue(diag.canStop)
        assertTrue(diag.detail.contains("16.5.9") && diag.detail.contains("17.9.1"))
    }

    @Test
    fun classifyDiagnostics_portConflict() {
        val diag = RootFridaServerManager.classifyDiagnostics(
            ServerProbeSnapshot(
                rootGranted = true,
                binaryExists = true,
                binaryExecutable = true,
                serverVersion = "17.9.1",
                engineVersion = "17.9.1",
                ssOutput = """LISTEN 0 128 127.0.0.1:27042 0.0.0.0:* users:(("socat",pid=5521,fd=4))""",
                pgrepOutput = "",
                pingSucceeded = false,
            )
        )

        assertEquals(ServerHealthKind.PORT_CONFLICT, diag.kind)
        assertEquals(5521, diag.runningPid)
        assertTrue(diag.detail.contains("socat"))
        assertFalse(diag.canStart)
        assertFalse(diag.canStop)
    }

    @Test
    fun classifyDiagnostics_nonLoopbackBinding() {
        val wildcard = RootFridaServerManager.classifyDiagnostics(
            ServerProbeSnapshot(
                rootGranted = true,
                binaryExists = true,
                binaryExecutable = true,
                serverVersion = "17.9.1",
                engineVersion = "17.9.1",
                ssOutput = """LISTEN 0 128 0.0.0.0:27042 0.0.0.0:* users:(("frida-server",pid=7001,fd=6))""",
                pgrepOutput = "7001",
                pingSucceeded = true,
            )
        )

        assertEquals(ServerHealthKind.NON_LOOPBACK_BINDING, wildcard.kind)
        assertEquals(7001, wildcard.runningPid)
        assertTrue(wildcard.detail.contains("127.0.0.1"))
        assertFalse(wildcard.canStart)
        assertTrue(wildcard.canStop)

        val ipv6Any = RootFridaServerManager.classifyDiagnostics(
            ServerProbeSnapshot(
                rootGranted = true,
                binaryExists = true,
                binaryExecutable = true,
                serverVersion = "17.9.1",
                engineVersion = "17.9.1",
                ssOutput = """LISTEN 0 128 [::]:27042 [::]:* users:(("frida-server",pid=7002,fd=6))""",
                pgrepOutput = "7002",
                pingSucceeded = true,
            )
        )

        assertEquals(ServerHealthKind.NON_LOOPBACK_BINDING, ipv6Any.kind)
        assertEquals(7002, ipv6Any.runningPid)
        assertTrue(ipv6Any.canStop)
    }

    @Test
    fun classifyDiagnostics_loopbackPingFailedReturnsError() {
        val diag = RootFridaServerManager.classifyDiagnostics(
            ServerProbeSnapshot(
                rootGranted = true,
                binaryExists = true,
                binaryExecutable = true,
                serverVersion = "17.9.1",
                engineVersion = "17.9.1",
                ssOutput = """LISTEN 0 128 127.0.0.1:27042 0.0.0.0:* users:(("frida-server",pid=8810,fd=5))""",
                pgrepOutput = "8810",
                pingSucceeded = false,
                pingMessage = "SELinux denied socket connect",
            )
        )

        assertEquals(ServerHealthKind.ERROR, diag.kind)
        assertEquals(8810, diag.runningPid)
        assertFalse(diag.canStart)
        assertTrue(diag.canStop)
    }

    @Test
    fun notificationFormatter_formatsDurationsAccurately() {
        assertEquals("00:00", NotificationContentFormatter.formatElapsedDuration(0))
        assertEquals("00:00", NotificationContentFormatter.formatElapsedDuration(-12))
        assertEquals("00:42", NotificationContentFormatter.formatElapsedDuration(42))
        assertEquals("02:05", NotificationContentFormatter.formatElapsedDuration(125))
        assertEquals("59:59", NotificationContentFormatter.formatElapsedDuration(3599))
        assertEquals("1:02:03", NotificationContentFormatter.formatElapsedDuration(3723))
        assertEquals("10:00:00", NotificationContentFormatter.formatElapsedDuration(36000))
    }

    @Test
    fun notificationFormatter_formatsTitleAndEventDetectionSummary() {
        assertEquals(
            "Tracing com.example.app",
            NotificationContentFormatter.formatTitle("com.example.app", TraceStatus.RUNNING),
        )
        assertEquals(
            "Connecting to com.example.app",
            NotificationContentFormatter.formatTitle("com.example.app", TraceStatus.CONNECTING),
        )
        assertEquals(
            "FridaScope Trace",
            NotificationContentFormatter.formatTitle("   ", TraceStatus.RUNNING),
        )

        assertEquals(
            "Events: 97 · Detections: 2",
            NotificationContentFormatter.formatEventSummary(97, 2),
        )
        assertEquals(
            "Events: 0 · Detections: 0",
            NotificationContentFormatter.formatEventSummary(-3, -1),
        )
        assertEquals(
            "00:42 · Events: 97 · Detections: 2",
            NotificationContentFormatter.formatContentText(
                elapsedSeconds = 42,
                eventCount = 97,
                detectionCount = 2,
            ),
        )

        val events = listOf(
            TraceEvent(0.1, "network", "HttpURLConnection.connect", count = 5),
            TraceEvent(0.2, "file", "libc.openat", count = 12),
        )
        assertEquals(17, NotificationContentFormatter.totalAggregatedEvents(events))
    }

    @Test
    fun notificationFormatter_formatsStorageSummary() {
        val stats = SessionStorageStats(
            sessionCount = 3,
            totalBytes = 142L * 1024L,
            maxSessions = 50,
            maxTotalBytes = 50L * 1024L * 1024L,
        )
        assertEquals(
            "3 sessions · 142 KB / 50 MB",
            NotificationContentFormatter.formatStorageSummary(stats),
        )

        val single = SessionStorageStats(
            sessionCount = 1,
            totalBytes = 512L,
            maxSessions = 50,
            maxTotalBytes = 50L * 1024L * 1024L,
        )
        assertEquals(
            "1 session · 512 B / 50 MB",
            NotificationContentFormatter.formatStorageSummary(single),
        )
    }

    @Test
    fun rootProcessCommands_avoidSelfMatchingParentShell() {
        val pgrepCmd = RootFridaServerManager.PGREP_FRIDA_CMD
        val pkillCmd = RootFridaServerManager.PKILL_FRIDA_CMD

        assertFalse(
            pgrepCmd.contains("/data/local/tmp/frida-server"),
            "PGREP_FRIDA_CMD must not contain unescaped /data/local/tmp/frida-server",
        )
        assertFalse(
            pkillCmd.contains("/data/local/tmp/frida-server"),
            "PKILL_FRIDA_CMD must not contain unescaped /data/local/tmp/frida-server",
        )
        assertTrue(pgrepCmd.contains("pgrep -x frida-server"))
        assertTrue(pgrepCmd.contains("[/]data/local/tmp/frida-server"))
        assertTrue(pkillCmd.contains("pkill -x frida-server"))
        assertTrue(pkillCmd.contains("[/]data/local/tmp/frida-server"))
    }
}
