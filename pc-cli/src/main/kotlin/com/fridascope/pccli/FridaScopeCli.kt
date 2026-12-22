package com.fridascope.pccli

import com.fridascope.engine.TraceEngine
import com.fridascope.engine.codeshare.CodeShareClient
import com.fridascope.engine.codeshare.CodeShareStore
import com.fridascope.engine.model.AttachMode
import com.fridascope.engine.model.DetectionRecord
import com.fridascope.engine.model.EngineSnapshot
import com.fridascope.engine.model.HookProfile
import com.fridascope.engine.model.TraceEvent
import com.fridascope.engine.model.TraceStatus
import com.fridascope.engine.persistence.InMemoryPayloadStore
import com.fridascope.engine.persistence.SessionStore
import com.fridascope.engine.ssl.LocalCaStore
import com.fridascope.engine.text.EngineLogger
import com.fridascope.engine.transport.FridaTransport
import com.fridascope.engine.transport.JniFridaTransport
import com.fridascope.pccli.adb.AdbClient
import com.fridascope.pccli.adb.AdbException
import com.fridascope.pccli.adb.AdbForwardHandle
import com.fridascope.pccli.adb.PackageFilter
import com.fridascope.pccli.adb.writeFileAtomic
import com.fridascope.pccli.parity.ParityOptions
import com.fridascope.pccli.parity.ReportParityChecker
import com.fridascope.pccli.server.AppsResponse
import com.fridascope.pccli.server.DevicesResponse
import com.fridascope.pccli.server.HookProfileCatalog
import com.fridascope.pccli.server.LocalControlServer
import com.fridascope.pccli.server.ProfilesResponse
import com.fridascope.pccli.server.SessionListItem
import com.fridascope.pccli.server.SessionsResponse
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.collect
import kotlinx.coroutines.launch
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.File
import java.io.PrintStream
import java.util.Locale
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

class FridaScopeCli(
    private val adbClient: AdbClient = AdbClient(),
    private val transportFactory: () -> FridaTransport = { JniFridaTransport() },
    private val out: PrintStream = System.out,
    private val err: PrintStream = System.err,
    private val defaultSessionsDir: File = File(System.getProperty("user.home", "."), ".fridascope/sessions"),
) {
    private val json = Json {
        prettyPrint = true
        encodeDefaults = true
        ignoreUnknownKeys = true
    }

    fun execute(args: Array<String>): Int {
        if (args.isEmpty()) {
            printUsage()
            return 0
        }
        val cmd = args[0].trim().lowercase(Locale.US)
        val subArgs = args.drop(1)
        return try {
            when (cmd) {
                "-h", "--help", "help" -> {
                    printUsage()
                    0
                }
                "devices" -> runDevices(subArgs)
                "apps" -> runApps(subArgs)
                "profiles" -> runProfiles(subArgs)
                "trace" -> runTrace(subArgs)
                "sessions" -> runSessions(subArgs)
                "serve" -> runServe(subArgs)
                "parity" -> runParity(subArgs)
                else -> {
                    errLine("Unknown subcommand '$cmd'. Run 'fridascope-cli --help' for usage.")
                    2
                }
            }
        } catch (ex: CliUsageException) {
            errLine("Usage error: ${ex.message}")
            2
        } catch (ex: IllegalArgumentException) {
            errLine("Invalid argument: ${ex.message}")
            2
        } catch (ex: AdbException) {
            errLine("ADB error: ${ex.message}")
            1
        } catch (ex: Throwable) {
            errLine("Error: ${ex.message ?: ex.javaClass.simpleName}")
            1
        }
    }

    private fun runDevices(args: List<String>): Int {
        var jsonOut = false
        for (arg in args) {
            when (arg) {
                "--json" -> jsonOut = true
                "-h", "--help" -> {
                    outLine("Usage: fridascope-cli devices [--json]")
                    return 0
                }
                else -> throw CliUsageException("Unknown option for 'devices': $arg")
            }
        }

        val devices = adbClient.listDevices()
        if (jsonOut) {
            outLine(json.encodeToString(DevicesResponse(devices)))
            return 0
        }
        if (devices.isEmpty()) {
            outLine("No ADB devices connected.")
            return 0
        }
        outLine(String.format(Locale.US, "%-24s %-14s %-22s %s", "SERIAL", "STATE", "MODEL", "DEVICE"))
        for (d in devices) {
            outLine(
                String.format(
                    Locale.US,
                    "%-24s %-14s %-22s %s",
                    d.serial,
                    d.state,
                    d.model ?: "-",
                    d.device ?: "-",
                )
            )
        }
        return 0
    }

    private fun runApps(args: List<String>): Int {
        var deviceSerial: String? = null
        var filter = PackageFilter.USER
        var runningOnly = false
        var localPort = AdbClient.DEFAULT_FRIDA_PORT
        var jsonOut = false

        var i = 0
        while (i < args.size) {
            when (val arg = args[i]) {
                "--device" -> {
                    deviceSerial = nextValue(args, i, arg)
                    i += 2
                }
                "--user" -> {
                    filter = PackageFilter.USER
                    i += 1
                }
                "--system" -> {
                    filter = PackageFilter.SYSTEM
                    i += 1
                }
                "--all" -> {
                    filter = PackageFilter.ALL
                    i += 1
                }
                "--running" -> {
                    runningOnly = true
                    i += 1
                }
                "--port" -> {
                    localPort = parsePort(nextValue(args, i, arg), "--port")
                    i += 2
                }
                "--json" -> {
                    jsonOut = true
                    i += 1
                }
                "-h", "--help" -> {
                    outLine("Usage: fridascope-cli apps [--device <serial>] [--user|--system|--all] [--running] [--port <localPort>] [--json]")
                    return 0
                }
                else -> throw CliUsageException("Unknown option for 'apps': $arg")
            }
        }

        val device = adbClient.resolveDevice(deviceSerial)
        val engine = TraceEngine(
            transport = transportFactory(),
            logger = EngineLogger { _, _, _ -> },
            mode = "pc",
        )
        val apps = adbClient.listInstalledApps(
            serial = device.serial,
            filter = filter,
            engine = engine,
            localPort = localPort,
            requireFridaProcesses = runningOnly,
        )
        val filtered = if (runningOnly) apps.filter { it.running } else apps

        if (jsonOut) {
            outLine(json.encodeToString(AppsResponse(filtered)))
            return 0
        }
        if (filtered.isEmpty()) {
            outLine("No matching apps found on ${device.serial}.")
            return 0
        }
        outLine(String.format(Locale.US, "%-48s %-8s %-9s %s", "PACKAGE", "TYPE", "RUNNING", "PID"))
        for (app in filtered) {
            outLine(
                String.format(
                    Locale.US,
                    "%-48s %-8s %-9s %s",
                    app.packageName,
                    if (app.system) "system" else "user",
                    if (app.running) "yes" else "no",
                    app.pid?.toString() ?: "-",
                )
            )
        }
        return 0
    }

    private fun runProfiles(args: List<String>): Int {
        var jsonOut = false
        for (arg in args) {
            when (arg) {
                "--json" -> jsonOut = true
                "-h", "--help" -> {
                    outLine("Usage: fridascope-cli profiles [--json]")
                    return 0
                }
                else -> throw CliUsageException("Unknown option for 'profiles': $arg")
            }
        }
        val profiles = HookProfileCatalog.describeAll()
        if (jsonOut) {
            outLine(json.encodeToString(ProfilesResponse(profiles)))
            return 0
        }
        outLine(String.format(Locale.US, "%-12s %-14s %s", "ID", "NAME", "DESCRIPTION"))
        for (p in profiles) {
            outLine(String.format(Locale.US, "%-12s %-14s %s", p.id, p.displayName, p.description))
        }
        return 0
    }

    private fun runTrace(args: List<String>): Int {
        var packageName: String? = null
        var deviceSerial: String? = null
        var attachMode = AttachMode.SPAWN
        var profiles: Set<HookProfile> = HookProfile.ALL
        var durationSeconds: Long? = null
        var outFile: File? = null
        var sessionsDir = defaultSessionsDir
        var localPort = AdbClient.DEFAULT_FRIDA_PORT
        var directLoopback = false
        var avoidRootDetection = false
        var captureNetworkBodies = true
        var includeFullBodies = false
        val codeShareSlugs = ArrayList<String>()
        var quiet = false

        var i = 0
        while (i < args.size) {
            when (val arg = args[i]) {
                "--package" -> {
                    packageName = nextValue(args, i, arg).trim()
                    i += 2
                }
                "--device" -> {
                    deviceSerial = nextValue(args, i, arg)
                    i += 2
                }
                "--mode" -> {
                    val rawMode = nextValue(args, i, arg).trim().lowercase(Locale.US)
                    attachMode = when (rawMode) {
                        "spawn" -> AttachMode.SPAWN
                        "attach" -> AttachMode.ATTACH
                        else -> throw CliUsageException("Invalid --mode '$rawMode': expected 'spawn' or 'attach'")
                    }
                    i += 2
                }
                "--profiles" -> {
                    val rawCsv = nextValue(args, i, arg)
                    profiles = parseProfilesStrict(rawCsv)
                    i += 2
                }
                "--duration" -> {
                    val rawDur = nextValue(args, i, arg)
                    durationSeconds = rawDur.toLongOrNull()?.takeIf { it > 0L }
                        ?: throw CliUsageException("Invalid --duration '$rawDur': expected positive integer seconds")
                    i += 2
                }
                "--out" -> {
                    outFile = File(nextValue(args, i, arg))
                    i += 2
                }
                "--sessions-dir" -> {
                    sessionsDir = File(nextValue(args, i, arg))
                    i += 2
                }
                "--port" -> {
                    localPort = parsePort(nextValue(args, i, arg), "--port")
                    i += 2
                }
                "--direct-loopback" -> {
                    directLoopback = true
                    i += 1
                }
                "--avoid-root-detection" -> {
                    avoidRootDetection = true
                    i += 1
                }
                "--no-avoid-root-detection" -> {
                    avoidRootDetection = false
                    i += 1
                }
                "--capture-network-bodies" -> {
                    captureNetworkBodies = true
                    i += 1
                }
                "--no-capture-network-bodies" -> {
                    captureNetworkBodies = false
                    i += 1
                }
                "--full-bodies" -> {
                    includeFullBodies = true
                    i += 1
                }
                "--codeshare" -> {
                    codeShareSlugs.add(nextValue(args, i, arg).trim())
                    i += 2
                }
                "--quiet" -> {
                    quiet = true
                    i += 1
                }
                "-h", "--help" -> {
                    outLine(
                        "Usage: fridascope-cli trace --package <pkg> [--device <serial>] [--mode spawn|attach] " +
                            "[--profiles network,file,...] [--avoid-root-detection|--no-avoid-root-detection] " +
                            "[--capture-network-bodies|--no-capture-network-bodies] [--full-bodies] " +
                            "[--duration <sec>] [--out <file.json>] [--sessions-dir <dir>] [--port <localPort>] " +
                            "[--direct-loopback] [--quiet]"
                    )
                    return 0
                }
                else -> throw CliUsageException("Unknown option for 'trace': $arg")
            }
        }

        val targetPackage = packageName?.takeIf { it.isNotEmpty() }
            ?: throw CliUsageException("Missing required option --package <pkg>")

        var forwardHandle: AdbForwardHandle? = null
        val address: String
        val resolvedSerial: String?
        if (directLoopback) {
            address = "127.0.0.1:$localPort"
            resolvedSerial = null
        } else {
            val device = adbClient.resolveDevice(deviceSerial)
            resolvedSerial = device.serial
            val fridaStatus = runCatching { adbClient.checkFridaServerReady(device.serial) }.getOrNull()
            if (fridaStatus != null && fridaStatus.running && !fridaStatus.loopbackOnly) {
                throw AdbException(fridaStatus.details)
            }
            forwardHandle = adbClient.forwardFridaPort(
                serial = device.serial,
                localPort = localPort,
                remotePort = AdbClient.DEFAULT_FRIDA_PORT,
            )
            address = forwardHandle.loopbackAddress
        }

        val store = SessionStore(sessionsDir)
        val payloadStore = if (includeFullBodies) InMemoryPayloadStore() else null
        val engineLogger = EngineLogger { level, tag, msg ->
            if (!quiet) {
                errLine("[$level][$tag] $msg")
            }
        }
        val engine = TraceEngine(
            transport = transportFactory(),
            logger = engineLogger,
            mode = if (directLoopback) "standalone" else "pc",
            sessionStore = store,
            payloadStore = payloadStore,
        )

        val doneLatch = CountDownLatch(1)
        val finalized = AtomicBoolean(false)
        val streamLock = Any()
        val seenEventCounts = LinkedHashMap<Triple<String, String, Map<String, String>>, Int>()
        var seenDetections = 0

        fun emitSnapshotDelta(snapshot: EngineSnapshot) {
            if (quiet) return
            synchronized(streamLock) {
                for (event in snapshot.events) {
                    val key = Triple(event.category, event.api, event.args)
                    val prev = seenEventCounts[key] ?: 0
                    if (event.count > prev) {
                        seenEventCounts[key] = event.count
                        outLine(formatLiveEvent(event))
                    }
                }
                while (seenDetections < snapshot.detections.size) {
                    outLine(formatLiveDetection(snapshot.detections[seenDetections]))
                    seenDetections += 1
                }
            }
        }

        var finalReportJson: String? = null
        fun finalizeTrace() {
            if (!finalized.compareAndSet(false, true)) return
            try {
                emitSnapshotDelta(engine.state.value)
                val report = engine.stopTrace()
                emitSnapshotDelta(engine.state.value)
                val encoded = engine.exportReportJson(includeFullBodies = includeFullBodies)
                finalReportJson = encoded
                if (outFile != null && encoded != null) {
                    writeFileAtomic(outFile, encoded)
                }
                if (!quiet && report != null) {
                    val totalEvents = report.events.sumOf { it.count }
                    errLine(
                        "Session ${report.sessionId} stopped: package=${report.packageName} " +
                            "events=$totalEvents (${report.events.size} unique) " +
                            "detections=${report.detections.size} dropped=${report.droppedEvents}"
                    )
                    val savedPath = engine.state.value.persistedSessionPath
                    if (!savedPath.isNullOrBlank()) {
                        errLine("Saved canonical session: $savedPath")
                    }
                    if (outFile != null) {
                        errLine("Wrote canonical report: ${outFile.absolutePath}")
                    }
                }
            } finally {
                runCatching { forwardHandle?.close() }
                doneLatch.countDown()
            }
        }

        val shutdownHook = Thread({ finalizeTrace() }, "fridascope-cli-sigint")
        Runtime.getRuntime().addShutdownHook(shutdownHook)

        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        val collectorJob = scope.launch {
            engine.state.collect { snapshot ->
                emitSnapshotDelta(snapshot)
                if (snapshot.sessionId != null &&
                    (snapshot.status == TraceStatus.STOPPED || snapshot.status == TraceStatus.ERROR)
                ) {
                    doneLatch.countDown()
                }
            }
        }

        try {
            val codeShareClient = CodeShareClient()
            val resolvedCodeShare = codeShareSlugs.map { raw ->
                codeShareClient.fetchProject(raw).getOrElse { err ->
                    throw IllegalArgumentException("Failed to load CodeShare script '$raw': ${err.message}")
                }
            }
            val startResult = engine.startTrace(
                packageName = targetPackage,
                attachMode = attachMode,
                profiles = profiles,
                address = address,
                avoidRootDetection = avoidRootDetection,
                captureNetworkBodies = captureNetworkBodies,
                codeShareScripts = resolvedCodeShare,
            )
            if (startResult.isFailure) {
                val cause = startResult.exceptionOrNull()
                errLine("Failed to start trace for $targetPackage: ${cause?.message ?: "unknown error"}")
                runCatching { forwardHandle?.close() }
                return 1
            }

            val sessionId = startResult.getOrThrow()
            val snap = engine.state.value
            if (!quiet) {
                val targetDesc = resolvedSerial?.let { "device=$it ($address)" } ?: address
                errLine(
                    "Tracing $targetPackage (pid=${snap.pid ?: "?"}, session=$sessionId, " +
                        "mode=${attachMode.name.lowercase(Locale.US)}, profiles=${profiles.joinToString(",") { it.id }}, " +
                        "avoid_root_detection=$avoidRootDetection, $targetDesc). " +
                        "Press Ctrl+C to stop."
                )
            }

            if (durationSeconds != null) {
                doneLatch.await(durationSeconds, TimeUnit.SECONDS)
            } else {
                doneLatch.await()
            }

            finalizeTrace()
            return if (finalReportJson != null) 0 else 1
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            finalizeTrace()
            return 0
        } finally {
            runCatching { collectorJob.cancel() }
            runCatching { scope.cancel() }
            runCatching { Runtime.getRuntime().removeShutdownHook(shutdownHook) }
            runCatching { forwardHandle?.close() }
        }
    }

    private fun runSessions(args: List<String>): Int {
        var sessionsDir = defaultSessionsDir
        var showSessionId: String? = null
        var pullSessionId: String? = null
        var deviceSerial: String? = null
        var outFile: File? = null
        var jsonOut = false

        var i = 0
        while (i < args.size) {
            when (val arg = args[i]) {
                "--sessions-dir" -> {
                    sessionsDir = File(nextValue(args, i, arg))
                    i += 2
                }
                "--show" -> {
                    showSessionId = nextValue(args, i, arg).trim()
                    i += 2
                }
                "--pull" -> {
                    pullSessionId = nextValue(args, i, arg).trim()
                    i += 2
                }
                "--device" -> {
                    deviceSerial = nextValue(args, i, arg)
                    i += 2
                }
                "--out" -> {
                    outFile = File(nextValue(args, i, arg))
                    i += 2
                }
                "--json" -> {
                    jsonOut = true
                    i += 1
                }
                "-h", "--help" -> {
                    outLine(
                        "Usage: fridascope-cli sessions [--sessions-dir <dir>] [--show <session_id>] " +
                            "[--pull <session_id> --device <serial> --out <file>] [--json]"
                    )
                    return 0
                }
                else -> throw CliUsageException("Unknown option for 'sessions': $arg")
            }
        }

        val store = SessionStore(sessionsDir)

        if (pullSessionId != null) {
            AdbClient.validateSessionId(pullSessionId)
            val device = adbClient.resolveDevice(deviceSerial)
            val target = outFile ?: store.sessionFile(pullSessionId)
            val saved = adbClient.pullStandaloneSession(device.serial, pullSessionId, target)
            outLine("Pulled standalone session $pullSessionId from ${device.serial} to ${saved.absolutePath}")
            return 0
        }

        if (showSessionId != null) {
            AdbClient.validateSessionId(showSessionId)
            val report = store.loadSession(showSessionId)
            if (report == null) {
                errLine("Session '$showSessionId' not found in ${sessionsDir.absolutePath}")
                return 1
            }
            outLine(json.encodeToString(report))
            return 0
        }

        val sessions = store.listSessions()
        if (jsonOut) {
            val items = sessions.map { meta ->
                SessionListItem(
                    sessionId = meta.sessionId,
                    packageName = meta.packageName,
                    startedAt = meta.startedAt,
                    stoppedAt = meta.stoppedAt,
                    mode = meta.mode,
                    profiles = meta.profiles,
                    eventCount = meta.eventCount,
                    detectionCount = meta.detectionCount,
                    droppedEvents = meta.droppedEvents,
                    avoidRootDetection = meta.avoidRootDetection,
                )
            }
            outLine(json.encodeToString(SessionsResponse(items)))
            return 0
        }

        if (sessions.isEmpty()) {
            outLine("No saved sessions in ${sessionsDir.absolutePath}.")
            return 0
        }
        outLine(
            String.format(
                Locale.US,
                "%-38s %-30s %-11s %-8s %-6s %s",
                "SESSION_ID",
                "PACKAGE",
                "MODE",
                "EVENTS",
                "DET",
                "STARTED_AT",
            )
        )
        for (s in sessions) {
            outLine(
                String.format(
                    Locale.US,
                    "%-38s %-30s %-11s %-8d %-6d %s",
                    s.sessionId,
                    s.packageName,
                    s.mode,
                    s.eventCount,
                    s.detectionCount,
                    s.startedAt,
                )
            )
        }
        return 0
    }

    private fun runServe(args: List<String>): Int {
        var host = LocalControlServer.DEFAULT_HOST
        var port = LocalControlServer.DEFAULT_PORT
        var deviceSerial: String? = null
        var sessionsDir = defaultSessionsDir
        var fridaPort = AdbClient.DEFAULT_FRIDA_PORT
        var directLoopback = false

        var i = 0
        while (i < args.size) {
            when (val arg = args[i]) {
                "--host" -> {
                    host = nextValue(args, i, arg)
                    i += 2
                }
                "--port" -> {
                    port = parsePort(nextValue(args, i, arg), "--port")
                    i += 2
                }
                "--device" -> {
                    deviceSerial = nextValue(args, i, arg)
                    i += 2
                }
                "--sessions-dir" -> {
                    sessionsDir = File(nextValue(args, i, arg))
                    i += 2
                }
                "--frida-port" -> {
                    fridaPort = parsePort(nextValue(args, i, arg), "--frida-port")
                    i += 2
                }
                "--direct-loopback" -> {
                    directLoopback = true
                    i += 1
                }
                "-h", "--help" -> {
                    outLine(
                        "Usage: fridascope-cli serve [--host 127.0.0.1] [--port 27045] [--device <serial>] " +
                            "[--sessions-dir <dir>] [--frida-port 27042] [--direct-loopback]"
                    )
                    return 0
                }
                else -> throw CliUsageException("Unknown option for 'serve': $arg")
            }
        }

        // Validate loopback host immediately before creating engine/server.
        LocalControlServer.validateLoopbackHost(host)

        val store = SessionStore(sessionsDir)
        val payloadStore = InMemoryPayloadStore()
        val codeShareStore = CodeShareStore(File(sessionsDir.parentFile ?: sessionsDir, "codeshare"))
        val localCaStore = LocalCaStore(File(sessionsDir.parentFile ?: sessionsDir, "ssl"))
        val engineLogger = EngineLogger { level, tag, msg ->
            errLine("[$level][$tag] $msg")
        }
        val mode = if (directLoopback) "standalone" else "pc"
        val engine = TraceEngine(
            transport = transportFactory(),
            logger = engineLogger,
            mode = mode,
            sessionStore = store,
            payloadStore = payloadStore,
        )

        val server = LocalControlServer(
            engine = engine,
            adbClient = if (directLoopback) null else adbClient,
            host = host,
            port = port,
            defaultDeviceSerial = deviceSerial,
            fridaPort = fridaPort,
            directLoopback = directLoopback,
            mode = mode,
            codeShareStore = codeShareStore,
            localCaStore = localCaStore,
        )

        val stopLatch = CountDownLatch(1)
        val shutdownHook = Thread({
            runCatching { server.stop(0) }
            stopLatch.countDown()
        }, "fridascope-serve-sigint")
        Runtime.getRuntime().addShutdownHook(shutdownHook)

        try {
            server.start()
            outLine(
                "FridaScope local control server listening on ${server.baseUrl} " +
                    "(mode=$mode, frida_port=$fridaPort, sessions_dir=${sessionsDir.absolutePath})"
            )
            stopLatch.await()
            return 0
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            return 0
        } finally {
            runCatching { server.stop(0) }
            runCatching { Runtime.getRuntime().removeShutdownHook(shutdownHook) }
        }
    }

    private fun runParity(args: List<String>): Int {
        var standaloneFile: File? = null
        var pcFile: File? = null
        var strictOrder = true
        var strictCounts = true
        var jsonOut = false

        var i = 0
        while (i < args.size) {
            when (val arg = args[i]) {
                "--standalone" -> {
                    standaloneFile = File(nextValue(args, i, arg))
                    i += 2
                }
                "--pc" -> {
                    pcFile = File(nextValue(args, i, arg))
                    i += 2
                }
                "--relaxed" -> {
                    strictOrder = false
                    strictCounts = false
                    i += 1
                }
                "--json" -> {
                    jsonOut = true
                    i += 1
                }
                "-h", "--help" -> {
                    outLine("Usage: fridascope-cli parity --standalone <file.json> --pc <file.json> [--relaxed] [--json]")
                    return 0
                }
                else -> throw CliUsageException("Unknown option for 'parity': $arg")
            }
        }

        val sFile = standaloneFile ?: throw CliUsageException("Missing required option --standalone <file.json>")
        val pFile = pcFile ?: throw CliUsageException("Missing required option --pc <file.json>")
        require(sFile.isFile) { "Standalone report file not found: ${sFile.absolutePath}" }
        require(pFile.isFile) { "PC report file not found: ${pFile.absolutePath}" }

        val result = ReportParityChecker.compare(
            standaloneJson = sFile.readText(Charsets.UTF_8),
            pcJson = pFile.readText(Charsets.UTF_8),
            options = ParityOptions(
                strictEventOrder = strictOrder,
                strictEventCounts = strictCounts,
                strictDetections = true,
            ),
        )
        if (jsonOut) {
            outLine(json.encodeToString(result))
        } else if (result.equivalent) {
            outLine(
                "PARITY OK: standalone(${result.standaloneMode}, ${result.standaloneEventRows} rows) == " +
                    "pc(${result.pcMode}, ${result.pcEventRows} rows)"
            )
        } else {
            outLine("PARITY DIFF (${result.differences.size} differences):")
            for (diff in result.differences) {
                outLine("  - $diff")
            }
        }
        return if (result.equivalent) 0 else 1
    }

    private fun parseProfilesStrict(rawCsv: String): Set<HookProfile> {
        val trimmed = rawCsv.trim()
        if (trimmed.isEmpty() || trimmed.equals("all", ignoreCase = true)) {
            return HookProfile.ALL
        }
        val tokens = trimmed.split(',').map { it.trim().lowercase(Locale.US) }.filter { it.isNotEmpty() }
        if (tokens.isEmpty()) return HookProfile.ALL

        val result = LinkedHashSet<HookProfile>()
        for (token in tokens) {
            when (token) {
                "all" -> return HookProfile.ALL
                "basic" -> result.addAll(HookProfile.BASIC)
                else -> {
                    val profile = HookProfile.fromId(token)
                        ?: throw CliUsageException(
                            "Unknown profile '$token'. Valid profiles: ${HookProfile.entries.joinToString(", ") { it.id }}"
                        )
                    result.add(profile)
                }
            }
        }
        return result
    }

    private fun formatLiveEvent(event: TraceEvent): String {
        val argsText = if (event.args.isEmpty()) {
            ""
        } else {
            event.args.entries.joinToString(" ") { (k, v) -> "$k=$v" }
        }
        val countSuffix = if (event.count > 1) " (x${event.count})" else ""
        return String.format(
            Locale.US,
            "[%7.3fs] [%-9s] %s %s%s",
            event.t,
            event.category,
            event.api,
            argsText,
            countSuffix,
        ).trimEnd()
    }

    private fun formatLiveDetection(detection: DetectionRecord): String {
        val detailSuffix = if (detection.detail.isNotBlank()) " — ${detection.detail}" else ""
        return String.format(
            Locale.US,
            "[%7.3fs] [DETECTION] %s: %s%s",
            detection.t,
            detection.kind,
            detection.signal,
            detailSuffix,
        )
    }

    private fun nextValue(args: List<String>, index: Int, flag: String): String {
        if (index + 1 >= args.size) {
            throw CliUsageException("Option '$flag' requires a value")
        }
        return args[index + 1]
    }

    private fun parsePort(raw: String, flag: String): Int {
        val port = raw.trim().toIntOrNull()
            ?: throw CliUsageException("Invalid $flag '$raw': expected integer port 1..65535")
        AdbClient.validatePort(port, flag)
        return port
    }

    private fun outLine(line: String) {
        out.println(line)
    }

    private fun errLine(line: String) {
        err.println(line)
    }

    private fun printUsage() {
        outLine(
            """
            FridaScope PC CLI — Authorized Android Runtime Tracer (Loopback USB/ADB)

            Usage:
              fridascope-cli devices [--json]
              fridascope-cli apps [--device <serial>] [--user|--system|--all] [--running] [--port <localPort>] [--json]
              fridascope-cli profiles [--json]
              fridascope-cli trace --package <pkg> [--device <serial>] [--mode spawn|attach]
                                   [--profiles network,file,...] [--avoid-root-detection|--no-avoid-root-detection]
                                   [--duration <sec>] [--out <file.json>] [--sessions-dir <dir>]
                                   [--port <localPort>] [--direct-loopback] [--quiet]
              fridascope-cli sessions [--sessions-dir <dir>] [--show <session_id>]
                                      [--pull <session_id> --device <serial> --out <file>] [--json]
              fridascope-cli serve [--host 127.0.0.1] [--port 27045] [--device <serial>]
                                   [--sessions-dir <dir>] [--frida-port 27042] [--direct-loopback]
              fridascope-cli parity --standalone <file.json> --pc <file.json> [--relaxed] [--json]
            """.trimIndent()
        )
    }
}

private class CliUsageException(message: String) : RuntimeException(message)
