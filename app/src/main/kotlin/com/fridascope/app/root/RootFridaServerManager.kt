package com.fridascope.app.root

import com.fridascope.engine.TraceEngine
import com.fridascope.engine.text.EngineLogger
import com.fridascope.engine.text.TextBounds
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import java.io.BufferedReader
import java.io.InputStreamReader
import java.util.concurrent.TimeUnit

enum class ServerHealthKind {
    RUNNING_LOOPBACK,
    STOPPED,
    ROOT_DENIED,
    BINARY_MISSING,
    VERSION_MISMATCH,
    PORT_CONFLICT,
    NON_LOOPBACK_BINDING,
    ERROR,
}

data class ServerDiagnostics(
    val kind: ServerHealthKind,
    val headline: String,
    val detail: String,
    val serverVersion: String? = null,
    val engineVersion: String? = null,
    val runningPid: Int? = null,
    val canStart: Boolean = false,
    val canStop: Boolean = false,
)

data class ShellCommandResult(
    val exitCode: Int,
    val stdout: String,
    val stderr: String,
    val timedOut: Boolean = false,
)

data class ServerProbeSnapshot(
    val rootGranted: Boolean,
    val rootError: String? = null,
    val binaryExists: Boolean = false,
    val binaryExecutable: Boolean = false,
    val serverVersion: String? = null,
    val engineVersion: String? = null,
    val ssOutput: String = "",
    val pgrepOutput: String = "",
    val pingSucceeded: Boolean = false,
    val pingMessage: String? = null,
    val port: Int = RootFridaServerManager.FRIDA_PORT,
)

/**
 * Read-only root diagnostic inspector and explicit loopback-only (`127.0.0.1:27042`)
 * start/stop controller for `/data/local/tmp/frida-server`.
 *
 * Never binds `frida-server` to non-loopback interfaces and never hooks, cloaks, or
 * modifies target app root/Frida detection checks.
 */
class RootFridaServerManager(
    private val engine: TraceEngine,
    private val logger: EngineLogger,
    private val commandTimeoutMs: Long = DEFAULT_TIMEOUT_MS,
) {
    companion object {
        const val FRIDA_SERVER_PATH = "/data/local/tmp/frida-server"
        const val LOOPBACK_BIND_ADDRESS = "127.0.0.1:27042"
        const val FRIDA_PORT = 27042
        const val DEFAULT_TIMEOUT_MS = 6_000L

        internal const val PGREP_FRIDA_CMD =
            "pgrep -x frida-server || pgrep -f '[/]data/local/tmp/frida-server' || true"
        internal const val PKILL_FRIDA_CMD =
            "pkill -x frida-server || pkill -f '[/]data/local/tmp/frida-server' || true"

        private const val TAG = "RootFridaServerMgr"
        private const val SS_MARKER = "__FRIDASCOPE_SS__"
        private const val PGREP_MARKER = "__FRIDASCOPE_PGREP__"

        private val VERSION_TOKEN_REGEX = Regex("""\d+\.\d+\.\d+(?:-[A-Za-z0-9._-]+)?""")
        private val SS_USERS_REGEX = Regex("""users:\(\("([^"]+)"\s*,\s*pid=(\d+)""")
        private val NETSTAT_PROC_REGEX = Regex("""(\d+)/([^\s]+)""")
        private val PORT_TOKEN_REGEX = Regex("""^(\S+):27042$""")

        private val LOOPBACK_HOSTS = setOf(
            "127.0.0.1",
            "[::1]",
            "::1",
            "[::ffff:127.0.0.1]",
            "::ffff:127.0.0.1",
            "localhost",
        )

        /**
         * Pure-Kotlin diagnostic classifier for deterministic JVM unit testing across
         * all server health states.
         */
        fun classifyDiagnostics(probe: ServerProbeSnapshot): ServerDiagnostics {
            val targetPort = probe.port.coerceIn(1, 65535)
            val bindAddress = "127.0.0.1:$targetPort"
            val normEngineVer = normalizeVersion(probe.engineVersion)
            val normServerVer = normalizeVersion(probe.serverVersion)
            val fridaPids = parsePgrepPids(probe.pgrepOutput)
            val primaryFridaPid = fridaPids.firstOrNull()

            if (!probe.rootGranted) {
                val baseGuide = "Grant root access to FridaScope in KernelSU / Magisk."
                val detail = if (!probe.rootError.isNullOrBlank()) {
                    "$baseGuide (${TextBounds.truncate(probe.rootError, 140)})"
                } else {
                    baseGuide
                }
                return ServerDiagnostics(
                    kind = ServerHealthKind.ROOT_DENIED,
                    headline = "Root access denied",
                    detail = detail,
                    serverVersion = normServerVer,
                    engineVersion = normEngineVer,
                    canStart = false,
                    canStop = false,
                )
            }

            if (!probe.binaryExists) {
                val verHint = normEngineVer ?: "matching engine"
                return ServerDiagnostics(
                    kind = ServerHealthKind.BINARY_MISSING,
                    headline = "frida-server binary missing",
                    detail = "Install arm64 frida-server ($verHint) at $FRIDA_SERVER_PATH and chmod 755.",
                    engineVersion = normEngineVer,
                    canStart = false,
                    canStop = false,
                )
            }

            if (!probe.binaryExecutable) {
                return ServerDiagnostics(
                    kind = ServerHealthKind.BINARY_MISSING,
                    headline = "frida-server not executable",
                    detail = "$FRIDA_SERVER_PATH exists without execute permission. Tap Start to chmod 755 and launch on $bindAddress.",
                    engineVersion = normEngineVer,
                    canStart = true,
                    canStop = false,
                )
            }

            if (normServerVer != null && normEngineVer != null && normServerVer != normEngineVer) {
                return ServerDiagnostics(
                    kind = ServerHealthKind.VERSION_MISMATCH,
                    headline = "Version mismatch ($normServerVer vs $normEngineVer)",
                    detail = "frida-server $normServerVer does not match embedded frida-core $normEngineVer. Replace $FRIDA_SERVER_PATH with $normEngineVer.",
                    serverVersion = normServerVer,
                    engineVersion = normEngineVer,
                    runningPid = primaryFridaPid,
                    canStart = false,
                    canStop = primaryFridaPid != null,
                )
            }

            val listeners = parsePortListeners(probe.ssOutput, targetPort)
            val foreignListener = listeners.firstOrNull { !isFridaOwned(it, fridaPids) }
            if (foreignListener != null) {
                val ownerLabel = buildString {
                    append(foreignListener.processName ?: "unknown process")
                    foreignListener.pid?.let { append(" (PID $it)") }
                }
                return ServerDiagnostics(
                    kind = ServerHealthKind.PORT_CONFLICT,
                    headline = "Port $targetPort conflict",
                    detail = "Another process $ownerLabel owns ${foreignListener.localAddress}. Stop it before launching frida-server.",
                    serverVersion = normServerVer,
                    engineVersion = normEngineVer,
                    runningPid = foreignListener.pid,
                    canStart = false,
                    canStop = false,
                )
            }

            val nonLoopbackListener = listeners.firstOrNull { !it.isLoopback }
            if (nonLoopbackListener != null) {
                val exposedPid = nonLoopbackListener.pid ?: primaryFridaPid
                return ServerDiagnostics(
                    kind = ServerHealthKind.NON_LOOPBACK_BINDING,
                    headline = "Exposed beyond 127.0.0.1",
                    detail = "frida-server is exposed beyond 127.0.0.1 (${nonLoopbackListener.localAddress}); stop and restart on loopback.",
                    serverVersion = normServerVer,
                    engineVersion = normEngineVer,
                    runningPid = exposedPid,
                    canStart = false,
                    canStop = true,
                )
            }

            val loopbackListener = listeners.firstOrNull { it.isLoopback }
            val resolvedPid = loopbackListener?.pid ?: primaryFridaPid

            if ((loopbackListener != null || primaryFridaPid != null) && probe.pingSucceeded) {
                val detail = buildString {
                    append("frida-server ${normServerVer ?: normEngineVer ?: "ready"}")
                    resolvedPid?.let { append(" · PID $it") }
                    probe.pingMessage?.takeIf { it.isNotBlank() }?.let {
                        append(" · ${TextBounds.truncate(it, 96)}")
                    }
                }
                return ServerDiagnostics(
                    kind = ServerHealthKind.RUNNING_LOOPBACK,
                    headline = "Running on $bindAddress",
                    detail = detail,
                    serverVersion = normServerVer,
                    engineVersion = normEngineVer,
                    runningPid = resolvedPid,
                    canStart = false,
                    canStop = true,
                )
            }

            if (loopbackListener != null || primaryFridaPid != null) {
                val errSuffix = probe.pingMessage?.takeIf { it.isNotBlank() }?.let {
                    ": ${TextBounds.truncate(it, 120)}"
                }.orEmpty()
                return ServerDiagnostics(
                    kind = ServerHealthKind.ERROR,
                    headline = "Loopback ping failed",
                    detail = "frida-server is running${resolvedPid?.let { " (PID $it)" }.orEmpty()} but $bindAddress did not respond$errSuffix. Check SELinux or restart.",
                    serverVersion = normServerVer,
                    engineVersion = normEngineVer,
                    runningPid = resolvedPid,
                    canStart = false,
                    canStop = true,
                )
            }

            return ServerDiagnostics(
                kind = ServerHealthKind.STOPPED,
                headline = "frida-server stopped",
                detail = "Ready to launch frida-server ${normServerVer ?: ""} strictly on $bindAddress.".replace("  ", " "),
                serverVersion = normServerVer,
                engineVersion = normEngineVer,
                runningPid = null,
                canStart = true,
                canStop = false,
            )
        }

        internal fun normalizeVersion(raw: String?): String? {
            if (raw.isNullOrBlank()) return null
            val trimmed = raw.trim()
            return VERSION_TOKEN_REGEX.find(trimmed)?.value ?: trimmed.lineSequence().firstOrNull()?.trim()?.takeIf { it.isNotEmpty() }
        }

        internal fun parsePgrepPids(output: String): List<Int> =
            output.lineSequence()
                .map { it.trim() }
                .mapNotNull { it.toIntOrNull() }
                .filter { it > 0 }
                .distinct()
                .toList()

        internal data class PortListener(
            val localAddress: String,
            val host: String,
            val isLoopback: Boolean,
            val processName: String?,
            val pid: Int?,
        )

        internal fun parsePortListeners(
            ssOutput: String,
            targetPort: Int = FRIDA_PORT,
        ): List<PortListener> {
            val portRegex = if (targetPort == FRIDA_PORT) PORT_TOKEN_REGEX else Regex("""^(\S+):$targetPort$""")
            val result = mutableListOf<PortListener>()
            for (rawLine in ssOutput.lineSequence()) {
                val line = rawLine.trim()
                if (line.isEmpty() || !line.contains(":$targetPort")) continue

                val tokens = line.split(Regex("\\s+"))
                val localToken = tokens.firstOrNull { token ->
                    val match = portRegex.matchEntire(token)
                    match != null && !token.endsWith(":*")
                } ?: continue

                val host = portRegex.matchEntire(localToken)?.groupValues?.getOrNull(1) ?: continue
                val isLoopback = host.lowercase() in LOOPBACK_HOSTS

                val ssMatch = SS_USERS_REGEX.find(line)
                val netstatMatch = if (ssMatch == null) NETSTAT_PROC_REGEX.find(line) else null

                val procName = when {
                    ssMatch != null -> ssMatch.groupValues[1]
                    netstatMatch != null -> netstatMatch.groupValues[2]
                    else -> null
                }
                val pid = when {
                    ssMatch != null -> ssMatch.groupValues[2].toIntOrNull()
                    netstatMatch != null -> netstatMatch.groupValues[1].toIntOrNull()
                    else -> null
                }

                result += PortListener(
                    localAddress = localToken,
                    host = host,
                    isLoopback = isLoopback,
                    processName = procName,
                    pid = pid,
                )
            }
            return result
        }

        private fun isFridaOwned(listener: PortListener, fridaPids: List<Int>): Boolean {
            if (listener.processName != null) {
                return listener.processName.contains("frida-server", ignoreCase = true) ||
                    (listener.pid != null && listener.pid in fridaPids)
            }
            if (listener.pid != null) {
                return listener.pid in fridaPids
            }
            // If `ss` omitted process metadata, treat listener as frida-owned only when frida-server PID is running.
            return fridaPids.isNotEmpty()
        }
    }

    suspend fun diagnose(port: Int = FRIDA_PORT): ServerDiagnostics = withContext(Dispatchers.IO) {
        val targetPort = port.coerceIn(1, 65535)
        val bindAddress = "127.0.0.1:$targetPort"
        val engineVersion = engine.fridaVersion().getOrNull()?.trim()

        val idResult = runRootCommand("id")
        val rootGranted = !idResult.timedOut &&
            idResult.exitCode == 0 &&
            idResult.stdout.contains("uid=0")

        if (!rootGranted) {
            val rootErr = when {
                idResult.timedOut -> "su prompt timed out after ${commandTimeoutMs / 1000}s"
                idResult.stderr.isNotBlank() -> idResult.stderr.trim()
                idResult.stdout.isNotBlank() -> idResult.stdout.trim()
                else -> "su exited with code ${idResult.exitCode}"
            }
            return@withContext classifyDiagnostics(
                ServerProbeSnapshot(
                    rootGranted = false,
                    rootError = rootErr,
                    engineVersion = engineVersion,
                    port = targetPort,
                )
            )
        }

        val binCheck = runRootCommand(
            "if [ ! -f $FRIDA_SERVER_PATH ]; then echo MISSING; " +
                "elif [ ! -x $FRIDA_SERVER_PATH ]; then echo NOT_EXEC; " +
                "else echo EXEC; $FRIDA_SERVER_PATH --version 2>&1; fi"
        )
        if (binCheck.timedOut) {
            return@withContext ServerDiagnostics(
                kind = ServerHealthKind.ERROR,
                headline = "Diagnostic timed out",
                detail = "Root inspection of $FRIDA_SERVER_PATH timed out after ${commandTimeoutMs / 1000}s.",
                engineVersion = normalizeVersion(engineVersion),
                canStart = false,
                canStop = false,
            )
        }

        val binLines = binCheck.stdout.lines().map { it.trim() }.filter { it.isNotEmpty() }
        val binStatus = binLines.firstOrNull().orEmpty()
        val binaryExists = binStatus == "EXEC" || binStatus == "NOT_EXEC"
        val binaryExecutable = binStatus == "EXEC"
        val serverVersion = if (binaryExecutable) binLines.drop(1).firstOrNull() else null

        val procCheck = runRootCommand(
            "echo $SS_MARKER; (ss -ltnp 2>/dev/null || netstat -ltnp 2>/dev/null) | grep $targetPort || true; " +
                "echo $PGREP_MARKER; $PGREP_FRIDA_CMD"
        )
        val (ssOut, pgrepOut) = splitProbeSections(procCheck.stdout)

        val pingResult = engine.pingServer(bindAddress)
        val pingSucceeded = pingResult.isSuccess
        val pingMsg = pingResult.fold(
            onSuccess = { it },
            onFailure = { it.message ?: it.javaClass.simpleName },
        )

        classifyDiagnostics(
            ServerProbeSnapshot(
                rootGranted = true,
                binaryExists = binaryExists,
                binaryExecutable = binaryExecutable,
                serverVersion = serverVersion,
                engineVersion = engineVersion,
                ssOutput = ssOut,
                pgrepOutput = pgrepOut,
                pingSucceeded = pingSucceeded,
                pingMessage = pingMsg,
                port = targetPort,
            )
        )
    }

    suspend fun startLoopbackServer(port: Int = FRIDA_PORT): ServerDiagnostics = withContext(Dispatchers.IO) {
        val targetPort = port.coerceIn(1, 65535)
        val bindAddress = "127.0.0.1:$targetPort"
        logger.info(TAG, "Starting frida-server strictly on $bindAddress")
        val launchCmd = "chmod 755 $FRIDA_SERVER_PATH && " +
            "nohup $FRIDA_SERVER_PATH -l $bindAddress -D </dev/null >/dev/null 2>&1 &"
        val launchResult = runRootCommand(launchCmd)
        if (launchResult.timedOut) {
            logger.warn(TAG, "frida-server start command timed out")
        } else if (launchResult.exitCode != 0) {
            val safeErr = TextBounds.truncate(launchResult.stderr.ifBlank { launchResult.stdout }, 160)
            logger.warn(TAG, "frida-server start exited ${launchResult.exitCode}: $safeErr")
        }

        // Wait briefly for loopback socket readiness before running full diagnostics.
        repeat(8) {
            delay(300L)
            if (engine.pingServer(bindAddress).isSuccess) {
                return@withContext diagnose(targetPort)
            }
        }
        diagnose(targetPort)
    }

    suspend fun stopServer(port: Int = FRIDA_PORT): ServerDiagnostics = withContext(Dispatchers.IO) {
        logger.info(TAG, "Stopping frida-server via pkill")
        val stopResult = runRootCommand(PKILL_FRIDA_CMD)
        if (stopResult.timedOut) {
            logger.warn(TAG, "frida-server stop command timed out")
        }
        delay(450L)
        diagnose(port)
    }

    private fun splitProbeSections(output: String): Pair<String, String> {
        val ssIdx = output.indexOf(SS_MARKER)
        val pgrepIdx = output.indexOf(PGREP_MARKER)
        if (ssIdx < 0 || pgrepIdx < 0 || pgrepIdx < ssIdx) {
            return "" to ""
        }
        val ssPart = output.substring(ssIdx + SS_MARKER.length, pgrepIdx).trim()
        val pgrepPart = output.substring(pgrepIdx + PGREP_MARKER.length).trim()
        return ssPart to pgrepPart
    }

    private fun runRootCommand(command: String): ShellCommandResult {
        var process: Process? = null
        return try {
            process = ProcessBuilder("su", "-c", command).start()
            val stdoutBuf = StringBuilder()
            val stderrBuf = StringBuilder()

            val stdoutReader = Thread {
                runCatching {
                    BufferedReader(InputStreamReader(process.inputStream, Charsets.UTF_8)).use { reader ->
                        val chars = CharArray(1024)
                        while (stdoutBuf.length < 16_384) {
                            val read = reader.read(chars)
                            if (read <= 0) break
                            stdoutBuf.append(chars, 0, read)
                        }
                    }
                }
            }.apply {
                isDaemon = true
                start()
            }

            val stderrReader = Thread {
                runCatching {
                    BufferedReader(InputStreamReader(process.errorStream, Charsets.UTF_8)).use { reader ->
                        val chars = CharArray(1024)
                        while (stderrBuf.length < 8_192) {
                            val read = reader.read(chars)
                            if (read <= 0) break
                            stderrBuf.append(chars, 0, read)
                        }
                    }
                }
            }.apply {
                isDaemon = true
                start()
            }

            val finished = process.waitFor(commandTimeoutMs, TimeUnit.MILLISECONDS)
            if (!finished) {
                process.destroyForcibly()
                runCatching { process.waitFor(500, TimeUnit.MILLISECONDS) }
                stdoutReader.join(250)
                stderrReader.join(250)
                return ShellCommandResult(
                    exitCode = -1,
                    stdout = stdoutBuf.toString(),
                    stderr = stderrBuf.toString().ifBlank { "Command timed out after ${commandTimeoutMs}ms" },
                    timedOut = true,
                )
            }

            stdoutReader.join(500)
            stderrReader.join(500)
            ShellCommandResult(
                exitCode = process.exitValue(),
                stdout = stdoutBuf.toString(),
                stderr = stderrBuf.toString(),
                timedOut = false,
            )
        } catch (err: Throwable) {
            process?.destroyForcibly()
            ShellCommandResult(
                exitCode = -1,
                stdout = "",
                stderr = TextBounds.truncate(err.message ?: err.javaClass.simpleName, 160),
                timedOut = false,
            )
        }
    }
}
