package com.fridascope.pccli.adb

import com.fridascope.engine.TraceEngine
import com.fridascope.engine.model.DetectionRecord
import com.fridascope.engine.model.RunningProcessInfo
import com.fridascope.engine.model.SessionReport
import com.fridascope.engine.model.SessionSummary
import com.fridascope.engine.model.TraceEvent
import com.fridascope.engine.redaction.SecretRedactor
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileOutputStream
import java.io.InputStream
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.util.Locale
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

data class CommandResult(
    val exitCode: Int,
    val stdout: String,
    val stderr: String,
)

interface CommandRunner {
    fun run(args: List<String>, timeoutMs: Long = DEFAULT_TIMEOUT_MS): CommandResult

    companion object {
        const val DEFAULT_TIMEOUT_MS: Long = 15_000L
    }
}

class ProcessCommandRunner : CommandRunner {
    override fun run(args: List<String>, timeoutMs: Long): CommandResult {
        require(args.isNotEmpty()) { "Command args must not be empty" }
        val process = try {
            ProcessBuilder(args).start()
        } catch (err: Exception) {
            throw AdbException("Failed to execute '${args.first()}': ${err.message ?: err.javaClass.simpleName}", err)
        }

        val stdoutBuf = ByteArrayOutputStream()
        val stderrBuf = ByteArrayOutputStream()

        val stdoutThread = drainAsync(process.inputStream, stdoutBuf, "fridascope-adb-stdout")
        val stderrThread = drainAsync(process.errorStream, stderrBuf, "fridascope-adb-stderr")

        val finished = process.waitFor(timeoutMs, TimeUnit.MILLISECONDS)
        if (!finished) {
            process.destroyForcibly()
            stdoutThread.join(500)
            stderrThread.join(500)
            throw AdbException("ADB command timed out after ${timeoutMs}ms: ${args.joinToString(" ")}")
        }

        stdoutThread.join(2_000)
        stderrThread.join(2_000)

        return CommandResult(
            exitCode = process.exitValue(),
            stdout = stdoutBuf.toString(Charsets.UTF_8),
            stderr = stderrBuf.toString(Charsets.UTF_8),
        )
    }

    private fun drainAsync(stream: InputStream, target: ByteArrayOutputStream, threadName: String): Thread {
        return Thread({
            runCatching {
                stream.use { input ->
                    val buffer = ByteArray(8192)
                    while (true) {
                        val read = input.read(buffer)
                        if (read < 0) break
                        target.write(buffer, 0, read)
                    }
                }
            }
        }, threadName).apply {
            isDaemon = true
            start()
        }
    }
}

class AdbException(
    message: String,
    cause: Throwable? = null,
) : RuntimeException(SecretRedactor.redactAndTruncate(message, maxLength = 512), cause)

@Serializable
data class AdbDevice(
    val serial: String,
    val state: String,
    val model: String? = null,
    val product: String? = null,
    val device: String? = null,
) {
    val isOnline: Boolean
        get() = state == "device"
}

@Serializable
data class FridaServerStatus(
    val running: Boolean,
    @SerialName("loopback_only")
    val loopbackOnly: Boolean,
    @SerialName("bind_address")
    val bindAddress: String? = null,
    val details: String = "",
)

enum class PackageFilter {
    USER,
    SYSTEM,
    ALL,
    ;

    companion object {
        fun parse(raw: String?): PackageFilter = when (raw?.trim()?.lowercase(Locale.US)) {
            null, "", "user" -> USER
            "system" -> SYSTEM
            "all" -> ALL
            else -> throw IllegalArgumentException("Invalid package filter '$raw': expected user, system, or all")
        }
    }
}

@Serializable
data class DeviceApp(
    @SerialName("package")
    val packageName: String,
    val system: Boolean,
    val running: Boolean = false,
    val pid: Int? = null,
)

class AdbForwardHandle(
    val serial: String,
    val localPort: Int,
    val remotePort: Int,
    private val onClose: () -> Unit,
) : AutoCloseable {
    private val closed = AtomicBoolean(false)

    val loopbackAddress: String
        get() = "127.0.0.1:$localPort"

    val isClosed: Boolean
        get() = closed.get()

    override fun close() {
        if (closed.compareAndSet(false, true)) {
            onClose()
        }
    }
}

class AdbClient(
    val adbPath: String = resolveAdbExecutable(),
    private val runner: CommandRunner = ProcessCommandRunner(),
) {
    companion object {
        const val DEFAULT_FRIDA_PORT: Int = 27042
        const val STANDALONE_APP_PACKAGE: String = "com.fridascope.app"
        private val VALID_SESSION_ID_REGEX = Regex("""^[A-Za-z0-9_-]{1,64}$""")
        private val VALID_SERIAL_REGEX = Regex("""^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}$""")
        private val WHITESPACE_REGEX = Regex("""\s+""")

        private val canonicalJson = Json {
            prettyPrint = true
            encodeDefaults = true
            ignoreUnknownKeys = true
        }

        fun resolveAdbExecutable(
            env: Map<String, String> = System.getenv(),
            isWindows: Boolean = System.getProperty("os.name", "").lowercase(Locale.US).contains("win"),
            fileExists: (File) -> Boolean = { it.isFile },
        ): String {
            val override = env["FRIDASCOPE_ADB"]?.trim()
            if (!override.isNullOrEmpty()) {
                return override
            }

            val binaryName = if (isWindows) "adb.exe" else "adb"
            val sdkRoots = listOfNotNull(
                env["ANDROID_HOME"]?.trim()?.takeIf { it.isNotEmpty() },
                env["ANDROID_SDK_ROOT"]?.trim()?.takeIf { it.isNotEmpty() },
            )
            for (sdkRoot in sdkRoots) {
                val candidate = File(File(sdkRoot, "platform-tools"), binaryName)
                if (fileExists(candidate)) {
                    return candidate.path
                }
            }

            if (isWindows) {
                val defaultWindowsAdb = File("""C:\android\android-sdk\platform-tools\adb.exe""")
                if (fileExists(defaultWindowsAdb)) {
                    return defaultWindowsAdb.path
                }
            }

            return "adb"
        }

        fun validateSessionId(sessionId: String) {
            require(VALID_SESSION_ID_REGEX.matches(sessionId)) {
                "Invalid session_id '$sessionId': must match ^[A-Za-z0-9_-]{1,64}$"
            }
        }

        internal fun validatePort(port: Int, label: String = "port") {
            require(port in 1..65535) { "Invalid $label: $port (expected 1..65535)" }
        }

        internal fun validateSerial(serial: String) {
            require(VALID_SERIAL_REGEX.matches(serial.trim())) {
                "Invalid ADB device serial '$serial'"
            }
        }

        internal fun parseDevicesOutput(stdout: String): List<AdbDevice> {
            val devices = ArrayList<AdbDevice>()
            var pastHeader = false
            for (rawLine in stdout.lineSequence()) {
                val line = rawLine.trim()
                if (line.isEmpty()) continue
                if (line.startsWith("* daemon")) continue
                if (line.startsWith("List of devices attached")) {
                    pastHeader = true
                    continue
                }
                if (!pastHeader && line.startsWith("adb server")) continue

                val tokens = line.split(WHITESPACE_REGEX)
                if (tokens.size < 2) continue
                val serial = tokens[0]
                val state = tokens[1]
                var model: String? = null
                var product: String? = null
                var device: String? = null
                for (i in 2 until tokens.size) {
                    val token = tokens[i]
                    val sep = token.indexOf(':')
                    if (sep <= 0 || sep >= token.lastIndex) continue
                    val key = token.substring(0, sep)
                    val value = token.substring(sep + 1)
                    when (key) {
                        "model" -> model = value
                        "product" -> product = value
                        "device" -> device = value
                    }
                }
                devices.add(
                    AdbDevice(
                        serial = serial,
                        state = state,
                        model = model,
                        product = product,
                        device = device,
                    )
                )
            }
            return devices
        }

        internal fun parsePackagesOutput(stdout: String): List<String> {
            val packages = LinkedHashSet<String>()
            for (rawLine in stdout.lineSequence()) {
                val line = rawLine.trim()
                if (!line.startsWith("package:")) continue
                val pkg = line.removePrefix("package:").trim()
                if (pkg.isNotEmpty()) {
                    packages.add(pkg)
                }
            }
            return packages.sorted()
        }

        internal fun parseFridaServerSocketOutput(stdout: String, port: Int): FridaServerStatus {
            val localAddresses = LinkedHashSet<String>()
            val portSuffix = ":$port"
            for (rawLine in stdout.lineSequence()) {
                val line = rawLine.trim()
                if (line.isEmpty()) continue
                val tokens = line.split(WHITESPACE_REGEX)
                // Standard `ss -ltnp` output: State Recv-Q Send-Q LocalAddress:Port PeerAddress:Port Process
                val localAddr = tokens.getOrNull(3)?.takeIf { it.endsWith(portSuffix) }
                    ?: tokens.firstOrNull { it.endsWith(portSuffix) }
                if (localAddr != null) {
                    localAddresses.add(localAddr)
                }
            }

            if (localAddresses.isEmpty()) {
                return FridaServerStatus(
                    running = false,
                    loopbackOnly = false,
                    bindAddress = null,
                    details = "No listening socket found on port $port",
                )
            }

            val nonLoopback = localAddresses.filterNot { isLoopbackSocketAddress(it, port) }
            if (nonLoopback.isNotEmpty()) {
                return FridaServerStatus(
                    running = true,
                    loopbackOnly = false,
                    bindAddress = nonLoopback.first(),
                    details = SecretRedactor.redactAndTruncate(
                        "SECURITY VIOLATION: frida-server is bound to non-loopback address ${nonLoopback.joinToString(", ")}; restart with -l 127.0.0.1:$port",
                        maxLength = 256,
                    ),
                )
            }

            val bindAddr = localAddresses.first()
            return FridaServerStatus(
                running = true,
                loopbackOnly = true,
                bindAddress = bindAddr,
                details = "frida-server listening strictly on loopback $bindAddr",
            )
        }

        private fun isLoopbackSocketAddress(address: String, port: Int): Boolean {
            return address == "127.0.0.1:$port" ||
                address == "[::1]:$port" ||
                address == "::1:$port" ||
                address == "[::ffff:127.0.0.1]:$port" ||
                address == "::ffff:127.0.0.1:$port"
        }
    }

    fun listDevices(): List<AdbDevice> {
        val result = runner.run(listOf(adbPath, "devices", "-l"))
        if (result.exitCode != 0) {
            val detail = (result.stderr.ifBlank { result.stdout }).trim()
            throw AdbException("adb devices failed (exit ${result.exitCode}): $detail")
        }
        return parseDevicesOutput(result.stdout)
    }

    fun resolveDevice(requestedSerial: String?): AdbDevice {
        val devices = listDevices()
        val requested = requestedSerial?.trim()?.takeIf { it.isNotEmpty() }

        if (requested != null) {
            validateSerial(requested)
            val match = devices.firstOrNull { it.serial == requested }
                ?: throw AdbException(
                    buildString {
                        append("Requested ADB device '$requested' not found.")
                        if (devices.isEmpty()) {
                            append(" No devices are currently attached.")
                        } else {
                            append(" Connected: ")
                            append(devices.joinToString(", ") { "${it.serial} (${it.state})" })
                        }
                    }
                )
            if (!match.isOnline) {
                throw AdbException(
                    "ADB device '${match.serial}' is not ready (state=${match.state}). " +
                        "Unlock the device and accept USB debugging authorization."
                )
            }
            return match
        }

        val online = devices.filter { it.isOnline }
        return when {
            online.isEmpty() -> {
                val hint = if (devices.isEmpty()) {
                    "No Android devices connected via ADB. Connect a device over USB and enable USB debugging."
                } else {
                    "No online ADB devices found. Attached devices: " +
                        devices.joinToString(", ") { "${it.serial} (${it.state})" } +
                        ". Accept USB debugging authorization on the device."
                }
                throw AdbException(hint)
            }
            online.size > 1 -> {
                val list = online.joinToString(", ") { dev ->
                    val modelPart = dev.model?.let { " [$it]" } ?: ""
                    "${dev.serial}$modelPart"
                }
                throw AdbException(
                    "Multiple online ADB devices detected ($list). Specify one explicitly with --device <serial>."
                )
            }
            else -> online.single()
        }
    }

    fun checkFridaServerReady(serial: String, remotePort: Int = DEFAULT_FRIDA_PORT): FridaServerStatus {
        validateSerial(serial)
        validatePort(remotePort, "remotePort")
        val result = runner.run(
            listOf(
                adbPath,
                "-s",
                serial,
                "shell",
                "su -c '(ss -ltnp 2>/dev/null || netstat -ltnp 2>/dev/null) | grep :$remotePort'",
            ),
        )
        // Note: `grep` returns exit code 1 when no matching line is found; treat that as not running.
        if (result.exitCode != 0 && result.stdout.isBlank()) {
            val stderrTrim = result.stderr.trim()
            val detail = if (stderrTrim.isNotEmpty()) {
                SecretRedactor.redactAndTruncate("Unable to verify frida-server on port $remotePort: $stderrTrim", 256)
            } else {
                "frida-server is not listening on 127.0.0.1:$remotePort"
            }
            return FridaServerStatus(
                running = false,
                loopbackOnly = false,
                bindAddress = null,
                details = detail,
            )
        }
        return parseFridaServerSocketOutput(result.stdout, remotePort)
    }

    fun listInstalledApps(
        serial: String,
        filter: PackageFilter = PackageFilter.USER,
        runningProcesses: List<RunningProcessInfo> = emptyList(),
    ): List<DeviceApp> {
        validateSerial(serial)
        val pidByPackage = HashMap<String, Int>()
        for (proc in runningProcesses) {
            val id = proc.identifier?.trim()?.takeIf { it.isNotEmpty() }
            if (id != null && id !in pidByPackage) {
                pidByPackage[id] = proc.pid
            } else if (proc.name.isNotBlank() && proc.name !in pidByPackage) {
                pidByPackage[proc.name] = proc.pid
            }
        }

        val apps = ArrayList<DeviceApp>()
        when (filter) {
            PackageFilter.USER -> {
                val userPkgs = queryPackages(serial, "-3")
                for (pkg in userPkgs) {
                    val pid = pidByPackage[pkg]
                    apps.add(DeviceApp(packageName = pkg, system = false, running = pid != null, pid = pid))
                }
            }
            PackageFilter.SYSTEM -> {
                val sysPkgs = queryPackages(serial, "-s")
                for (pkg in sysPkgs) {
                    val pid = pidByPackage[pkg]
                    apps.add(DeviceApp(packageName = pkg, system = true, running = pid != null, pid = pid))
                }
            }
            PackageFilter.ALL -> {
                val userSet = queryPackages(serial, "-3").toSet()
                val sysSet = queryPackages(serial, "-s").toSet()
                val allPkgs = (userSet + sysSet).sorted()
                for (pkg in allPkgs) {
                    val pid = pidByPackage[pkg]
                    val isSystem = pkg in sysSet && pkg !in userSet
                    apps.add(DeviceApp(packageName = pkg, system = isSystem, running = pid != null, pid = pid))
                }
            }
        }
        return apps
    }

    fun listInstalledApps(
        serial: String,
        filter: PackageFilter,
        engine: TraceEngine,
        localPort: Int = DEFAULT_FRIDA_PORT,
        remotePort: Int = DEFAULT_FRIDA_PORT,
        requireFridaProcesses: Boolean = false,
    ): List<DeviceApp> {
        validateSerial(serial)
        validatePort(localPort, "localPort")
        validatePort(remotePort, "remotePort")

        val processes = try {
            forwardFridaPort(serial, localPort, remotePort).use { handle ->
                val result = engine.listRunningProcesses(handle.loopbackAddress)
                if (result.isFailure && requireFridaProcesses) {
                    throw result.exceptionOrNull() ?: AdbException("Failed to enumerate running processes")
                }
                result.getOrDefault(emptyList())
            }
        } catch (err: Exception) {
            if (requireFridaProcesses) {
                throw AdbException(
                    "Failed to enumerate running processes via frida-server on 127.0.0.1:$localPort: ${err.message}",
                    err,
                )
            }
            emptyList()
        }
        return listInstalledApps(serial = serial, filter = filter, runningProcesses = processes)
    }

    fun forwardFridaPort(
        serial: String,
        localPort: Int = DEFAULT_FRIDA_PORT,
        remotePort: Int = DEFAULT_FRIDA_PORT,
    ): AdbForwardHandle {
        validateSerial(serial)
        validatePort(localPort, "localPort")
        validatePort(remotePort, "remotePort")

        // Best-effort removal of any stale forward rule for tcp:$localPort before creating a new one.
        runCatching {
            runner.run(listOf(adbPath, "-s", serial, "forward", "--remove", "tcp:$localPort"))
        }

        val addResult = runner.run(
            listOf(adbPath, "-s", serial, "forward", "tcp:$localPort", "tcp:$remotePort"),
        )
        if (addResult.exitCode != 0) {
            val detail = (addResult.stderr.ifBlank { addResult.stdout }).trim()
            throw AdbException(
                "adb forward tcp:$localPort tcp:$remotePort failed on $serial (exit ${addResult.exitCode}): $detail"
            )
        }

        return AdbForwardHandle(
            serial = serial,
            localPort = localPort,
            remotePort = remotePort,
            onClose = {
                runCatching {
                    runner.run(listOf(adbPath, "-s", serial, "forward", "--remove", "tcp:$localPort"))
                }
            },
        )
    }

    fun pullStandaloneSession(serial: String, sessionId: String, destFile: File): File {
        validateSerial(serial)
        validateSessionId(sessionId)

        val remotePath = "files/sessions/$sessionId.json"
        val result = runner.run(
            listOf(adbPath, "-s", serial, "exec-out", "run-as", STANDALONE_APP_PACKAGE, "cat", remotePath),
        )
        if (result.exitCode != 0) {
            val detail = (result.stderr.ifBlank { result.stdout }).trim()
            throw AdbException(
                "Failed to pull standalone session '$sessionId' from $serial (exit ${result.exitCode}): $detail"
            )
        }
        val rawJson = result.stdout.trim()
        if (rawJson.isEmpty()) {
            throw AdbException("Standalone session '$sessionId' returned empty content from $serial")
        }

        val parsed = try {
            canonicalJson.decodeFromString<SessionReport>(rawJson)
        } catch (err: Exception) {
            throw AdbException(
                "Pulled standalone session '$sessionId' is not valid canonical SessionReport JSON: ${rawJson.take(120)}",
                err,
            )
        }

        val safeReport = redactReport(parsed)
        val encoded = canonicalJson.encodeToString(safeReport)
        writeFileAtomic(destFile, encoded)
        return destFile
    }

    private fun queryPackages(serial: String, flag: String): List<String> {
        val result = runner.run(listOf(adbPath, "-s", serial, "shell", "pm", "list", "packages", flag))
        if (result.exitCode != 0) {
            val detail = (result.stderr.ifBlank { result.stdout }).trim()
            throw AdbException("pm list packages $flag failed on $serial (exit ${result.exitCode}): $detail")
        }
        return parsePackagesOutput(result.stdout)
    }

    private fun redactReport(report: SessionReport): SessionReport {
        return report.copy(
            events = report.events.map { ev ->
                TraceEvent(
                    t = ev.t,
                    category = SecretRedactor.redactAndTruncate(ev.category, maxLength = 64),
                    api = SecretRedactor.redactAndTruncate(ev.api, maxLength = 128),
                    args = SecretRedactor.redactArgs(ev.args),
                    count = ev.count,
                )
            },
            summary = SessionSummary(
                byCategory = report.summary.byCategory,
                hosts = report.summary.hosts.map { SecretRedactor.redactAndTruncate(it, maxLength = 256) },
            ),
            detections = report.detections.map { det ->
                DetectionRecord(
                    t = det.t,
                    kind = SecretRedactor.redactAndTruncate(det.kind, maxLength = 64),
                    signal = SecretRedactor.redactAndTruncate(det.signal, maxLength = 128),
                    detail = SecretRedactor.redactAndTruncate(det.detail, maxLength = 256),
                )
            },
        )
    }
}

internal fun writeFileAtomic(destFile: File, content: String) {
    val parent = destFile.absoluteFile.parentFile
    if (parent != null) {
        Files.createDirectories(parent.toPath())
    }
    val tmpFile = File(parent ?: File("."), "${destFile.name}.tmp")
    try {
        FileOutputStream(tmpFile).use { fos ->
            fos.write(content.toByteArray(Charsets.UTF_8))
            fos.flush()
            fos.fd.sync()
        }
        val tmpPath = tmpFile.toPath()
        val targetPath = destFile.toPath()
        try {
            Files.move(
                tmpPath,
                targetPath,
                StandardCopyOption.ATOMIC_MOVE,
                StandardCopyOption.REPLACE_EXISTING,
            )
        } catch (_: AtomicMoveNotSupportedException) {
            Files.move(
                tmpPath,
                targetPath,
                StandardCopyOption.REPLACE_EXISTING,
            )
        }
    } catch (err: Throwable) {
        runCatching { Files.deleteIfExists(tmpFile.toPath()) }
        throw err
    }
}
