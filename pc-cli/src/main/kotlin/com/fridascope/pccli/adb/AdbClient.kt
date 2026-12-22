package com.fridascope.pccli.adb

import com.fridascope.engine.TraceEngine
import com.fridascope.engine.model.DetectionRecord
import com.fridascope.engine.model.RunningProcessInfo
import com.fridascope.engine.model.SessionReport
import com.fridascope.engine.model.SessionSummary
import com.fridascope.engine.model.TraceEvent
import com.fridascope.engine.text.TextBounds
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
import java.util.Base64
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
) : RuntimeException(TextBounds.truncate(message, maxLength = 512), cause)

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

@Serializable
data class DeviceSslStatus(
    @SerialName("root_available")
    val rootAvailable: Boolean,
    @SerialName("kernelsu_detected")
    val kernelSuDetected: Boolean = false,
    @SerialName("apex_conscrypt_present")
    val apexConscryptPresent: Boolean = false,
    @SerialName("sys_tmpfs_mounted")
    val sysTmpfsMounted: Boolean = false,
    @SerialName("apex_tmpfs_mounted")
    val apexTmpfsMounted: Boolean = false,
    @SerialName("ksu_module_present")
    val ksuModulePresent: Boolean = false,
    @SerialName("ksu_cert_files")
    val ksuCertFiles: List<String> = emptyList(),
    @SerialName("der_staged")
    val derStaged: Boolean = false,
    @SerialName("global_http_proxy")
    val globalHttpProxy: String? = null,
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
        const val ACTION_REFRESH_STATE: String = "com.fridascope.app.action.REFRESH_STATE"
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
                    details = TextBounds.truncate(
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
                TextBounds.truncate("Unable to verify frida-server on port $remotePort: $stderrTrim", 256)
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

    fun startFridaServerLoopback(serial: String, remotePort: Int = DEFAULT_FRIDA_PORT): FridaServerStatus {
        validateSerial(serial)
        validatePort(remotePort, "remotePort")

        val current = checkFridaServerReady(serial, remotePort)
        if (current.running) {
            if (!current.loopbackOnly) {
                throw AdbException(current.details)
            }
            return current
        }

        val startScript = "BIN=\$(ls -1 /data/local/tmp/frida-server* 2>/dev/null | head -n 1); " +
            "if [ -z \"\$BIN\" ]; then echo 'FRIDA_BIN=MISSING'; exit 2; fi; " +
            "chmod 755 \"\$BIN\" 2>/dev/null || true; " +
            "nohup \"\$BIN\" -l 127.0.0.1:$remotePort -D >/dev/null 2>&1 </dev/null & " +
            "sleep 0.6; " +
            "(ss -ltnp 2>/dev/null || netstat -ltnp 2>/dev/null) | grep :$remotePort || true"
        val res = runner.run(listOf(adbPath, "-s", serial, "shell", "su -c '$startScript'"))
        if (res.stdout.contains("FRIDA_BIN=MISSING")) {
            throw AdbException("No frida-server binary found under /data/local/tmp/frida-server* on $serial")
        }
        val post = parseFridaServerSocketOutput(res.stdout, remotePort)
        if (!post.running) {
            val detail = (res.stderr.ifBlank { res.stdout }).trim().ifBlank { "socket did not appear" }
            throw AdbException("Failed to start frida-server on 127.0.0.1:$remotePort: $detail")
        }
        if (!post.loopbackOnly) {
            throw AdbException(post.details)
        }
        notifyAppRefresh(serial)
        return post
    }

    fun stopFridaServer(serial: String, remotePort: Int = DEFAULT_FRIDA_PORT): FridaServerStatus {
        validateSerial(serial)
        validatePort(remotePort, "remotePort")
        val stopScript = buildString {
            appendLine("PIDS=\$(pidof frida-server 2>/dev/null || true)")
            appendLine("if [ -n \"\$PIDS\" ]; then")
            appendLine("  kill -TERM \$PIDS 2>/dev/null || true")
            appendLine("  sleep 0.5")
            appendLine("  PIDS2=\$(pidof frida-server 2>/dev/null || true)")
            appendLine("  if [ -n \"\$PIDS2\" ]; then kill -9 \$PIDS2 2>/dev/null || true; sleep 0.3; fi")
            appendLine("fi")
            append("(ss -ltnp 2>/dev/null || netstat -ltnp 2>/dev/null) | grep :$remotePort || true")
        }
        val res = runRootScript(serial, stopScript)
        val post = parseFridaServerSocketOutput(res.stdout, remotePort)
        notifyAppRefresh(serial)
        return post.copy(
            details = if (!post.running) {
                "frida-server stopped cleanly on $serial"
            } else {
                "Warning: port $remotePort is still listening (${post.bindAddress ?: "unknown"})"
            },
        )
    }

    fun checkSslEnvironment(serial: String): DeviceSslStatus {
        validateSerial(serial)
        val probe = buildString {
            appendLine("if id 2>/dev/null | grep -q uid=0; then echo ROOT=1; else echo ROOT=0; exit 0; fi")
            appendLine("if [ -d /data/adb/ksu ] || [ -d /data/adb/modules ] || [ -x /data/adb/ksud ]; then echo KSU=1; else echo KSU=0; fi")
            appendLine("nsenter --mount=/proc/1/ns/mnt -- sh -c '")
            appendLine("if [ -d /apex/com.android.conscrypt/cacerts ]; then echo APEX=1; else echo APEX=0; fi")
            appendLine("if grep -q \" /system/etc/security/cacerts tmpfs \" /proc/mounts 2>/dev/null; then echo SYS_TMPFS=1; else echo SYS_TMPFS=0; fi")
            appendLine("if grep -q \" /apex/com.android.conscrypt/cacerts tmpfs \" /proc/mounts 2>/dev/null; then echo APEX_TMPFS=1; else echo APEX_TMPFS=0; fi")
            appendLine("' 2>/dev/null || true")
            appendLine("if [ -d /data/adb/modules/fridascope-ca ]; then")
            appendLine("  echo KSU_MOD=1")
            appendLine("  CF=\"\"")
            appendLine("  for f in /data/adb/modules/fridascope-ca/system/etc/security/cacerts/*.0 /data/adb/modules/fridascope-ca/cacerts/*.0; do")
            appendLine("    [ -f \"\$f\" ] && CF=\"\${CF}\${CF:+,}\$(basename \"\$f\")\"")
            appendLine("  done")
            appendLine("  echo \"KSU_CERTS=\$CF\"")
            appendLine("else")
            appendLine("  echo KSU_MOD=0")
            appendLine("  echo KSU_CERTS=")
            appendLine("fi")
            appendLine("if [ -f /data/local/tmp/cert-der.crt ]; then echo DER_STAGED=1; else echo DER_STAGED=0; fi")
            append("echo \"PROXY=\$(settings get global http_proxy 2>/dev/null || true)\"")
        }
        val res = runRootScript(serial, probe)
        if (res.exitCode != 0 && res.stdout.isBlank()) {
            return DeviceSslStatus(
                rootAvailable = false,
                details = TextBounds.truncate(res.stderr.ifBlank { "su exited ${res.exitCode}" }, 200),
            )
        }
        val kv = LinkedHashMap<String, String>()
        for (line in res.stdout.lineSequence()) {
            val idx = line.indexOf('=')
            if (idx > 0) {
                kv[line.substring(0, idx).trim()] = line.substring(idx + 1).trim()
            }
        }
        val rawProxy = kv["PROXY"]?.takeIf {
            it.isNotBlank() && !it.equals("null", true) && it != ":0" && !it.equals("none", true)
        }
        val ksuCerts = kv["KSU_CERTS"]
            ?.split(',')
            ?.map { it.trim() }
            ?.filter { it.matches(Regex("^[0-9a-f]{8}\\.0$")) }
            ?.distinct()
            ?: emptyList()
        return DeviceSslStatus(
            rootAvailable = kv["ROOT"] == "1",
            kernelSuDetected = kv["KSU"] == "1",
            apexConscryptPresent = kv["APEX"] == "1",
            sysTmpfsMounted = kv["SYS_TMPFS"] == "1",
            apexTmpfsMounted = kv["APEX_TMPFS"] == "1",
            ksuModulePresent = kv["KSU_MOD"] == "1",
            ksuCertFiles = ksuCerts,
            derStaged = kv["DER_STAGED"] == "1",
            globalHttpProxy = rawProxy,
            details = "SSL environment probed on $serial",
        )
    }

    fun clearGlobalProxy(serial: String): String {
        validateSerial(serial)
        val res = runner.run(
            listOf(adbPath, "-s", serial, "shell", "su -c 'settings put global http_proxy :0 && settings delete global http_proxy'"),
        )
        if (res.exitCode != 0) {
            throw AdbException("Failed to clear global http_proxy on $serial: ${res.stderr.ifBlank { res.stdout }}")
        }
        notifyAppRefresh(serial)
        return "Cleared global http_proxy on $serial"
    }

    fun applyGlobalProxy(serial: String, port: Int): String {
        validateSerial(serial)
        validatePort(port, "proxyPort")
        val endpoint = "127.0.0.1:$port"
        val res = runner.run(
            listOf(adbPath, "-s", serial, "shell", "su -c 'settings put global http_proxy $endpoint'"),
        )
        if (res.exitCode != 0) {
            throw AdbException("Failed to set global http_proxy $endpoint on $serial: ${res.stderr.ifBlank { res.stdout }}")
        }
        notifyAppRefresh(serial)
        return endpoint
    }

    fun reversePort(serial: String, remotePort: Int, localPort: Int): AdbForwardHandle {
        validateSerial(serial)
        validatePort(remotePort, "remotePort")
        validatePort(localPort, "localPort")
        runCatching {
            runner.run(listOf(adbPath, "-s", serial, "reverse", "--remove", "tcp:$remotePort"))
        }
        val res = runner.run(listOf(adbPath, "-s", serial, "reverse", "tcp:$remotePort", "tcp:$localPort"))
        if (res.exitCode != 0) {
            val detail = (res.stderr.ifBlank { res.stdout }).trim()
            throw AdbException("adb reverse tcp:$remotePort tcp:$localPort failed on $serial: $detail")
        }
        return AdbForwardHandle(
            serial = serial,
            localPort = localPort,
            remotePort = remotePort,
            onClose = {
                runCatching {
                    runner.run(listOf(adbPath, "-s", serial, "reverse", "--remove", "tcp:$remotePort"))
                }
            },
        )
    }

    fun installSystemCa(
        serial: String,
        sourcePemFile: File,
        certFileName: String,
        persistKernelSuModule: Boolean = true,
    ): DeviceSslStatus {
        validateSerial(serial)
        require(certFileName.matches(Regex("^[0-9a-f]{8}\\.0$"))) {
            "Invalid Android CA filename: $certFileName"
        }
        require(sourcePemFile.isFile) { "Source PEM file not found: ${sourcePemFile.path}" }
        val pemB64 = Base64.getEncoder().encodeToString(sourcePemFile.readBytes())
        val script = buildString {
            appendLine("set -e")
            appendLine("SRC_CERT=/data/local/tmp/fridascope-ca-stage.pem")
            appendLine("echo '$pemB64' | base64 -d > \"\$SRC_CERT\"")
            appendLine("chmod 644 \"\$SRC_CERT\"")
            appendLine("nsenter --mount=/proc/1/ns/mnt -- sh -c '")
            appendLine("set -e")
            appendLine("SYS_DIR=/system/etc/security/cacerts")
            appendLine("APEX_DIR=/apex/com.android.conscrypt/cacerts")
            appendLine("TMP_DIR=/data/local/tmp/fridascope-cacerts")
            appendLine("if [ -d \"\$APEX_DIR\" ]; then ACTIVE_SRC=\"\$APEX_DIR\"; else ACTIVE_SRC=\"\$SYS_DIR\"; fi")
            appendLine("if ! grep -q \" \$SYS_DIR tmpfs \" /proc/mounts 2>/dev/null; then")
            appendLine("  rm -rf \"\$TMP_DIR\" && mkdir -p \"\$TMP_DIR\"")
            appendLine("  cp -f \"\$ACTIVE_SRC\"/* \"\$TMP_DIR\"/ 2>/dev/null || true")
            appendLine("  mount -t tmpfs -o mode=755,uid=0,gid=0 tmpfs \"\$SYS_DIR\"")
            appendLine("  cp -f \"\$TMP_DIR\"/* \"\$SYS_DIR\"/ 2>/dev/null || true")
            appendLine("  rm -rf \"\$TMP_DIR\"")
            appendLine("fi")
            appendLine("cp -f /data/local/tmp/fridascope-ca-stage.pem \"\$SYS_DIR/$certFileName\"")
            appendLine("chown 0:0 \"\$SYS_DIR\" \"\$SYS_DIR\"/* 2>/dev/null || true")
            appendLine("chmod 755 \"\$SYS_DIR\"")
            appendLine("chmod 644 \"\$SYS_DIR\"/* 2>/dev/null || true")
            appendLine("chcon u:object_r:system_security_cacerts_file:s0 \"\$SYS_DIR\" \"\$SYS_DIR\"/* 2>/dev/null || chcon u:object_r:system_file:s0 \"\$SYS_DIR\" \"\$SYS_DIR\"/* 2>/dev/null || true")
            appendLine("if [ -d \"\$APEX_DIR\" ]; then")
            appendLine("  if ! grep -q \" \$APEX_DIR tmpfs \" /proc/mounts 2>/dev/null; then")
            appendLine("    mount --bind \"\$SYS_DIR\" \"\$APEX_DIR\"")
            appendLine("  fi")
            appendLine("  for ZNAME in zygote zygote64 webview_zygote; do")
            appendLine("    for ZPID in \$(pidof \"\$ZNAME\" 2>/dev/null || true); do")
            appendLine("      if [ -r \"/proc/\$ZPID/ns/mnt\" ] && ! grep -q \" \$APEX_DIR tmpfs \" \"/proc/\$ZPID/mounts\" 2>/dev/null; then")
            appendLine("        nsenter --mount=\"/proc/\$ZPID/ns/mnt\" -- mount --bind \"\$SYS_DIR\" \"\$APEX_DIR\" 2>/dev/null || true")
            appendLine("      fi")
            appendLine("      (ps -A -o pid=,ppid= 2>/dev/null || ps -o pid,ppid 2>/dev/null) | while read -r CPID CPPID; do")
            appendLine("        if [ \"\$CPPID\" = \"\$ZPID\" ] && [ -r \"/proc/\$CPID/ns/mnt\" ] && ! grep -q \" \$APEX_DIR tmpfs \" \"/proc/\$CPID/mounts\" 2>/dev/null; then")
            appendLine("          nsenter --mount=\"/proc/\$CPID/ns/mnt\" -- mount --bind \"\$SYS_DIR\" \"\$APEX_DIR\" 2>/dev/null || true")
            appendLine("        fi")
            appendLine("      done")
            appendLine("    done")
            appendLine("  done")
            appendLine("fi")
            appendLine("'")
            if (persistKernelSuModule) {
                appendLine("if [ -d /data/adb/modules ]; then")
                appendLine("  mkdir -p /data/adb/modules/fridascope-ca/system/etc/security/cacerts")
                appendLine("  cp -f \"\$SRC_CERT\" \"/data/adb/modules/fridascope-ca/system/etc/security/cacerts/$certFileName\"")
                appendLine("  chmod 755 /data/adb/modules/fridascope-ca /data/adb/modules/fridascope-ca/system /data/adb/modules/fridascope-ca/system/etc /data/adb/modules/fridascope-ca/system/etc/security /data/adb/modules/fridascope-ca/system/etc/security/cacerts")
                appendLine("  chmod 644 \"/data/adb/modules/fridascope-ca/system/etc/security/cacerts/$certFileName\"")
                appendLine("  cat <<'FRIDASCOPE_PROP' > /data/adb/modules/fridascope-ca/module.prop")
                appendLine("id=fridascope-ca")
                appendLine("name=FridaScope Local CA")
                appendLine("version=1.0.0")
                appendLine("versionCode=1")
                appendLine("author=FridaScope")
                appendLine("description=Persists FridaScope local CA into Android system and APEX Conscrypt certificate stores.")
                appendLine("FRIDASCOPE_PROP")
                appendLine("  cat <<'FRIDASCOPE_SERVICE' > /data/adb/modules/fridascope-ca/service.sh")
                appendLine("#!/system/bin/sh")
                appendLine("MODDIR=\${0%/*}")
                appendLine("if [ \"\$1\" != \"--in-pid1\" ] && command -v nsenter >/dev/null 2>&1 && [ -r /proc/1/ns/mnt ]; then")
                appendLine("  exec nsenter --mount=/proc/1/ns/mnt -- sh \"\$0\" --in-pid1")
                appendLine("fi")
                appendLine("MOD_CERTS=\"\$MODDIR/system/etc/security/cacerts\"")
                appendLine("SYS_DIR=/system/etc/security/cacerts")
                appendLine("APEX_DIR=/apex/com.android.conscrypt/cacerts")
                appendLine("TMP_DIR=/data/local/tmp/fridascope-cacerts")
                appendLine("[ -d \"\$MOD_CERTS\" ] || exit 0")
                appendLine("WAIT_COUNT=0")
                appendLine("while [ \"\$WAIT_COUNT\" -lt 60 ]; do")
                appendLine("  if [ -d \"\$APEX_DIR\" ] && (pidof zygote64 >/dev/null 2>&1 || pidof zygote >/dev/null 2>&1); then break; fi")
                appendLine("  WAIT_COUNT=\$((WAIT_COUNT + 1)); sleep 1")
                appendLine("done")
                appendLine("if [ -d \"\$APEX_DIR\" ]; then ACTIVE_SRC=\"\$APEX_DIR\"; else ACTIVE_SRC=\"\$SYS_DIR\"; fi")
                appendLine("if ! grep -q \" \$SYS_DIR tmpfs \" /proc/mounts 2>/dev/null; then")
                appendLine("  rm -rf \"\$TMP_DIR\" && mkdir -p \"\$TMP_DIR\"")
                appendLine("  cp -f \"\$ACTIVE_SRC\"/* \"\$TMP_DIR\"/ 2>/dev/null || true")
                appendLine("  mount -t tmpfs -o mode=755,uid=0,gid=0 tmpfs \"\$SYS_DIR\"")
                appendLine("  cp -f \"\$TMP_DIR\"/* \"\$SYS_DIR\"/ 2>/dev/null || true")
                appendLine("  rm -rf \"\$TMP_DIR\"")
                appendLine("fi")
                appendLine("cp -f \"\$MOD_CERTS\"/*.0 \"\$SYS_DIR\"/ 2>/dev/null || true")
                appendLine("chown 0:0 \"\$SYS_DIR\" \"\$SYS_DIR\"/* 2>/dev/null || true")
                appendLine("chmod 755 \"\$SYS_DIR\"")
                appendLine("chmod 644 \"\$SYS_DIR\"/* 2>/dev/null || true")
                appendLine("chcon u:object_r:system_security_cacerts_file:s0 \"\$SYS_DIR\" \"\$SYS_DIR\"/* 2>/dev/null || chcon u:object_r:system_file:s0 \"\$SYS_DIR\" \"\$SYS_DIR\"/* 2>/dev/null || true")
                appendLine("if [ -d \"\$APEX_DIR\" ]; then")
                appendLine("  if ! grep -q \" \$APEX_DIR tmpfs \" /proc/mounts 2>/dev/null; then mount --bind \"\$SYS_DIR\" \"\$APEX_DIR\"; fi")
                appendLine("  for ZNAME in zygote zygote64 webview_zygote; do")
                appendLine("    for ZPID in \$(pidof \"\$ZNAME\" 2>/dev/null || true); do")
                appendLine("      if [ -r \"/proc/\$ZPID/ns/mnt\" ] && ! grep -q \" \$APEX_DIR tmpfs \" \"/proc/\$ZPID/mounts\" 2>/dev/null; then")
                appendLine("        nsenter --mount=\"/proc/\$ZPID/ns/mnt\" -- mount --bind \"\$SYS_DIR\" \"\$APEX_DIR\" 2>/dev/null || true")
                appendLine("      fi")
                appendLine("    done")
                appendLine("  done")
                appendLine("fi")
                appendLine("FRIDASCOPE_SERVICE")
                appendLine("  chmod 755 /data/adb/modules/fridascope-ca/service.sh")
                appendLine("fi")
            }
            append("rm -f \"\$SRC_CERT\"")
        }
        val res = runRootScript(serial, script)
        if (res.exitCode != 0) {
            throw AdbException("Failed to install system CA $certFileName on $serial: ${res.stderr.ifBlank { res.stdout }}")
        }
        notifyAppRefresh(serial)
        return checkSslEnvironment(serial).copy(
            details = "Installed $certFileName to system/APEX Conscrypt store on $serial",
        )
    }

    fun stageDerCertificate(
        serial: String,
        sourceDerFile: File,
        expectedDerSha256Hex: String,
    ): DeviceSslStatus {
        validateSerial(serial)
        require(sourceDerFile.isFile) { "Source DER file not found: ${sourceDerFile.path}" }
        val derB64 = Base64.getEncoder().encodeToString(sourceDerFile.readBytes())
        val script = buildString {
            appendLine("set -e")
            appendLine("echo '$derB64' | base64 -d > /data/local/tmp/cert-der.crt")
            appendLine("chmod 644 /data/local/tmp/cert-der.crt")
            append("sha256sum /data/local/tmp/cert-der.crt 2>/dev/null || wc -c < /data/local/tmp/cert-der.crt")
        }
        val res = runRootScript(serial, script)
        if (res.exitCode != 0) {
            throw AdbException("Failed to stage /data/local/tmp/cert-der.crt on $serial: ${res.stderr.ifBlank { res.stdout }}")
        }
        if (res.stdout.isNotBlank() && !res.stdout.lowercase(Locale.US).contains(expectedDerSha256Hex.lowercase(Locale.US))) {
            throw AdbException("Staged DER SHA-256 mismatch on $serial: ${res.stdout.trim()}")
        }
        notifyAppRefresh(serial)
        return checkSslEnvironment(serial).copy(
            details = "Staged /data/local/tmp/cert-der.crt (SHA-256 verified) on $serial",
        )
    }

    fun restoreDeviceSslAndProxy(serial: String): DeviceSslStatus {
        validateSerial(serial)
        val restoreScript = buildString {
            appendLine("CERTS=\"\"")
            appendLine("for f in /data/adb/modules/fridascope-ca/system/etc/security/cacerts/*.0 /data/adb/modules/fridascope-ca/cacerts/*.0; do")
            appendLine("  [ -f \"\$f\" ] && CERTS=\"\$CERTS \$(basename \"\$f\")\"")
            appendLine("done")
            appendLine("rm -rf /data/adb/modules/fridascope-ca /data/local/tmp/fridascope-cacerts /data/local/tmp/cert-der.crt /data/local/tmp/fridascope-ca-stage.pem 2>/dev/null || true")
            appendLine("export FRIDASCOPE_CERTS=\"\$CERTS\"")
            appendLine("nsenter --mount=/proc/1/ns/mnt -- sh -c '")
            appendLine("for c in \$FRIDASCOPE_CERTS; do")
            appendLine("  rm -f \"/apex/com.android.conscrypt/cacerts/\$c\" \"/system/etc/security/cacerts/\$c\" 2>/dev/null || true")
            appendLine("done")
            appendLine("for ZNAME in zygote zygote64 webview_zygote; do")
            appendLine("  for ZPID in \$(pidof \"\$ZNAME\" 2>/dev/null || true); do")
            appendLine("    if [ -r \"/proc/\$ZPID/ns/mnt\" ] && grep -q \" /apex/com.android.conscrypt/cacerts tmpfs \" \"/proc/\$ZPID/mounts\" 2>/dev/null; then")
            appendLine("      nsenter --mount=\"/proc/\$ZPID/ns/mnt\" -- umount -l /apex/com.android.conscrypt/cacerts 2>/dev/null || true")
            appendLine("    fi")
            appendLine("    (ps -A -o pid=,ppid= 2>/dev/null || ps -o pid,ppid 2>/dev/null) | while read -r CPID CPPID; do")
            appendLine("      if [ \"\$CPPID\" = \"\$ZPID\" ] && [ -r \"/proc/\$CPID/ns/mnt\" ] && grep -q \" /apex/com.android.conscrypt/cacerts tmpfs \" \"/proc/\$CPID/mounts\" 2>/dev/null; then")
            appendLine("        nsenter --mount=\"/proc/\$CPID/ns/mnt\" -- umount -l /apex/com.android.conscrypt/cacerts 2>/dev/null || true")
            appendLine("      fi")
            appendLine("    done")
            appendLine("  done")
            appendLine("done")
            appendLine("if grep -q \" /apex/com.android.conscrypt/cacerts tmpfs \" /proc/mounts 2>/dev/null; then umount -l /apex/com.android.conscrypt/cacerts 2>/dev/null || true; fi")
            appendLine("if grep -q \" /system/etc/security/cacerts tmpfs \" /proc/mounts 2>/dev/null; then umount -l /system/etc/security/cacerts 2>/dev/null || true; fi")
            appendLine("' 2>/dev/null || true")
            append("settings put global http_proxy :0 && settings delete global http_proxy")
        }
        val res = runRootScript(serial, restoreScript)
        if (res.exitCode != 0) {
            throw AdbException("Failed to restore device SSL/proxy on $serial: ${res.stderr.ifBlank { res.stdout }}")
        }
        notifyAppRefresh(serial)
        return checkSslEnvironment(serial).copy(
            details = "Restored system/APEX CA store, removed KernelSU module & cert-der.crt, and cleared global http_proxy on $serial",
        )
    }

    private fun runRootScript(serial: String, script: String): CommandResult {
        val unixScript = script.replace("\r\n", "\n")
        val b64 = Base64.getEncoder().encodeToString(unixScript.toByteArray(Charsets.UTF_8))
        return runner.run(listOf(adbPath, "-s", serial, "shell", "echo $b64 | base64 -d | su -c sh"))
    }

    private fun notifyAppRefresh(serial: String) {
        runCatching {
            runner.run(
                listOf(
                    adbPath,
                    "-s",
                    serial,
                    "shell",
                    "am",
                    "broadcast",
                    "-a",
                    ACTION_REFRESH_STATE,
                    "-p",
                    STANDALONE_APP_PACKAGE,
                ),
            )
        }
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

        val safeReport = boundReport(parsed)
        val encoded = canonicalJson.encodeToString(safeReport)
        writeFileAtomic(destFile, encoded)
        return destFile
    }

    fun pushSessionToApp(serial: String, report: SessionReport): Boolean {
        validateSerial(serial)
        validateSessionId(report.sessionId)
        val safeReport = boundReport(report)
        val encoded = canonicalJson.encodeToString(safeReport)
        val tempFile = Files.createTempFile("fridascope-push-${report.sessionId}-", ".json").toFile()
        val remoteTmp = "/data/local/tmp/fridascope-sess-${report.sessionId}.json"
        try {
            writeFileAtomic(tempFile, encoded)
            val pushRes = runner.run(listOf(adbPath, "-s", serial, "push", tempFile.absolutePath, remoteTmp))
            if (pushRes.exitCode != 0) {
                return false
            }
            val copyScript = buildString {
                appendLine("set -e")
                appendLine("TARGET_DIR=/data/data/$STANDALONE_APP_PACKAGE/files/sessions")
                appendLine("TARGET_FILE=\"\$TARGET_DIR/${report.sessionId}.json\"")
                appendLine("if run-as $STANDALONE_APP_PACKAGE sh -c \"mkdir -p files/sessions && cp '$remoteTmp' 'files/sessions/${report.sessionId}.json.tmp' && mv 'files/sessions/${report.sessionId}.json.tmp' 'files/sessions/${report.sessionId}.json'\" 2>/dev/null; then")
                appendLine("  :")
                appendLine("else")
                appendLine("  APP_OWNER=\$(stat -c '%u:%g' /data/data/$STANDALONE_APP_PACKAGE 2>/dev/null || echo '0:0')")
                appendLine("  mkdir -p \"\$TARGET_DIR\"")
                appendLine("  cp '$remoteTmp' \"\$TARGET_FILE.tmp\"")
                appendLine("  chown \"\$APP_OWNER\" \"\$TARGET_DIR\" \"\$TARGET_FILE.tmp\" 2>/dev/null || true")
                appendLine("  chmod 600 \"\$TARGET_FILE.tmp\" 2>/dev/null || true")
                appendLine("  mv \"\$TARGET_FILE.tmp\" \"\$TARGET_FILE\"")
                appendLine("fi")
                append("rm -f '$remoteTmp'")
            }
            val moveRes = runRootScript(serial, copyScript)
            if (moveRes.exitCode != 0) {
                runCatching { runner.run(listOf(adbPath, "-s", serial, "shell", "rm", "-f", remoteTmp)) }
                return false
            }
            notifyAppRefresh(serial)
            return true
        } finally {
            runCatching { tempFile.delete() }
        }
    }

    private fun queryPackages(serial: String, flag: String): List<String> {
        val result = runner.run(listOf(adbPath, "-s", serial, "shell", "pm", "list", "packages", flag))
        if (result.exitCode != 0) {
            val detail = (result.stderr.ifBlank { result.stdout }).trim()
            throw AdbException("pm list packages $flag failed on $serial (exit ${result.exitCode}): $detail")
        }
        return parsePackagesOutput(result.stdout)
    }

    private fun boundReport(report: SessionReport): SessionReport {
        return report.copy(
            events = report.events.map { ev ->
                TraceEvent(
                    t = ev.t,
                    category = TextBounds.truncate(ev.category, maxLength = 64),
                    api = TextBounds.truncate(ev.api, maxLength = 128),
                    args = TextBounds.boundArgs(ev.args),
                    count = ev.count,
                )
            },
            summary = SessionSummary(
                byCategory = report.summary.byCategory,
                hosts = report.summary.hosts.map { TextBounds.truncate(it, maxLength = 256) },
            ),
            detections = report.detections.map { det ->
                DetectionRecord(
                    t = det.t,
                    kind = TextBounds.truncate(det.kind, maxLength = 64),
                    signal = TextBounds.truncate(det.signal, maxLength = 128),
                    detail = TextBounds.truncate(det.detail, maxLength = 256),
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
