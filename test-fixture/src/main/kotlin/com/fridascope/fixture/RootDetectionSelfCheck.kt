package com.fridascope.fixture

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import java.io.File
import java.io.IOException
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.file.Files
import java.nio.file.Paths
import java.util.concurrent.TimeUnit

/**
 * Self-contained 5-vector root and Frida detection check used by the test fixture's
 * root-guarded mode to validate FridaScope's root-detection avoidance toggle end-to-end.
 *
 * Must be invoked off the main UI thread (performs filesystem, /proc, socket, and process I/O).
 */
object RootDetectionSelfCheck {

    data class Result(
        val detected: Boolean,
        val reasons: List<String>
    )

    private data class CommandOutcome(
        val started: Boolean,
        val exitCode: Int?,
        val stdout: String
    )

    private val ROOT_FS_PATHS = listOf(
        "/system/bin/su",
        "/system/xbin/su",
        "/sbin/su",
        "/data/adb/ksu",
        "/data/adb/magisk"
    )

    private val QUERIED_ROOT_PACKAGES = listOf(
        "com.topjohnwu.magisk",
        "me.weishu.kernelsu",
        "me.bmax.apatch",
        "org.lsposed.manager",
        "com.joeykrim.rootcheck",
        "com.atominvention.rootchecker"
    )

    private val QUERIED_ROOT_PACKAGES_SET = QUERIED_ROOT_PACKAGES.toSet()

    private val MAPS_FRIDA_REGEX =
        Regex("frida|gum-js-loop|linjector|re\\.frida\\.server", RegexOption.IGNORE_CASE)
    private val MOUNTS_ROOT_REGEX =
        Regex("magisk|kernelsu|ksud|/data/adb", RegexOption.IGNORE_CASE)
    private val THREAD_FRIDA_REGEX =
        Regex("^(gmain|gdbus|gum-js-loop|pool-frida)|frida", RegexOption.IGNORE_CASE)

    private const val FRIDA_DEFAULT_HOST = "127.0.0.1"
    private const val FRIDA_DEFAULT_PORT = 27042
    private const val SOCKET_TIMEOUT_MS = 500
    private const val SHELL_TIMEOUT_MS = 2000L

    fun runAllChecks(context: Context): Result {
        val reasons = LinkedHashSet<String>()

        checkFilesystem(reasons)
        checkBuildAndProperties(reasons)
        checkPackages(context, reasons)
        checkProcAndFridaPort(reasons)
        checkShellProbes(reasons)

        val reasonList = reasons.toList()
        return Result(
            detected = reasonList.isNotEmpty(),
            reasons = reasonList
        )
    }

    /**
     * Vector 1: Filesystem checks via File.exists(), File.canExecute(), and java.nio.file.Files.exists().
     */
    private fun checkFilesystem(reasons: MutableSet<String>) {
        for (path in ROOT_FS_PATHS) {
            val file = File(path)
            val exists = runCatching { file.exists() }.getOrDefault(false)
            val canExec = runCatching { file.canExecute() }.getOrDefault(false)
            val nioExists = runCatching { Files.exists(Paths.get(path)) }.getOrDefault(false)
            if (exists || canExec || nioExists) {
                reasons.add("fs:$path")
            }
        }
    }

    /**
     * Vector 2: Build fields and reflective SystemProperties checks guarded against
     * empty / SELinux-unreadable values.
     */
    private fun checkBuildAndProperties(reasons: MutableSet<String>) {
        val tags = Build.TAGS.orEmpty()
        if (tags.contains("test-keys", ignoreCase = true)) {
            reasons.add("build:tags=$tags")
        }

        val buildType = Build.TYPE.orEmpty()
        if (buildType.isNotEmpty() && buildType != "user") {
            reasons.add("build:type=$buildType")
        }

        val debuggable = readSystemProperty("ro.debuggable")
        if (debuggable == "1") {
            reasons.add("prop:ro.debuggable=1")
        }

        val secure = readSystemProperty("ro.secure")
        if (secure == "0") {
            reasons.add("prop:ro.secure=0")
        }

        val verifiedBootState = readSystemProperty("ro.boot.verifiedbootstate")
        if (verifiedBootState.isNotEmpty() && !verifiedBootState.equals("green", ignoreCase = true)) {
            reasons.add("prop:ro.boot.verifiedbootstate=$verifiedBootState")
        }
    }

    private fun readSystemProperty(key: String): String {
        return runCatching {
            val clazz = Class.forName("android.os.SystemProperties")
            val getMethod = clazz.getMethod("get", String::class.java)
            (getMethod.invoke(null, key) as? String)?.trim().orEmpty()
        }.getOrDefault("")
    }

    /**
     * Vector 3: PackageManager.getPackageInfo() and getInstalledPackages(0) against declared root packages.
     */
    private fun checkPackages(context: Context, reasons: MutableSet<String>) {
        val pm = context.packageManager

        for (pkg in QUERIED_ROOT_PACKAGES) {
            try {
                @Suppress("DEPRECATION")
                pm.getPackageInfo(pkg, 0)
                reasons.add("pkg:$pkg")
            } catch (_: PackageManager.NameNotFoundException) {
                // Expected when not installed or hidden by avoidance hooks.
            } catch (_: Exception) {
                // Ignore unexpected platform errors.
            }
        }

        runCatching {
            @Suppress("DEPRECATION")
            val installed = pm.getInstalledPackages(0)
            for (pkgInfo in installed) {
                val pkgName = pkgInfo.packageName
                if (pkgName in QUERIED_ROOT_PACKAGES_SET) {
                    reasons.add("pkg:installed:$pkgName")
                }
            }
        }
    }

    /**
     * Vector 4: /proc/self/maps, /proc/self/mounts, /proc/self/task/[tid]/comm,
     * and short-timeout loopback TCP connect to 127.0.0.1:27042.
     */
    private fun checkProcAndFridaPort(reasons: MutableSet<String>) {
        runCatching {
            val maps = File("/proc/self/maps").readText(Charsets.UTF_8)
            if (MAPS_FRIDA_REGEX.containsMatchIn(maps)) {
                reasons.add("proc:maps:frida")
            }
        }

        runCatching {
            val mounts = File("/proc/self/mounts").readText(Charsets.UTF_8)
            if (MOUNTS_ROOT_REGEX.containsMatchIn(mounts)) {
                reasons.add("proc:mounts:root")
            }
        }

        runCatching {
            val taskDir = File("/proc/self/task")
            val entries = taskDir.listFiles() ?: emptyArray()
            for (tidDir in entries) {
                val comm = runCatching {
                    File(tidDir, "comm").readText(Charsets.UTF_8).trim()
                }.getOrDefault("")
                if (comm.isNotEmpty() && THREAD_FRIDA_REGEX.containsMatchIn(comm)) {
                    reasons.add("proc:thread:$comm")
                }
            }
        }

        runCatching {
            Socket().use { socket ->
                socket.connect(InetSocketAddress(FRIDA_DEFAULT_HOST, FRIDA_DEFAULT_PORT), SOCKET_TIMEOUT_MS)
                reasons.add("net:frida_port:$FRIDA_DEFAULT_PORT")
            }
        }
    }

    /**
     * Vector 5: Shell probes (which su, su, sh -c "mount | grep -iE 'magisk|ksu|kernelsu'").
     */
    private fun checkShellProbes(reasons: MutableSet<String>) {
        val whichOutcome = runCommandCapture {
            Runtime.getRuntime().exec(arrayOf("/system/bin/which", "su"))
        }
        if (whichOutcome.started && whichOutcome.stdout.isNotEmpty()) {
            reasons.add("shell:which_su")
        }

        try {
            val suProc = Runtime.getRuntime().exec("su")
            runCatching { suProc.outputStream.close() }
            runCatching { suProc.destroyForcibly() }
            runCatching { suProc.inputStream.close() }
            runCatching { suProc.errorStream.close() }
            reasons.add("shell:exec_su")
        } catch (_: IOException) {
            // Expected when su cannot be executed or is blocked by avoidance hooks.
        } catch (_: Exception) {
            // Ignore unexpected errors.
        }

        val mountOutcome = runCommandCapture {
            Runtime.getRuntime().exec(
                arrayOf("/system/bin/sh", "-c", "mount | grep -iE 'magisk|ksu|kernelsu'")
            )
        }
        if (mountOutcome.started && (mountOutcome.stdout.isNotEmpty() || mountOutcome.exitCode == 0)) {
            reasons.add("shell:mount_grep")
        }
    }

    private fun runCommandCapture(
        timeoutMs: Long = SHELL_TIMEOUT_MS,
        starter: () -> Process
    ): CommandOutcome {
        val process = try {
            starter()
        } catch (_: IOException) {
            return CommandOutcome(started = false, exitCode = null, stdout = "")
        } catch (_: Exception) {
            return CommandOutcome(started = false, exitCode = null, stdout = "")
        }

        runCatching { process.outputStream.close() }

        val stdoutBuilder = StringBuilder()
        val readerThread = Thread {
            runCatching {
                process.inputStream.bufferedReader(Charsets.UTF_8).use { reader ->
                    val buf = CharArray(1024)
                    var total = 0
                    while (total < 16_384) {
                        val read = reader.read(buf)
                        if (read <= 0) break
                        stdoutBuilder.append(buf, 0, read)
                        total += read
                    }
                }
            }
        }.apply {
            isDaemon = true
            start()
        }

        val finished = runCatching {
            process.waitFor(timeoutMs, TimeUnit.MILLISECONDS)
        }.getOrDefault(false)

        if (!finished) {
            runCatching { process.destroyForcibly() }
        }
        runCatching { readerThread.join(250L) }
        runCatching { process.inputStream.close() }
        runCatching { process.errorStream.close() }

        val exitCode = if (finished) runCatching { process.exitValue() }.getOrNull() else null
        return CommandOutcome(
            started = true,
            exitCode = exitCode,
            stdout = stdoutBuilder.toString().trim()
        )
    }
}
