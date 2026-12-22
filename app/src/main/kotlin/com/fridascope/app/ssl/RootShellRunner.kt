package com.fridascope.app.ssl

import com.fridascope.app.root.ShellCommandResult
import com.fridascope.engine.text.TextBounds
import java.io.BufferedReader
import java.io.InputStream
import java.io.InputStreamReader
import java.util.concurrent.TimeUnit

/**
 * Abstraction for executing root shell commands via `su -c`.
 * Allows deterministic JVM unit testing with fake shell runners.
 */
fun interface RootShellRunner {
    fun run(command: String, timeoutMs: Long): ShellCommandResult

    companion object {
        const val DEFAULT_TIMEOUT_MS: Long = 10_000L
    }
}

/**
 * Default [RootShellRunner] executing `su -c <command>` with bounded stdout/stderr
 * capture (16 KB / 8 KB) and strict timeout enforcement.
 */
class SuRootShellRunner(
    private val suBinary: String = "su",
) : RootShellRunner {

    override fun run(command: String, timeoutMs: Long): ShellCommandResult {
        val effectiveTimeoutMs = timeoutMs.coerceAtLeast(100L)
        var process: Process? = null
        return try {
            process = ProcessBuilder(suBinary, "-c", command).start()
            val stdoutBuf = StringBuilder()
            val stderrBuf = StringBuilder()

            val stdoutReader = startBoundedReader(process.inputStream, stdoutBuf, MAX_STDOUT_CHARS)
            val stderrReader = startBoundedReader(process.errorStream, stderrBuf, MAX_STDERR_CHARS)

            val finished = process.waitFor(effectiveTimeoutMs, TimeUnit.MILLISECONDS)
            if (!finished) {
                process.destroyForcibly()
                runCatching { process.waitFor(500L, TimeUnit.MILLISECONDS) }
                stdoutReader.join(250L)
                stderrReader.join(250L)
                return ShellCommandResult(
                    exitCode = -1,
                    stdout = stdoutBuf.toString(),
                    stderr = stderrBuf.toString().ifBlank {
                        "Command timed out after ${effectiveTimeoutMs}ms"
                    },
                    timedOut = true,
                )
            }

            stdoutReader.join(500L)
            stderrReader.join(500L)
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
                stderr = TextBounds.truncate(err.message ?: err.javaClass.simpleName, 256),
                timedOut = false,
            )
        }
    }

    private fun startBoundedReader(
        stream: InputStream,
        target: StringBuilder,
        maxChars: Int,
    ): Thread = Thread {
        runCatching {
            BufferedReader(InputStreamReader(stream, Charsets.UTF_8)).use { reader ->
                val buffer = CharArray(1024)
                while (true) {
                    val read = reader.read(buffer)
                    if (read <= 0) break
                    val remaining = maxChars - target.length
                    if (remaining > 0) {
                        target.append(buffer, 0, minOf(read, remaining))
                    }
                }
            }
        }
    }.apply {
        isDaemon = true
        start()
    }

    companion object {
        const val MAX_STDOUT_CHARS: Int = 16_384
        const val MAX_STDERR_CHARS: Int = 8_192
    }
}
