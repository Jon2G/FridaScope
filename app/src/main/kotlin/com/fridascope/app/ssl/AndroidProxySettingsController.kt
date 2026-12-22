package com.fridascope.app.ssl

import com.fridascope.engine.text.TextBounds

/**
 * Root-backed controller for Android's global `http_proxy` setting
 * (`settings get/put/delete global http_proxy`).
 */
class AndroidProxySettingsController(
    private val rootShell: RootShellRunner = SuRootShellRunner(),
    private val commandTimeoutMs: Long = DEFAULT_TIMEOUT_MS,
) {
    fun applyGlobalProxy(port: Int): Result<String> {
        if (port !in MIN_PORT..MAX_PORT) {
            return Result.failure(
                IllegalArgumentException("Proxy port must be in $MIN_PORT..$MAX_PORT, got $port"),
            )
        }
        val endpoint = "127.0.0.1:$port"
        val result = rootShell.run("settings put global http_proxy $endpoint", commandTimeoutMs)
        if (result.timedOut) {
            return Result.failure(
                IllegalStateException("Timed out applying global http_proxy $endpoint"),
            )
        }
        if (result.exitCode != 0) {
            val detail = TextBounds.truncate(
                result.stderr.ifBlank { result.stdout }.ifBlank { "exit code ${result.exitCode}" },
                200,
            )
            return Result.failure(
                IllegalStateException("Failed to apply global http_proxy $endpoint: $detail"),
            )
        }
        return Result.success(endpoint)
    }

    fun clearGlobalProxy(): Result<String> {
        val result = rootShell.run(
            "settings put global http_proxy :0 && settings delete global http_proxy",
            commandTimeoutMs,
        )
        if (result.timedOut) {
            return Result.failure(IllegalStateException("Timed out clearing global http_proxy"))
        }
        if (result.exitCode != 0) {
            val detail = TextBounds.truncate(
                result.stderr.ifBlank { result.stdout }.ifBlank { "exit code ${result.exitCode}" },
                200,
            )
            return Result.failure(
                IllegalStateException("Failed to clear global http_proxy: $detail"),
            )
        }
        return Result.success("Cleared global http_proxy")
    }

    fun restoreGlobalProxy(originalValue: String?): Result<String> {
        val normalized = normalizeGlobalProxyValue(originalValue)
            ?: return clearGlobalProxy()
        if (!SAFE_PROXY_VALUE_REGEX.matches(normalized)) {
            return Result.failure(
                IllegalArgumentException("Refusing to restore unsafe global http_proxy value: $normalized"),
            )
        }
        val result = rootShell.run("settings put global http_proxy '$normalized'", commandTimeoutMs)
        if (result.timedOut) {
            return Result.failure(IllegalStateException("Timed out restoring global http_proxy $normalized"))
        }
        if (result.exitCode != 0) {
            val detail = TextBounds.truncate(
                result.stderr.ifBlank { result.stdout }.ifBlank { "exit code ${result.exitCode}" },
                200,
            )
            return Result.failure(
                IllegalStateException("Failed to restore global http_proxy $normalized: $detail"),
            )
        }
        return Result.success("Restored global http_proxy to $normalized")
    }

    fun readGlobalProxy(): String? {
        val result = rootShell.run("settings get global http_proxy", commandTimeoutMs)
        if (result.timedOut || result.exitCode != 0) {
            return null
        }
        return normalizeGlobalProxyValue(result.stdout)
    }

    companion object {
        const val MIN_PORT: Int = 1
        const val MAX_PORT: Int = 65_535
        const val DEFAULT_TIMEOUT_MS: Long = 6_000L
        private val SAFE_PROXY_VALUE_REGEX = Regex("""^[A-Za-z0-9._:\[\]-]{1,128}$""")

        fun normalizeGlobalProxyValue(raw: String?): String? {
            if (raw == null) return null
            val firstLine = raw.lineSequence()
                .map { it.trim() }
                .firstOrNull { it.isNotEmpty() }
                ?: return null
            if (firstLine.equals("null", ignoreCase = true) ||
                firstLine == ":0" ||
                firstLine.equals("none", ignoreCase = true)
            ) {
                return null
            }
            return firstLine
        }
    }
}
