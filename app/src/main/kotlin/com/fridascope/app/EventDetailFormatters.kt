package com.fridascope.app

import com.fridascope.engine.model.TraceEvent
import java.net.URI
import java.util.Locale

enum class EventDetailTab(val id: String, val label: String) {
    OVERVIEW("overview", "Overview"),
    REQUEST("request", "Request"),
    RESPONSE("response", "Response"),
    FLAGS_PATH("flags_path", "Flags & Path"),
    PARAMETERS("parameters", "Parameters"),
    EXTRAS_PARCEL("extras_parcel", "Extras / Parcel"),
    RAW("raw", "Raw"),
}

data class SelectedEventDetail(
    val sessionId: String?,
    val event: TraceEvent,
)

/**
 * Returns the dedicated detail tabs tailored to an event's category.
 */
fun tabsForCategory(category: String): List<EventDetailTab> =
    when (category.trim().lowercase(Locale.US)) {
        "network" -> listOf(
            EventDetailTab.OVERVIEW,
            EventDetailTab.REQUEST,
            EventDetailTab.RESPONSE,
            EventDetailTab.RAW,
        )
        "file" -> listOf(
            EventDetailTab.OVERVIEW,
            EventDetailTab.FLAGS_PATH,
            EventDetailTab.RAW,
        )
        "crypto" -> listOf(
            EventDetailTab.OVERVIEW,
            EventDetailTab.PARAMETERS,
            EventDetailTab.RAW,
        )
        "ipc" -> listOf(
            EventDetailTab.OVERVIEW,
            EventDetailTab.EXTRAS_PARCEL,
            EventDetailTab.RAW,
        )
        "location" -> listOf(
            EventDetailTab.OVERVIEW,
            EventDetailTab.PARAMETERS,
            EventDetailTab.RAW,
        )
        "lifecycle" -> listOf(
            EventDetailTab.OVERVIEW,
            EventDetailTab.RAW,
        )
        else -> listOf(
            EventDetailTab.OVERVIEW,
            EventDetailTab.RAW,
        )
    }

/**
 * Parses newline-separated `Name: Value` HTTP headers into ordered key/value pairs.
 */
fun parseHeaderLines(raw: String?): List<Pair<String, String>> {
    if (raw.isNullOrBlank()) return emptyList()
    val out = ArrayList<Pair<String, String>>()
    for (line in raw.lineSequence()) {
        val trimmed = line.trim()
        if (trimmed.isEmpty()) continue
        val colon = trimmed.indexOf(':')
        if (colon > 0) {
            val name = trimmed.substring(0, colon).trim()
            val value = trimmed.substring(colon + 1).trim()
            if (name.isNotEmpty()) {
                out.add(name to value)
            }
        } else {
            out.add(trimmed to "")
        }
    }
    return out
}

/**
 * Extracts request headers from an event, supporting both canonical `request_headers`,
 * legacy `headers`, and single `header` / `value` (`HttpURLConnection.setRequestProperty`).
 */
fun extractRequestHeaders(args: Map<String, String>): List<Pair<String, String>> {
    val block = args["request_headers"] ?: args["headers"]
    if (!block.isNullOrBlank()) {
        return parseHeaderLines(block)
    }
    val singleKey = args["header"]?.trim().orEmpty()
    if (singleKey.isNotEmpty()) {
        return listOf(singleKey to (args["value"] ?: ""))
    }
    return emptyList()
}

/**
 * Parses URL query parameters without mutating redacted tokens.
 */
fun parseQueryParams(url: String?): List<Pair<String, String>> {
    if (url.isNullOrBlank()) return emptyList()
    val rawQuery = runCatching { URI(url).rawQuery }.getOrNull()
        ?: url.substringAfter('?', "").substringBefore('#').takeIf { it.isNotEmpty() }
        ?: return emptyList()
    if (rawQuery.isBlank()) return emptyList()
    val out = ArrayList<Pair<String, String>>()
    for (part in rawQuery.split('&')) {
        if (part.isEmpty()) continue
        val eq = part.indexOf('=')
        if (eq >= 0) {
            out.add(part.substring(0, eq) to part.substring(eq + 1))
        } else {
            out.add(part to "")
        }
    }
    return out
}

/**
 * Pretty-formats JSON text (both complete JSON and safely truncated JSON previews)
 * without throwing. Returns `null` when [raw] does not appear to be JSON.
 */
fun tryPrettyFormatJson(raw: String?): String? {
    val trimmed = raw?.trim() ?: return null
    if (trimmed.isEmpty()) return null
    val first = trimmed[0]
    if (first != '{' && first != '[') return null

    val sb = StringBuilder(trimmed.length + 64)
    var indent = 0
    var inString = false
    var escaped = false

    for (i in trimmed.indices) {
        val ch = trimmed[i]
        if (inString) {
            sb.append(ch)
            if (escaped) {
                escaped = false
            } else if (ch == '\\') {
                escaped = true
            } else if (ch == '"') {
                inString = false
            }
            continue
        }

        when (ch) {
            '"' -> {
                inString = true
                sb.append(ch)
            }
            '{', '[' -> {
                sb.append(ch)
                val nextNonWs = nextNonWhitespaceChar(trimmed, i + 1)
                if ((ch == '{' && nextNonWs == '}') || (ch == '[' && nextNonWs == ']')) {
                    // Keep empty {} or [] compact.
                } else {
                    indent += 1
                    sb.append('\n')
                    appendIndent(sb, indent)
                }
            }
            '}', ']' -> {
                val prevNonWs = prevNonWhitespaceChar(trimmed, i - 1)
                if ((ch == '}' && prevNonWs == '{') || (ch == ']' && prevNonWs == '[')) {
                    sb.append(ch)
                } else {
                    indent = (indent - 1).coerceAtLeast(0)
                    sb.append('\n')
                    appendIndent(sb, indent)
                    sb.append(ch)
                }
            }
            ',' -> {
                sb.append(",\n")
                appendIndent(sb, indent)
            }
            ':' -> {
                sb.append(": ")
            }
            ' ', '\t', '\r', '\n' -> {
                // Skip extraneous outside-string whitespace.
            }
            else -> sb.append(ch)
        }
    }
    return sb.toString()
}

private fun nextNonWhitespaceChar(s: String, start: Int): Char? {
    for (i in start until s.length) {
        val c = s[i]
        if (!c.isWhitespace()) return c
    }
    return null
}

private fun prevNonWhitespaceChar(s: String, start: Int): Char? {
    for (i in start downTo 0) {
        val c = s[i]
        if (!c.isWhitespace()) return c
    }
    return null
}

private fun appendIndent(sb: StringBuilder, depth: Int) {
    repeat(depth.coerceAtMost(16)) {
        sb.append("  ")
    }
}

/**
 * Decodes Linux/Android ARM64 `open(2)` / `openat(2)` hex or decimal flags.
 */
fun decodePosixOpenFlags(rawFlags: String?): List<String> {
    if (rawFlags.isNullOrBlank()) return emptyList()
    val cleaned = rawFlags.trim().lowercase(Locale.US)
    val value = runCatching {
        if (cleaned.startsWith("0x")) {
            cleaned.removePrefix("0x").toLong(16)
        } else {
            cleaned.toLong(10)
        }
    }.getOrNull() ?: return emptyList()

    val out = ArrayList<String>()
    when (value and 0x3L) {
        0L -> out.add("O_RDONLY")
        1L -> out.add("O_WRONLY")
        2L -> out.add("O_RDWR")
    }
    // Linux arm64 / asm-generic/fcntl.h constants
    val bitFlags = listOf(
        0x40L to "O_CREAT",
        0x80L to "O_EXCL",
        0x200L to "O_TRUNC",
        0x400L to "O_APPEND",
        0x800L to "O_NONBLOCK",
        0x4000L to "O_DIRECTORY",
        0x8000L to "O_NOFOLLOW",
        0x80000L to "O_CLOEXEC",
    )
    for ((mask, name) in bitFlags) {
        if ((value and mask) != 0L) {
            out.add(name)
        }
    }
    return out
}

fun classifyFileStorageZone(path: String?): String {
    if (path.isNullOrBlank()) return "Unknown"
    val normalized = path.trim()
    return when {
        normalized.startsWith("/data/user/") || normalized.startsWith("/data/data/") -> "App Private Sandbox"
        normalized.startsWith("/data/app/") -> "Installed APK / Oat"
        normalized.startsWith("/proc/") || normalized.startsWith("/sys/") || normalized.startsWith("/dev/") -> "Kernel / ProcFS"
        normalized.startsWith("/sdcard/") || normalized.startsWith("/storage/") -> "External / Shared Storage"
        normalized.startsWith("/system/") || normalized.startsWith("/vendor/") || normalized.startsWith("/apex/") -> "System / Framework"
        normalized.startsWith("/data/local/tmp/") -> "Local Temp"
        else -> "Other"
    }
}

fun parseIntentExtras(raw: String?): List<Pair<String, String>> {
    if (raw.isNullOrBlank()) return emptyList()
    val out = ArrayList<Pair<String, String>>()
    for (line in raw.lineSequence()) {
        val trimmed = line.trim()
        if (trimmed.isEmpty()) continue
        val eq = trimmed.indexOf('=')
        if (eq > 0) {
            out.add(trimmed.substring(0, eq).trim() to trimmed.substring(eq + 1).trim())
        } else {
            out.add(trimmed to "")
        }
    }
    return out
}

fun formatByteCount(rawBytes: String?): String? {
    val bytes = rawBytes?.trim()?.toLongOrNull() ?: return null
    if (bytes < 0L) return null
    return when {
        bytes < 1024L -> "${bytes} B"
        bytes < 1024L * 1024L -> String.format(Locale.US, "%.1f KB", bytes / 1024.0)
        else -> String.format(Locale.US, "%.2f MB", bytes / (1024.0 * 1024.0))
    }
}

/**
 * Parses a captured Java/native call stack string into clean, trimmed frame lines.
 * Strips optional leading `at ` prefixes and ignores blank lines or synthetic
 * `java.lang.Throwable` / `java.lang.Exception` header lines.
 */
fun parseCallStackFrames(raw: String?): List<String> {
    if (raw.isNullOrBlank()) return emptyList()
    val out = ArrayList<String>()
    for (line in raw.lineSequence()) {
        val trimmed = line.trim()
        if (trimmed.isEmpty()) continue
        if (trimmed == "java.lang.Throwable" || trimmed == "java.lang.Exception") continue
        val cleaned = if (trimmed.startsWith("at ")) {
            trimmed.removePrefix("at ").trim()
        } else {
            trimmed
        }
        if (cleaned.isNotEmpty()) {
            out.add(cleaned)
        }
    }
    return out
}

/**
 * Returns `true` when [event] was captured by FridaScope's local HTTP/HTTPS inspection proxy.
 */
fun isProxyCapturedEvent(event: TraceEvent): Boolean {
    val source = event.args["source"]?.trim()?.lowercase(Locale.US)
    val captureSource = event.args["capture_source"]?.trim()?.lowercase(Locale.US)
    return source == "proxy" ||
        captureSource == "local_proxy" ||
        captureSource == "proxy" ||
        !event.args["proxy_exchange_id"].isNullOrBlank() ||
        event.api.startsWith("Proxy.", ignoreCase = true)
}

/**
 * Returns `true` when [event] carries at least one non-blank call stack frame.
 */
fun hasCallStack(event: TraceEvent): Boolean =
    parseCallStackFrames(event.args["call_stack"] ?: event.args["stack_trace"]).isNotEmpty()

/**
 * Human-readable capture source label for network trace events.
 */
fun resolveNetworkCaptureSource(event: TraceEvent): String =
    if (isProxyCapturedEvent(event)) "Proxy" else "Frida"

/**
 * Returns `true` when Android's global `http_proxy` setting still points to a loopback
 * address (`127.0.0.1:*`, `localhost:*`, `[::1]:*`) while FridaScope's local proxy is
 * not running — indicating device traffic could stall until cleared.
 */
fun isDanglingLoopbackProxy(
    activeGlobalProxy: String?,
    proxyRunning: Boolean,
): Boolean {
    if (proxyRunning) return false
    val normalized = activeGlobalProxy?.trim()?.lowercase(Locale.US) ?: return false
    if (normalized.isEmpty()) return false
    return normalized.startsWith("127.0.0.1:") ||
        normalized == "127.0.0.1" ||
        normalized.startsWith("localhost:") ||
        normalized == "localhost" ||
        normalized.startsWith("[::1]:") ||
        normalized == "[::1]" ||
        normalized.startsWith("::1:")
}

/**
 * Determines whether stopping FridaScope's local proxy (which was listening on [stoppedPort])
 * should automatically clear Android's global `http_proxy` setting.
 *
 * Returns `true` when FridaScope's application-scoped ownership flag ([appliedByApp]) is set,
 * or when [activeGlobalProxy] matches the stopped proxy's loopback endpoint
 * (`127.0.0.1:<port>`, `localhost:<port>`, or `[::1]:<port>`).
 */
fun shouldAutoClearGlobalProxyOnStop(
    appliedByApp: Boolean,
    activeGlobalProxy: String?,
    stoppedPort: Int?,
): Boolean {
    if (appliedByApp) return true
    val port = stoppedPort?.takeIf { it in 1..65535 } ?: return false
    val normalized = activeGlobalProxy?.trim()?.lowercase(Locale.US) ?: return false
    return normalized == "127.0.0.1:$port" ||
        normalized == "localhost:$port" ||
        normalized == "[::1]:$port"
}

/**
 * Renders a [TraceEvent] as pretty-printed canonical JSON (using optional hydrated full bodies).
 */
fun formatEventAsJson(
    event: TraceEvent,
    hydratedRequestBody: String? = null,
    hydratedResponseBody: String? = null,
): String {
    val mergedArgs = LinkedHashMap(event.args)
    if (hydratedRequestBody != null) {
        mergedArgs["request_body"] = hydratedRequestBody
        mergedArgs["request_body_truncated"] = "false"
    }
    if (hydratedResponseBody != null) {
        mergedArgs["response_body"] = hydratedResponseBody
        mergedArgs["response_body_truncated"] = "false"
    }

    val sb = StringBuilder(256)
    sb.append("{\n")
    sb.append("  \"t\": ").append(event.t).append(",\n")
    sb.append("  \"category\": \"").append(escapeJson(event.category)).append("\",\n")
    sb.append("  \"api\": \"").append(escapeJson(event.api)).append("\",\n")
    sb.append("  \"count\": ").append(event.count).append(",\n")
    sb.append("  \"args\": {")
    if (mergedArgs.isNotEmpty()) {
        sb.append('\n')
        val entries = mergedArgs.entries.toList()
        entries.forEachIndexed { idx, (k, v) ->
            sb.append("    \"")
                .append(escapeJson(k))
                .append("\": \"")
                .append(escapeJson(v))
                .append('"')
            if (idx < entries.lastIndex) sb.append(',')
            sb.append('\n')
        }
        sb.append("  }")
    } else {
        sb.append('}')
    }
    sb.append("\n}")
    return sb.toString()
}

private fun escapeJson(value: String): String {
    val sb = StringBuilder(value.length + 16)
    for (ch in value) {
        when (ch) {
            '\\' -> sb.append("\\\\")
            '"' -> sb.append("\\\"")
            '\n' -> sb.append("\\n")
            '\r' -> sb.append("\\r")
            '\t' -> sb.append("\\t")
            else -> if (ch.code < 0x20) {
                sb.append(String.format(Locale.US, "\\u%04x", ch.code))
            } else {
                sb.append(ch)
            }
        }
    }
    return sb.toString()
}
