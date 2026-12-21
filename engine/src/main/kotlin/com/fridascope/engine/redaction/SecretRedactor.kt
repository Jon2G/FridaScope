package com.fridascope.engine.redaction

import java.util.Locale

/**
 * Mandatory engine-level secret redactor.
 *
 * Always executes redact -> truncate -> post-truncation safety re-scan.
 * Deliberately exposes no configuration flag to disable redaction.
 */
object SecretRedactor {
    const val DEFAULT_MAX_ARG_LENGTH = 256

    const val MARKER_AUTHORIZATION = "[REDACTED:AUTHORIZATION]"
    const val MARKER_COOKIE = "[REDACTED:COOKIE]"
    const val MARKER_TOKEN = "[REDACTED:TOKEN]"
    const val MARKER_SECRET = "[REDACTED:SECRET]"

    private val authHeaderKeyRegex = Regex(
        pattern = """^(?:x-)?(?:proxy-)?authorization$""",
        option = RegexOption.IGNORE_CASE,
    )

    private val cookieHeaderKeyRegex = Regex(
        pattern = """^(?:set-)?cookie2?$""",
        option = RegexOption.IGNORE_CASE,
    )

    private val tokenLikeKeyRegex = Regex(
        pattern = """^(?:x-)?(?:api[-_]?key|auth(?:[-_]?key|[-_]?token)?|access[-_]?token|refresh[-_]?token|id[-_]?token|csrf[-_]?token|xsrf[-_]?token|session(?:[-_]?id|[-_]?token|[-_][a-z0-9_-]+)?|token|jwt|sig|signature|amz[-_]?security[-_]?token|bearer)$""",
        option = RegexOption.IGNORE_CASE,
    )

    private val secretLikeKeyRegex = Regex(
        pattern = """^(?:x-)?(?:api[-_]?secret|client[-_]?secret|private[-_]?key|secret(?:[-_]?key|[-_]?token)?|password|passwd|pwd)$""",
        option = RegexOption.IGNORE_CASE,
    )

    private val bearerSchemeRegex = Regex(
        pattern = """(?i)\b(Bearer|Basic|Digest)\s+[A-Za-z0-9._~+/=-]+""",
    )

    private val jwtRegex = Regex(
        pattern = """\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}(?:\.[A-Za-z0-9_-]*)?""",
    )

    private val truncatedJwtPrefixRegex = Regex(
        pattern = """\beyJ[A-Za-z0-9_-]{8,}\.\.\.""",
    )

    private val inlineAuthHeaderRegex = Regex(
        pattern = """(?im)\b((?:X-)?(?:Proxy-)?Authorization)\s*:\s*(?!\[REDACTED:)[^\r\n]+""",
    )

    private val inlineCookieHeaderRegex = Regex(
        pattern = """(?im)\b((?:Set-)?Cookie2?)\s*:\s*(?!\[REDACTED:)[^\r\n]+""",
    )

    private val inlineCustomAuthHeaderRegex = Regex(
        pattern = """(?im)\b((?:X-)?(?:Api[-_]?Key|Api[-_]?Secret|Auth[-_]?Key|Auth[-_]?Token|Access[-_]?Token|Refresh[-_]?Token|Id[-_]?Token|Token|CSRF[-_]?Token|XSRF[-_]?Token|Session[-_][A-Za-z0-9_-]+|Amz[-_]?Security[-_]?Token))\s*:\s*(?!\[REDACTED:)[^\r\n]+""",
    )

    private val paramOrFormFieldRegex = Regex(
        pattern = """(?i)(^|[?&#\s])((?:token|access_?token|refresh_?token|id_?token|api_?key|auth(?:_?token)?|session(?:_?id)?|secret|client_?secret|password|passwd|pwd|jwt|sig|signature)=)(?!\[REDACTED:)([^&#\s]+)""",
    )

    private val jsonCredentialFieldRegex = Regex(
        pattern = """(?i)("(?:(?:x-)?(?:proxy-)?authorization|(?:set-)?cookie2?|token|access_?token|refresh_?token|id_?token|auth_?token|api_?key|api_?secret|secret|client_?secret|private_?key|password|passwd|pwd|jwt|session|session_?id|sig|signature)"\s*:\s*")((?:\\.|[^"\r\n])*)("?)""",
    )

    private val descriptorKeyNames = setOf("header", "header_name", "name", "key")
    private val valueKeyNames = setOf("value", "header_value")

    /**
     * Redacts an entire argument map. Inspects ALL descriptor keys (e.g., header/name/key)
     * so paired {"header": "Authorization", "value": "..."} maps are always redacted.
     */
    fun redactArgs(
        rawArgs: Map<String, String>,
        maxLength: Int = DEFAULT_MAX_ARG_LENGTH,
    ): Map<String, String> {
        if (rawArgs.isEmpty()) return emptyMap()

        val pairedMarker = rawArgs.entries
            .filter { (k, _) -> k.lowercase(Locale.US).trim() in descriptorKeyNames }
            .mapNotNull { (_, v) -> markerForKeyName(v) }
            .firstOrNull()

        val result = LinkedHashMap<String, String>(rawArgs.size)
        for ((rawKey, rawValue) in rawArgs) {
            val key = redactAndTruncate(rawKey, maxLength = 128)
            val keyLower = rawKey.lowercase(Locale.US).trim()

            val markerByKey = markerForKeyName(keyLower)
            val markerByPairedHeader = if (keyLower in valueKeyNames) pairedMarker else null

            val redactedValue = when {
                markerByKey != null -> markerByKey
                markerByPairedHeader != null -> markerByPairedHeader
                else -> redactAndTruncate(rawValue, maxLength)
            }
            result[key] = redactedValue
        }
        return result
    }

    /**
     * Redacts arbitrary text (URLs, header strings, form bodies, JSON, error messages, logs),
     * truncates safely, and performs a post-truncation re-scan.
     */
    fun redactAndTruncate(
        raw: String,
        maxLength: Int = DEFAULT_MAX_ARG_LENGTH,
    ): String {
        val redacted = redactText(raw)
        if (redacted.length <= maxLength) {
            return redacted
        }
        val safeLimit = maxLength.coerceAtLeast(16)
        val truncated = redacted.substring(0, safeLimit - 3) + "..."
        val rescanned = redactText(truncated)
        return if (rescanned.length <= safeLimit) {
            rescanned
        } else {
            rescanned.substring(0, safeLimit - 3) + "..."
        }
    }

    fun redactText(raw: String): String {
        if (raw.isEmpty()) return raw
        var out = raw
        out = inlineAuthHeaderRegex.replace(out) { m -> "${m.groupValues[1]}: $MARKER_AUTHORIZATION" }
        out = inlineCookieHeaderRegex.replace(out) { m -> "${m.groupValues[1]}: $MARKER_COOKIE" }
        out = inlineCustomAuthHeaderRegex.replace(out) { m -> "${m.groupValues[1]}: $MARKER_TOKEN" }
        out = bearerSchemeRegex.replace(out, MARKER_AUTHORIZATION)
        out = jwtRegex.replace(out, MARKER_TOKEN)
        out = truncatedJwtPrefixRegex.replace(out, "$MARKER_TOKEN...")
        out = paramOrFormFieldRegex.replace(out) { m ->
            "${m.groupValues[1]}${m.groupValues[2]}$MARKER_TOKEN"
        }
        out = jsonCredentialFieldRegex.replace(out) { m ->
            val currentVal = m.groupValues[2]
            if (currentVal.startsWith("[REDACTED:")) {
                m.value
            } else {
                val closingQuote = m.groupValues[3]
                "${m.groupValues[1]}$MARKER_TOKEN$closingQuote"
            }
        }
        return out
    }

    private fun markerForKeyName(rawKey: String): String? {
        val normalized = rawKey.trim()
        if (normalized.isEmpty()) return null
        if (authHeaderKeyRegex.matches(normalized)) return MARKER_AUTHORIZATION
        if (cookieHeaderKeyRegex.matches(normalized)) return MARKER_COOKIE
        if (secretLikeKeyRegex.matches(normalized)) return MARKER_SECRET
        if (tokenLikeKeyRegex.matches(normalized)) return MARKER_TOKEN
        val lower = normalized.lowercase(Locale.US)
        if (lower.endsWith("-token") || lower.endsWith("_token") || lower.endsWith("token") && lower.length > 5 && (lower.startsWith("auth") || lower.startsWith("access") || lower.startsWith("refresh") || lower.startsWith("id") || lower.startsWith("x-"))) {
            return MARKER_TOKEN
        }
        if (lower.endsWith("-secret") || lower.endsWith("_secret")) {
            return MARKER_SECRET
        }
        return null
    }
}

fun interface RedactingLogSink {
    fun write(level: String, tag: String, redactedMessage: String)
}

class RedactingLogger(
    private val sink: RedactingLogSink = RedactingLogSink { _, _, _ -> },
) {
    fun info(tag: String, message: String) {
        sink.write("INFO", tag, SecretRedactor.redactAndTruncate(message, maxLength = 512))
    }

    fun warn(tag: String, message: String) {
        sink.write("WARN", tag, SecretRedactor.redactAndTruncate(message, maxLength = 512))
    }

    fun error(tag: String, message: String) {
        sink.write("ERROR", tag, SecretRedactor.redactAndTruncate(message, maxLength = 512))
    }
}
