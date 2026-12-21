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
    const val MARKER_CRYPTO_KEY = "[REDACTED:CRYPTO_KEY]"

    private val authHeaderKeyRegex = Regex(
        pattern = """^(?:x-)?(?:proxy-)?authorization$""",
        option = RegexOption.IGNORE_CASE,
    )

    private val cookieHeaderKeyRegex = Regex(
        pattern = """^(?:set-)?cookie2?$""",
        option = RegexOption.IGNORE_CASE,
    )

    private val cryptoKeyRegex = Regex(
        pattern = """^(?:raw[-_]?key|key[-_]?bytes|secret[-_]?key|private[-_]?key|crypto[-_]?key|key[-_]?hex|key[-_]?b64|key[-_]?base64|key[-_]?material|iv(?:[-_]?(?:hex|b64|bytes))?|init[-_]?vector|initialization[-_]?vector|nonce(?:[-_]?(?:hex|b64|bytes))?|(?:aes|hmac|cipher|signing|encryption|decryption|mac|master|pbe)[-_]?key)$""",
        option = RegexOption.IGNORE_CASE,
    )

    private val tokenLikeKeyRegex = Regex(
        pattern = """^(?:x-)?(?:api[-_]?key|auth(?:[-_]?key|[-_]?token)?|access[-_]?token|refresh[-_]?token|id[-_]?token|csrf[-_]?token|xsrf[-_]?token|session(?:[-_]?id|[-_]?token|[-_][a-z0-9_-]+)?|token|jwt|sig|signature|amz[-_]?security[-_]?token|bearer)$""",
        option = RegexOption.IGNORE_CASE,
    )

    private val secretLikeKeyRegex = Regex(
        pattern = """^(?:x-)?(?:api[-_]?secret|client[-_]?secret|secret(?:[-_]?token)?|password|passwd|pwd)$""",
        option = RegexOption.IGNORE_CASE,
    )

    private val pemCompletePrivateKeyRegex = Regex(
        pattern = """(?i)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----""",
    )

    private val pemUnterminatedPrivateKeyRegex = Regex(
        pattern = """(?i)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*""",
    )

    private val inlineHeaderRegex = Regex(
        pattern = """(?m)(?<!["'])\b([A-Za-z][A-Za-z0-9_-]{1,63})\s*:\s*(?!\[REDACTED:)[^\r\n]+""",
    )

    private val lineKeyValueRegex = Regex(
        pattern = """(?m)^([ \t]*)([A-Za-z0-9_.-]{1,128})(=)(?!\[REDACTED:)((?:(?!&[A-Za-z0-9_.-]+=)[^\r\n])+)""",
    )

    private val inlineKeyValueRegex = Regex(
        pattern = """(^|[?&#\s,;{\[(])([A-Za-z0-9_.-]{1,128})(=)(?!\[REDACTED:)([^&#\s,;}\])"]+)""",
    )

    private val jsonFieldRegex = Regex(
        pattern = """(")([A-Za-z0-9_.-]{1,128})("\s*:\s*")((?:\\.|[^"\r\n])*)("?)""",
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

    private val descriptorKeyNames = setOf(
        "header",
        "header_name",
        "name",
        "key",
        "extra_key",
        "extra_name",
        "pref_key",
    )

    private val valueKeyNames = setOf(
        "value",
        "header_value",
        "extra_value",
        "pref_value",
    )

    /**
     * Redacts an entire argument map. Inspects ALL descriptor keys (e.g., header/name/key/extra_key)
     * so paired {"header": "Authorization", "value": "..."} and Intent extra maps are always redacted.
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
     * Redacts arbitrary text (URLs, header strings, form bodies, Intent extras, native buffer
     * previews, JSON, error messages, logs), truncates safely, and performs a post-truncation re-scan.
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
        out = pemCompletePrivateKeyRegex.replace(out, MARKER_CRYPTO_KEY)
        out = pemUnterminatedPrivateKeyRegex.replace(out, MARKER_CRYPTO_KEY)
        out = inlineHeaderRegex.replace(out) { m ->
            val headerName = m.groupValues[1]
            val marker = markerForKeyName(headerName)
            if (marker != null) "$headerName: $marker" else m.value
        }
        out = lineKeyValueRegex.replace(out) { m ->
            val key = m.groupValues[2]
            val marker = markerForKeyName(key)
            if (marker != null) "${m.groupValues[1]}$key=$marker" else m.value
        }
        out = inlineKeyValueRegex.replace(out) { m ->
            val key = m.groupValues[2]
            val marker = markerForKeyName(key)
            if (marker != null) "${m.groupValues[1]}$key=$marker" else m.value
        }
        out = jsonFieldRegex.replace(out) { m ->
            val key = m.groupValues[2]
            val currentVal = m.groupValues[4]
            if (currentVal.startsWith("[REDACTED:")) {
                m.value
            } else {
                val marker = markerForKeyName(key)
                if (marker != null) {
                    val closingQuote = m.groupValues[5]
                    "${m.groupValues[1]}$key${m.groupValues[3]}$marker$closingQuote"
                } else {
                    m.value
                }
            }
        }
        out = bearerSchemeRegex.replace(out, MARKER_AUTHORIZATION)
        out = jwtRegex.replace(out, MARKER_TOKEN)
        out = truncatedJwtPrefixRegex.replace(out, "$MARKER_TOKEN...")
        return out
    }

    private fun markerForKeyName(rawKey: String): String? {
        val trimmed = rawKey.trim()
        if (trimmed.isEmpty()) return null
        val lowerOriginal = trimmed.lowercase(Locale.US)
        markerForSingleKeyName(lowerOriginal)?.let { return it }
        if ('.' in lowerOriginal) {
            val tail = lowerOriginal.substringAfterLast('.')
            if (tail.isNotEmpty() && tail != lowerOriginal) {
                markerForSingleKeyName(tail)?.let { return it }
            }
        }
        return null
    }

    private fun markerForSingleKeyName(normalized: String): String? {
        if (normalized.isEmpty()) return null

        if (authHeaderKeyRegex.matches(normalized)) return MARKER_AUTHORIZATION
        if (cookieHeaderKeyRegex.matches(normalized)) return MARKER_COOKIE
        if (cryptoKeyRegex.matches(normalized)) return MARKER_CRYPTO_KEY
        if (secretLikeKeyRegex.matches(normalized)) return MARKER_SECRET
        if (tokenLikeKeyRegex.matches(normalized)) return MARKER_TOKEN

        if (normalized.endsWith("_key_bytes") ||
            normalized.endsWith("-key-bytes") ||
            normalized.endsWith("_raw_key") ||
            normalized.endsWith("-raw-key") ||
            normalized.endsWith("_secret_key") ||
            normalized.endsWith("-secret-key") ||
            normalized.endsWith("_private_key") ||
            normalized.endsWith("-private-key") ||
            normalized.endsWith("_crypto_key") ||
            normalized.endsWith("-crypto-key")
        ) {
            return MARKER_CRYPTO_KEY
        }
        if (normalized.endsWith("-token") ||
            normalized.endsWith("_token") ||
            (normalized.endsWith("token") && normalized.length > 5 && (
                normalized.startsWith("auth") ||
                    normalized.startsWith("access") ||
                    normalized.startsWith("refresh") ||
                    normalized.startsWith("id") ||
                    normalized.startsWith("bearer") ||
                    normalized.startsWith("extra") ||
                    normalized.startsWith("csrf") ||
                    normalized.startsWith("xsrf") ||
                    normalized.startsWith("session") ||
                    normalized.startsWith("x-")
                ))
        ) {
            return MARKER_TOKEN
        }
        if (normalized.endsWith("-api-key") ||
            normalized.endsWith("_api_key") ||
            normalized.endsWith("apikey") ||
            normalized.endsWith("-auth-key") ||
            normalized.endsWith("_auth_key") ||
            normalized.endsWith("authkey") ||
            normalized.startsWith("x-session-") ||
            normalized.startsWith("x_session_")
        ) {
            return MARKER_TOKEN
        }
        if (normalized.endsWith("-secret") ||
            normalized.endsWith("_secret") ||
            (normalized.endsWith("secret") && normalized.length > 6) ||
            normalized.endsWith("-password") ||
            normalized.endsWith("_password") ||
            (normalized.endsWith("password") && normalized.length > 8)
        ) {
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
