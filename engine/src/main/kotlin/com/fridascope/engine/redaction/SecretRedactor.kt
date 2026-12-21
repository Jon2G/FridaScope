package com.fridascope.engine.redaction

import java.util.Locale
import kotlin.math.ln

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

    private val urlUserInfoRegex = Regex(
        pattern = """(?i)\b((?:https?|wss?|ftp)://[^/\s:@]+:)(?!\[REDACTED:)([^/\s@]+)(@)""",
    )

    private val headerPrefixRegex = Regex(
        pattern = """(?<!["'])\b([A-Za-z][A-Za-z0-9_-]{1,63})\s*:\s*""",
    )

    private val nonLineBreakRegex = Regex(
        pattern = """[^\r\n]+""",
    )

    private val bundleKeyValueRegex = Regex(
        pattern = """(\[\{|,\s*)([A-Za-z0-9_.-]{1,128})(=)(?!\[REDACTED:)(?!Bundle\[)((?:(?!,\s*[A-Za-z0-9_.-]+=)[^}\]\r\n])+)""",
    )

    private val lineKeyValueRegex = Regex(
        pattern = """(?m)^([ \t]*)([A-Za-z0-9_.-]{1,128})(=)(?!\[REDACTED:)((?:(?!&[A-Za-z0-9_.-]+=)[^\r\n])+)""",
    )

    private val inlineKeyValueRegex = Regex(
        pattern = """(^|[?&#\s,;{\[(])([A-Za-z0-9_.-]{1,128})(=)(?!\[REDACTED:)((?:(?i)(?:Bearer|Basic|Digest)\s+)?[^&#\s,;}\])"]+)""",
    )

    private val urlEncodedKeyValueRegex = Regex(
        pattern = """(?i)(^|[?&#\s,;{\[(]|%(?:3F|26|23|20|3B|2C|0A|0D)|%25(?:3F|26|23))([A-Za-z0-9_.-]{1,128})(%3D|%253D)(?!\[REDACTED:)((?:(?!%(?:26|23|0A|0D)|%25(?:26|23))[^&#\s,;}\])"])+)""",
    )

    private val jsonFieldRegex = Regex(
        pattern = """(")([A-Za-z0-9_.-]{1,128})("\s*:\s*")((?:\\.|[^"\r\n])*)("?)""",
    )

    private val escapedJsonFieldRegex = Regex(
        pattern = """(\\")([A-Za-z0-9_.-]{1,128})(\\"\s*:\s*\\")((?:\\\\.|[^"\\\r\n])*)(\\"?)""",
    )

    private val bearerSchemeRegex = Regex(
        pattern = """(?i)\b(Bearer|Basic|Digest)(?:\s+|%20)(?:(?!%(?:26|23|0A|0D))[A-Za-z0-9._~+/=%-])+""",
    )

    private val jwtRegex = Regex(
        pattern = """\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}(?:\.[A-Za-z0-9_-]*)?""",
    )

    private val truncatedJwtPrefixRegex = Regex(
        pattern = """\beyJ[A-Za-z0-9_-]{8,}\.\.\.""",
    )

    private val truncatedJwtHeaderRegex = Regex(
        pattern = """\beyJ(?:hbGci|0eXAi)[A-Za-z0-9_-]{4,}""",
    )

    private val knownProviderSecretRegex = Regex(
        pattern = """\b(?:(?:AKIA|ASIA)[0-9A-Z]{16}|(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,}|xox[baprs]-[A-Za-z0-9-]{16,}|AIza[0-9A-Za-z_-]{35}|(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}|sk-(?:proj-|ant-)?[A-Za-z0-9_-]{24,})\b""",
    )

    private val uuidRegex = Regex(
        pattern = """^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$""",
    )

    private val contextHighEntropyRegex = Regex(
        pattern = """(?i)\b(auth|credential|credentials|cred|oauth|sso|hmac|x-auth[a-z0-9_-]*|x-cred[a-z0-9_-]*|x-sign[a-z0-9_-]*|x-signature[a-z0-9_-]*|x-verify[a-z0-9_-]*|x-hmac[a-z0-9_-]*)\s*([:=])\s*(?!\[REDACTED:)([A-Za-z0-9+/=_-]{24,512})""",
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

    /**
     * Formats and redacts a Throwable's message, cause, and top stack frames before hitting any sink.
     */
    fun redactThrowable(
        throwable: Throwable,
        maxFrames: Int = 6,
        maxLength: Int = 512,
    ): String {
        val parts = ArrayList<String>(maxFrames + 2)
        val typeName = throwable.javaClass.name
        val msg = throwable.message?.let { redactText(it) }
        parts.add(if (msg.isNullOrBlank()) typeName else "$typeName: $msg")
        for (frame in throwable.stackTrace.take(maxFrames)) {
            parts.add("at ${frame.className}.${frame.methodName}(${frame.fileName ?: "Unknown"}:${frame.lineNumber})")
        }
        val cause = throwable.cause
        if (cause != null && cause !== throwable) {
            val causeMsg = cause.message?.let { redactText(it) }
            parts.add(
                if (causeMsg.isNullOrBlank()) {
                    "Caused by: ${cause.javaClass.name}"
                } else {
                    "Caused by: ${cause.javaClass.name}: $causeMsg"
                }
            )
        }
        return redactAndTruncate(parts.joinToString(" | "), maxLength = maxLength)
    }

    fun redactText(raw: String): String {
        if (raw.isEmpty()) return raw
        var out = raw
        out = pemCompletePrivateKeyRegex.replace(out, MARKER_CRYPTO_KEY)
        out = pemUnterminatedPrivateKeyRegex.replace(out, MARKER_CRYPTO_KEY)
        out = urlUserInfoRegex.replace(out) { m -> "${m.groupValues[1]}$MARKER_SECRET${m.groupValues[3]}" }
        out = redactInlineHeaders(out)
        if (out.contains("[{")) {
            out = bundleKeyValueRegex.replace(out) { m ->
                val key = m.groupValues[2]
                val marker = markerForKeyName(key)
                if (marker != null) "${m.groupValues[1]}$key=$marker" else m.value
            }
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
        if (out.contains('%')) {
            out = urlEncodedKeyValueRegex.replace(out) { m ->
                val key = m.groupValues[2]
                val marker = markerForKeyName(key)
                if (marker != null) "${m.groupValues[1]}$key${m.groupValues[3]}$marker" else m.value
            }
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
        if (out.contains("\\\"")) {
            out = escapedJsonFieldRegex.replace(out) { m ->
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
        }
        out = bearerSchemeRegex.replace(out, MARKER_AUTHORIZATION)
        out = jwtRegex.replace(out, MARKER_TOKEN)
        out = truncatedJwtPrefixRegex.replace(out, "$MARKER_TOKEN...")
        out = truncatedJwtHeaderRegex.replace(out, MARKER_TOKEN)
        out = knownProviderSecretRegex.replace(out, MARKER_TOKEN)
        out = contextHighEntropyRegex.replace(out) { m ->
            val candidate = m.groupValues[3]
            if (isHighEntropySecret(candidate)) {
                "${m.groupValues[1]}${m.groupValues[2]}$MARKER_TOKEN"
            } else {
                m.value
            }
        }
        return out
    }

    private fun redactInlineHeaders(input: String): String {
        if (!input.contains(':')) return input
        return nonLineBreakRegex.replace(input) { lineMatch ->
            val line = lineMatch.value
            if (!line.contains(':')) return@replace line
            var replacement: String? = null
            for (m in headerPrefixRegex.findAll(line)) {
                val headerName = m.groupValues[1]
                val marker = markerForKeyName(headerName) ?: continue
                val valueStart = m.range.last + 1
                if (valueStart >= line.length) continue
                val valueRemainder = line.substring(valueStart)
                if (valueRemainder.startsWith("[REDACTED:")) continue
                replacement = line.substring(0, m.range.first) + "$headerName: $marker"
                break
            }
            replacement ?: line
        }
    }

    private fun isHighEntropySecret(value: String): Boolean {
        if (value.length < 24 || uuidRegex.matches(value)) return false
        var hasUpper = false
        var hasLower = false
        var hasDigit = false
        var hasSymbol = false
        var allHex = true
        val freq = HashMap<Char, Int>()
        for (ch in value) {
            freq[ch] = (freq[ch] ?: 0) + 1
            when {
                ch in 'A'..'Z' -> {
                    hasUpper = true
                    if (ch > 'F') allHex = false
                }
                ch in 'a'..'z' -> {
                    hasLower = true
                    if (ch > 'f') allHex = false
                }
                ch in '0'..'9' -> hasDigit = true
                else -> {
                    hasSymbol = true
                    allHex = false
                }
            }
        }
        val classes = (if (hasUpper) 1 else 0) +
            (if (hasLower) 1 else 0) +
            (if (hasDigit) 1 else 0) +
            (if (hasSymbol) 1 else 0)
        if (classes < 3 && !(allHex && value.length >= 32)) return false

        var entropy = 0.0
        val len = value.length.toDouble()
        for (count in freq.values) {
            val p = count / len
            entropy -= p * (ln(p) / ln(2.0))
        }
        return entropy >= 3.4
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
        sink.write(
            "INFO",
            SecretRedactor.redactAndTruncate(tag, maxLength = 64),
            SecretRedactor.redactAndTruncate(message, maxLength = 512),
        )
    }

    fun warn(tag: String, message: String) {
        sink.write(
            "WARN",
            SecretRedactor.redactAndTruncate(tag, maxLength = 64),
            SecretRedactor.redactAndTruncate(message, maxLength = 512),
        )
    }

    fun error(tag: String, message: String) {
        sink.write(
            "ERROR",
            SecretRedactor.redactAndTruncate(tag, maxLength = 64),
            SecretRedactor.redactAndTruncate(message, maxLength = 512),
        )
    }

    fun error(tag: String, message: String, throwable: Throwable) {
        val combined = "$message | ${SecretRedactor.redactThrowable(throwable)}"
        sink.write(
            "ERROR",
            SecretRedactor.redactAndTruncate(tag, maxLength = 64),
            SecretRedactor.redactAndTruncate(combined, maxLength = 512),
        )
    }
}
