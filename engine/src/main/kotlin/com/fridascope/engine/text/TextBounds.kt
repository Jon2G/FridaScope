package com.fridascope.engine.text

import java.util.Locale

/**
 * Length-bounding utilities for traced arguments, messages, and stack traces.
 * Preserves observed values verbatim without masking secrets.
 */
object TextBounds {
    const val DEFAULT_MAX_ARG_LENGTH = 256
    const val DEFAULT_MAX_URL_LENGTH = 1_024
    const val DEFAULT_MAX_BODY_LENGTH = 4_096
    const val DEFAULT_MAX_PREVIEW_LENGTH = 1_024

    private val bodyLikeKeys = setOf(
        "headers",
        "request_headers",
        "response_headers",
        "request_body",
        "response_body",
        "extras",
        "call_stack",
        "stack_trace",
    )

    private val urlLikeKeys = setOf(
        "url",
        "data",
    )

    private val previewLikeKeys = setOf(
        "preview",
    )

    fun maxLengthForArgKey(keyLower: String, baseMaxLength: Int = DEFAULT_MAX_ARG_LENGTH): Int {
        if (baseMaxLength != DEFAULT_MAX_ARG_LENGTH) {
            return baseMaxLength
        }
        return when (keyLower) {
            in bodyLikeKeys -> DEFAULT_MAX_BODY_LENGTH
            in urlLikeKeys -> DEFAULT_MAX_URL_LENGTH
            in previewLikeKeys -> DEFAULT_MAX_PREVIEW_LENGTH
            else -> baseMaxLength
        }
    }

    fun boundArgs(
        rawArgs: Map<String, String>,
        maxLength: Int = DEFAULT_MAX_ARG_LENGTH,
    ): Map<String, String> {
        if (rawArgs.isEmpty()) return emptyMap()
        val result = LinkedHashMap<String, String>(rawArgs.size)
        for ((rawKey, rawValue) in rawArgs) {
            val key = truncate(rawKey, maxLength = 128)
            val effectiveLimit = maxLengthForArgKey(rawKey.lowercase(Locale.US).trim(), maxLength)
            result[key] = truncate(rawValue, effectiveLimit)
        }
        return result
    }

    fun truncate(
        raw: String,
        maxLength: Int = DEFAULT_MAX_ARG_LENGTH,
    ): String {
        if (raw.length <= maxLength) return raw
        val safeLimit = maxLength.coerceAtLeast(16)
        return raw.substring(0, safeLimit - 3) + "..."
    }

    fun formatThrowable(
        throwable: Throwable,
        maxFrames: Int = 6,
        maxLength: Int = 512,
    ): String {
        val parts = ArrayList<String>(maxFrames + 2)
        val typeName = throwable.javaClass.name
        val msg = throwable.message
        parts.add(if (msg.isNullOrBlank()) typeName else "$typeName: $msg")
        for (frame in throwable.stackTrace.take(maxFrames)) {
            parts.add("at ${frame.className}.${frame.methodName}(${frame.fileName ?: "Unknown"}:${frame.lineNumber})")
        }
        val cause = throwable.cause
        if (cause != null && cause !== throwable) {
            val causeMsg = cause.message
            parts.add(
                if (causeMsg.isNullOrBlank()) {
                    "Caused by: ${cause.javaClass.name}"
                } else {
                    "Caused by: ${cause.javaClass.name}: $causeMsg"
                }
            )
        }
        return truncate(parts.joinToString(" | "), maxLength = maxLength)
    }
}

fun interface EngineLogSink {
    fun write(level: String, tag: String, message: String)
}

class EngineLogger(
    private val sink: EngineLogSink = EngineLogSink { _, _, _ -> },
) {
    fun info(tag: String, message: String) {
        sink.write(
            "INFO",
            TextBounds.truncate(tag, maxLength = 64),
            TextBounds.truncate(message, maxLength = 512),
        )
    }

    fun warn(tag: String, message: String) {
        sink.write(
            "WARN",
            TextBounds.truncate(tag, maxLength = 64),
            TextBounds.truncate(message, maxLength = 512),
        )
    }

    fun error(tag: String, message: String) {
        sink.write(
            "ERROR",
            TextBounds.truncate(tag, maxLength = 64),
            TextBounds.truncate(message, maxLength = 512),
        )
    }

    fun error(tag: String, message: String, throwable: Throwable) {
        val combined = "$message | ${TextBounds.formatThrowable(throwable)}"
        sink.write(
            "ERROR",
            TextBounds.truncate(tag, maxLength = 64),
            TextBounds.truncate(combined, maxLength = 512),
        )
    }
}
