package com.fridascope.engine.detection

import com.fridascope.engine.model.DetectionRecord
import com.fridascope.engine.redaction.SecretRedactor

/**
 * Records detach events, script errors, and read-only detection probes verbatim.
 * Never performs root/Frida evasion or pinning bypasses.
 */
class DetectionObserver(
    private val maxRecords: Int = 256,
) {
    private val records = ArrayList<DetectionRecord>()

    @Synchronized
    fun recordDetach(timestampSeconds: Double, reason: String, crashSummary: String = "") {
        if (reason == "application-requested") {
            return
        }
        addRecord(
            DetectionRecord(
                t = timestampSeconds,
                kind = "session-detach",
                signal = SecretRedactor.redactAndTruncate(reason, maxLength = 128),
                detail = SecretRedactor.redactAndTruncate(crashSummary, maxLength = 256),
            )
        )
    }

    @Synchronized
    fun recordStartError(timestampSeconds: Double, description: String) {
        addRecord(
            DetectionRecord(
                t = timestampSeconds,
                kind = "session-start-error",
                signal = "frida-start-error",
                detail = SecretRedactor.redactAndTruncate(description, maxLength = 256),
            )
        )
    }

    @Synchronized
    fun recordScriptError(timestampSeconds: Double, description: String) {
        addRecord(
            DetectionRecord(
                t = timestampSeconds,
                kind = "script-error",
                signal = "frida-script-error",
                detail = SecretRedactor.redactAndTruncate(description, maxLength = 256),
            )
        )
    }

    @Synchronized
    fun recordProbe(timestampSeconds: Double, kind: String, signal: String, detail: String = "") {
        addRecord(
            DetectionRecord(
                t = timestampSeconds,
                kind = SecretRedactor.redactAndTruncate(kind, maxLength = 64),
                signal = SecretRedactor.redactAndTruncate(signal, maxLength = 128),
                detail = SecretRedactor.redactAndTruncate(detail, maxLength = 256),
            )
        )
    }

    @Synchronized
    fun snapshot(): List<DetectionRecord> = records.toList()

    @Synchronized
    fun clear() {
        records.clear()
    }

    private fun addRecord(record: DetectionRecord) {
        if (records.size < maxRecords) {
            records.add(record)
        }
    }
}
