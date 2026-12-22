package com.fridascope.engine.detection

import com.fridascope.engine.model.DetectionRecord
import com.fridascope.engine.text.TextBounds

/**
 * Records detach events, script errors, and read-only detection probes verbatim.
 * Never performs root/Frida evasion or pinning bypasses.
 */
class DetectionObserver(
    private val maxRecords: Int = DEFAULT_MAX_RECORDS,
) {
    companion object {
        const val DEFAULT_MAX_RECORDS: Int = 1024
        const val CRITICAL_HEADROOM: Int = 16
        val CRITICAL_KINDS: Set<String> = setOf(
            "session-detach",
            "session-start-error",
            "script-error",
        )
    }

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
                signal = TextBounds.truncate(reason, maxLength = 128),
                detail = TextBounds.truncate(crashSummary, maxLength = 256),
            ),
            critical = true,
        )
    }

    @Synchronized
    fun recordStartError(timestampSeconds: Double, description: String) {
        addRecord(
            DetectionRecord(
                t = timestampSeconds,
                kind = "session-start-error",
                signal = "frida-start-error",
                detail = TextBounds.truncate(description, maxLength = 256),
            ),
            critical = true,
        )
    }

    @Synchronized
    fun recordScriptError(
        timestampSeconds: Double,
        description: String,
        scriptName: String = "frida-script-error",
    ) {
        addRecord(
            DetectionRecord(
                t = timestampSeconds,
                kind = "script-error",
                signal = TextBounds.truncate(scriptName.ifBlank { "frida-script-error" }, maxLength = 128),
                detail = TextBounds.truncate(description, maxLength = 256),
            ),
            critical = true,
        )
    }

    @Synchronized
    fun recordProbe(timestampSeconds: Double, kind: String, signal: String, detail: String = "") {
        addRecord(
            DetectionRecord(
                t = timestampSeconds,
                kind = TextBounds.truncate(kind, maxLength = 64),
                signal = TextBounds.truncate(signal, maxLength = 128),
                detail = TextBounds.truncate(detail, maxLength = 256),
            ),
            critical = false,
        )
    }

    @Synchronized
    fun snapshot(): List<DetectionRecord> = records.toList()

    @Synchronized
    fun clear() {
        records.clear()
    }

    private fun addRecord(record: DetectionRecord, critical: Boolean) {
        if (records.size < maxRecords) {
            records.add(record)
            return
        }
        if (!critical) {
            return
        }
        val lastProbeIdx = records.indexOfLast { it.kind !in CRITICAL_KINDS }
        if (lastProbeIdx >= 0) {
            records.removeAt(lastProbeIdx)
            records.add(record)
        } else if (records.size < maxRecords + CRITICAL_HEADROOM) {
            records.add(record)
        }
    }
}
