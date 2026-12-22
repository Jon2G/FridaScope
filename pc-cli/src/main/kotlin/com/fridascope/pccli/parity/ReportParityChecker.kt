package com.fridascope.pccli.parity

import com.fridascope.engine.model.DetectionRecord
import com.fridascope.engine.model.SessionReport
import com.fridascope.engine.model.TraceEvent
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject

data class ParityOptions(
    val strictEventOrder: Boolean = true,
    val strictEventCounts: Boolean = true,
    val strictDetections: Boolean = true,
)

@Serializable
data class ParityResult(
    val equivalent: Boolean,
    @SerialName("standalone_mode")
    val standaloneMode: String,
    @SerialName("pc_mode")
    val pcMode: String,
    @SerialName("standalone_session_id")
    val standaloneSessionId: String,
    @SerialName("pc_session_id")
    val pcSessionId: String,
    @SerialName("standalone_event_rows")
    val standaloneEventRows: Int,
    @SerialName("pc_event_rows")
    val pcEventRows: Int,
    val differences: List<String> = emptyList(),
)

object ReportParityChecker {
    private val json = Json {
        ignoreUnknownKeys = false
    }

    private val lenientJson = Json {
        ignoreUnknownKeys = true
    }

    private val requiredTopLevelKeys = setOf(
        "session_id",
        "package",
        "started_at",
        "stopped_at",
        "mode",
        "profiles",
        "events",
        "summary",
        "detections",
        "dropped_events",
    )

    private val canonicalTopLevelKeys = requiredTopLevelKeys + setOf(
        "avoid_root_detection",
        "codeshare_scripts",
    )

    private val expectedSummaryKeys = setOf("by_category", "hosts")

    private data class CanonicalEventSignature(
        val category: String,
        val api: String,
        val args: Map<String, String>,
        val count: Int,
    ) : Comparable<CanonicalEventSignature> {
        override fun compareTo(other: CanonicalEventSignature): Int {
            val c1 = category.compareTo(other.category)
            if (c1 != 0) return c1
            val c2 = api.compareTo(other.api)
            if (c2 != 0) return c2
            val args1 = args.entries.sortedBy { it.key }.joinToString(",") { "${it.key}=${it.value}" }
            val args2 = other.args.entries.sortedBy { it.key }.joinToString(",") { "${it.key}=${it.value}" }
            val c3 = args1.compareTo(args2)
            if (c3 != 0) return c3
            return count.compareTo(other.count)
        }
    }

    private data class CanonicalDetectionSignature(
        val kind: String,
        val signal: String,
        val detail: String,
    ) : Comparable<CanonicalDetectionSignature> {
        override fun compareTo(other: CanonicalDetectionSignature): Int {
            val c1 = kind.compareTo(other.kind)
            if (c1 != 0) return c1
            val c2 = signal.compareTo(other.signal)
            if (c2 != 0) return c2
            return detail.compareTo(other.detail)
        }
    }

    fun compare(
        standaloneJson: String,
        pcJson: String,
        options: ParityOptions = ParityOptions(),
    ): ParityResult {
        val differences = ArrayList<String>()

        val standaloneRoot = json.parseToJsonElement(standaloneJson).jsonObject
        val pcRoot = json.parseToJsonElement(pcJson).jsonObject

        val standaloneMissing = requiredTopLevelKeys - standaloneRoot.keys
        if (standaloneMissing.isNotEmpty()) {
            differences.add("Standalone JSON missing required canonical keys: ${standaloneMissing.sorted()}")
        }
        val pcMissing = requiredTopLevelKeys - pcRoot.keys
        if (pcMissing.isNotEmpty()) {
            differences.add("PC JSON missing required canonical keys: ${pcMissing.sorted()}")
        }
        val standaloneUnknown = standaloneRoot.keys - canonicalTopLevelKeys
        if (standaloneUnknown.isNotEmpty()) {
            differences.add("Standalone JSON has unknown top-level keys outside canonical schema: ${standaloneUnknown.sorted()}")
        }
        val pcUnknown = pcRoot.keys - canonicalTopLevelKeys
        if (pcUnknown.isNotEmpty()) {
            differences.add("PC JSON has unknown top-level keys outside canonical schema: ${pcUnknown.sorted()}")
        }

        val standaloneSummaryKeys = standaloneRoot["summary"]?.jsonObject?.keys ?: emptySet()
        val pcSummaryKeys = pcRoot["summary"]?.jsonObject?.keys ?: emptySet()
        if (standaloneSummaryKeys != expectedSummaryKeys || pcSummaryKeys != expectedSummaryKeys) {
            differences.add("Summary JSON keys differ from canonical schema: standalone=$standaloneSummaryKeys vs pc=$pcSummaryKeys")
        }

        val standalone = lenientJson.decodeFromString<SessionReport>(standaloneJson)
        val pc = lenientJson.decodeFromString<SessionReport>(pcJson)

        if (standalone.packageName != pc.packageName) {
            differences.add("package differs: standalone='${standalone.packageName}' vs pc='${pc.packageName}'")
        }
        if (standalone.profiles != pc.profiles) {
            differences.add("profiles differ: standalone=${standalone.profiles} vs pc=${pc.profiles}")
        }
        if (standalone.avoidRootDetection != pc.avoidRootDetection) {
            differences.add(
                "avoid_root_detection differs: standalone=${standalone.avoidRootDetection} vs pc=${pc.avoidRootDetection}"
            )
        }
        if (standalone.codeShareScripts != pc.codeShareScripts) {
            differences.add(
                "codeshare_scripts differs: standalone=${standalone.codeShareScripts} vs pc=${pc.codeShareScripts}"
            )
        }

        compareEvents(standalone.events, pc.events, options, differences)

        if (options.strictEventCounts && standalone.summary.byCategory != pc.summary.byCategory) {
            differences.add("summary.by_category differs: standalone=${standalone.summary.byCategory} vs pc=${pc.summary.byCategory}")
        } else if (!options.strictEventCounts && standalone.summary.byCategory.keys != pc.summary.byCategory.keys) {
            differences.add("summary.by_category keys differ: standalone=${standalone.summary.byCategory.keys} vs pc=${pc.summary.byCategory.keys}")
        }

        val standaloneHosts = if (options.strictEventOrder) standalone.summary.hosts else standalone.summary.hosts.sorted()
        val pcHosts = if (options.strictEventOrder) pc.summary.hosts else pc.summary.hosts.sorted()
        if (standaloneHosts != pcHosts) {
            differences.add("summary.hosts differ: standalone=$standaloneHosts vs pc=$pcHosts")
        }

        if (options.strictDetections) {
            compareDetections(standalone.detections, pc.detections, options.strictEventOrder, differences)
        }

        if (options.strictEventCounts && standalone.droppedEvents != pc.droppedEvents) {
            differences.add("dropped_events differs: standalone=${standalone.droppedEvents} vs pc=${pc.droppedEvents}")
        }

        return ParityResult(
            equivalent = differences.isEmpty(),
            standaloneMode = standalone.mode,
            pcMode = pc.mode,
            standaloneSessionId = standalone.sessionId,
            pcSessionId = pc.sessionId,
            standaloneEventRows = standalone.events.size,
            pcEventRows = pc.events.size,
            differences = differences,
        )
    }

    fun findCanaryLeaks(rawText: String, canaries: Collection<String>): List<String> {
        return canaries.filter { canary -> canary.isNotEmpty() && rawText.contains(canary) }
    }

    private fun compareEvents(
        standaloneEvents: List<TraceEvent>,
        pcEvents: List<TraceEvent>,
        options: ParityOptions,
        differences: MutableList<String>,
    ) {
        val sSigs = standaloneEvents.map { ev ->
            CanonicalEventSignature(
                category = ev.category,
                api = ev.api,
                args = ev.args,
                count = if (options.strictEventCounts) ev.count else 0,
            )
        }
        val pSigs = pcEvents.map { ev ->
            CanonicalEventSignature(
                category = ev.category,
                api = ev.api,
                args = ev.args,
                count = if (options.strictEventCounts) ev.count else 0,
            )
        }

        if (options.strictEventOrder) {
            if (sSigs.size != pSigs.size) {
                differences.add("events.size differs: standalone=${sSigs.size} vs pc=${pSigs.size}")
            }
            val minSize = minOf(sSigs.size, pSigs.size)
            for (i in 0 until minSize) {
                if (sSigs[i] != pSigs[i]) {
                    differences.add("events[$i] differs: standalone=${sSigs[i]} vs pc=${pSigs[i]}")
                }
            }
        } else {
            val sSorted = sSigs.sorted()
            val pSorted = pSigs.sorted()
            if (sSorted != pSorted) {
                val onlyStandalone = sSorted - pSorted.toSet()
                val onlyPc = pSorted - sSorted.toSet()
                differences.add("events multiset differs: only_standalone=$onlyStandalone, only_pc=$onlyPc")
            }
        }
    }

    private fun compareDetections(
        standaloneDetections: List<DetectionRecord>,
        pcDetections: List<DetectionRecord>,
        strictOrder: Boolean,
        differences: MutableList<String>,
    ) {
        val sSigs = standaloneDetections.map { CanonicalDetectionSignature(it.kind, it.signal, it.detail) }
        val pSigs = pcDetections.map { CanonicalDetectionSignature(it.kind, it.signal, it.detail) }
        if (strictOrder) {
            if (sSigs != pSigs) {
                differences.add("detections differ: standalone=$sSigs vs pc=$pSigs")
            }
        } else {
            if (sSigs.sorted() != pSigs.sorted()) {
                differences.add("detections set differs: standalone=${sSigs.sorted()} vs pc=${pSigs.sorted()}")
            }
        }
    }
}
