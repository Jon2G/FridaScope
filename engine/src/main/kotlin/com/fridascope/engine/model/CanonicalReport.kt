package com.fridascope.engine.model

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import java.util.Locale

@Serializable
data class TraceEvent(
    val t: Double,
    val category: String,
    val api: String,
    val args: Map<String, String> = emptyMap(),
    val count: Int = 1,
)

@Serializable
data class SessionSummary(
    @SerialName("by_category")
    val byCategory: Map<String, Int> = emptyMap(),
    val hosts: List<String> = emptyList(),
)

@Serializable
data class DetectionRecord(
    val t: Double,
    val kind: String,
    val signal: String,
    val detail: String = "",
)

@Serializable
data class SessionReport(
    @SerialName("session_id")
    val sessionId: String,
    @SerialName("package")
    val packageName: String,
    @SerialName("started_at")
    val startedAt: String,
    @SerialName("stopped_at")
    val stoppedAt: String? = null,
    val mode: String = "standalone",
    val profiles: List<String> = emptyList(),
    val events: List<TraceEvent> = emptyList(),
    val summary: SessionSummary = SessionSummary(),
    val detections: List<DetectionRecord> = emptyList(),
    @SerialName("dropped_events")
    val droppedEvents: Int = 0,
    @SerialName("avoid_root_detection")
    val avoidRootDetection: Boolean = false,
    @SerialName("codeshare_scripts")
    val codeShareScripts: List<String> = emptyList(),
)

@Serializable
data class SessionMetadata(
    val sessionId: String,
    val packageName: String,
    val startedAt: String,
    val stoppedAt: String? = null,
    val mode: String = "standalone",
    val profiles: List<String> = emptyList(),
    val eventCount: Int = 0,
    val detectionCount: Int = 0,
    val droppedEvents: Int = 0,
    val avoidRootDetection: Boolean = false,
    val filePath: String = "",
)

@Serializable
data class SessionStorageStats(
    val sessionCount: Int,
    val totalBytes: Long,
    val maxSessions: Int,
    val maxTotalBytes: Long,
)

@Serializable
data class RunningProcessInfo(
    val pid: Int,
    val name: String,
    val identifier: String? = null,
)

enum class AttachMode {
    SPAWN,
    ATTACH,
}

enum class HookProfile(val id: String, val displayName: String) {
    NETWORK("network", "Network"),
    FILE("file", "File"),
    CRYPTO("crypto", "Crypto"),
    IPC("ipc", "IPC"),
    LOCATION("location", "Location"),
    LIFECYCLE("lifecycle", "Lifecycle"),
    ;

    companion object {
        val ALL: Set<HookProfile> = entries.toSet()
        val BASIC: Set<HookProfile> = setOf(LIFECYCLE, NETWORK)

        fun fromId(id: String): HookProfile? {
            val normalized = id.trim().lowercase(Locale.US)
            return entries.firstOrNull { it.id == normalized }
        }

        fun parseCsv(csv: String): Set<HookProfile> {
            val trimmed = csv.trim()
            if (trimmed.isEmpty() || trimmed.equals("all", ignoreCase = true)) {
                return ALL
            }
            val tokens = trimmed.split(',')
                .map { it.trim().lowercase(Locale.US) }
                .filter { it.isNotEmpty() }
            if (tokens.isEmpty()) {
                return ALL
            }
            val result = LinkedHashSet<HookProfile>()
            for (token in tokens) {
                when (token) {
                    "all" -> return ALL
                    "basic" -> result.addAll(BASIC)
                    else -> fromId(token)?.let { result.add(it) }
                }
            }
            return result
        }
    }
}

enum class TraceStatus {
    IDLE,
    CONNECTING,
    RUNNING,
    STOPPED,
    ERROR,
}

data class EngineSnapshot(
    val status: TraceStatus = TraceStatus.IDLE,
    val sessionId: String? = null,
    val packageName: String = "",
    val pid: Int? = null,
    val attachMode: AttachMode = AttachMode.SPAWN,
    val profiles: Set<HookProfile> = HookProfile.ALL,
    val avoidRootDetection: Boolean = false,
    val captureNetworkBodies: Boolean = true,
    val codeShareScripts: List<String> = emptyList(),
    val events: List<TraceEvent> = emptyList(),
    val summary: SessionSummary = SessionSummary(),
    val detections: List<DetectionRecord> = emptyList(),
    val droppedEvents: Int = 0,
    val lastError: String? = null,
    val reportJson: String? = null,
    val persistedSessionPath: String? = null,
)
