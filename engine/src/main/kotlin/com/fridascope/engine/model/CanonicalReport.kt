package com.fridascope.engine.model

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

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
    val events: List<TraceEvent> = emptyList(),
    val summary: SessionSummary = SessionSummary(),
    val detections: List<DetectionRecord> = emptyList(),
    @SerialName("dropped_events")
    val droppedEvents: Int = 0,
    val mode: String = "standalone",
)

enum class AttachMode {
    SPAWN,
    ATTACH,
}

enum class HookProfile(val id: String, val assetPath: String, val displayName: String) {
    BASIC("basic", "hooks/basic.bundle.js", "Basic (Lifecycle + HttpURLConnection)"),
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
    val events: List<TraceEvent> = emptyList(),
    val summary: SessionSummary = SessionSummary(),
    val detections: List<DetectionRecord> = emptyList(),
    val droppedEvents: Int = 0,
    val lastError: String? = null,
    val reportJson: String? = null,
)
