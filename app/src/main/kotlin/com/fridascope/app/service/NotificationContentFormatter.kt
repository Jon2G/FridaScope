package com.fridascope.app.service

import com.fridascope.engine.model.SessionStorageStats
import com.fridascope.engine.model.TraceEvent
import com.fridascope.engine.model.TraceStatus
import java.util.Locale

/**
 * Pure-Kotlin formatting helpers for ongoing foreground trace notifications
 * and saved-session storage indicators so all presentation rules are unit-tested on JVM.
 */
object NotificationContentFormatter {

    fun formatElapsedDuration(elapsedSeconds: Long): String {
        val clamped = elapsedSeconds.coerceAtLeast(0L)
        val hours = clamped / 3600L
        val minutes = (clamped % 3600L) / 60L
        val seconds = clamped % 60L
        return if (hours > 0L) {
            String.format(Locale.US, "%d:%02d:%02d", hours, minutes, seconds)
        } else {
            String.format(Locale.US, "%02d:%02d", minutes, seconds)
        }
    }

    fun formatTitle(
        packageName: String,
        status: TraceStatus = TraceStatus.RUNNING,
    ): String {
        val trimmed = packageName.trim()
        if (trimmed.isEmpty()) {
            return when (status) {
                TraceStatus.CONNECTING -> "Connecting trace..."
                else -> "FridaScope Trace"
            }
        }
        return when (status) {
            TraceStatus.CONNECTING -> "Connecting to $trimmed"
            else -> "Tracing $trimmed"
        }
    }

    fun formatEventSummary(eventCount: Int, detectionCount: Int): String {
        val safeEvents = eventCount.coerceAtLeast(0)
        val safeDetections = detectionCount.coerceAtLeast(0)
        return "Events: $safeEvents · Detections: $safeDetections"
    }

    fun formatContentText(
        elapsedSeconds: Long,
        eventCount: Int,
        detectionCount: Int,
    ): String {
        val duration = formatElapsedDuration(elapsedSeconds)
        val summary = formatEventSummary(eventCount, detectionCount)
        return "$duration · $summary"
    }

    fun totalAggregatedEvents(events: List<TraceEvent>): Int =
        events.sumOf { it.count.coerceAtLeast(0) }

    fun formatByteSize(bytes: Long): String {
        val safe = bytes.coerceAtLeast(0L)
        return when {
            safe < 1024L -> "$safe B"
            safe < 1024L * 1024L -> {
                val kb = (safe + 512L) / 1024L
                "$kb KB"
            }
            else -> {
                val mb = safe.toDouble() / (1024.0 * 1024.0)
                if (safe % (1024L * 1024L) == 0L) {
                    "${safe / (1024L * 1024L)} MB"
                } else {
                    String.format(Locale.US, "%.1f MB", mb)
                }
            }
        }
    }

    fun formatStorageSummary(stats: SessionStorageStats): String {
        val count = stats.sessionCount.coerceAtLeast(0)
        val unit = if (count == 1) "session" else "sessions"
        val used = formatByteSize(stats.totalBytes)
        val cap = formatByteSize(stats.maxTotalBytes)
        return "$count $unit · $used / $cap"
    }
}
